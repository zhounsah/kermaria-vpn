using System.Text.Json;
using System.Net;
using System.Net.NetworkInformation;
using Kermaria.Agent;

internal static class TapDhcpLeaseLifecycleTests
{
    private sealed class FixtureClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset utc = start;
        private long ticks;
        public override DateTimeOffset GetUtcNow() => utc;
        public override long GetTimestamp() => ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        internal void Advance(TimeSpan by) { utc += by; ticks += by.Ticks; }
        internal void ShiftUtc(TimeSpan by) { utc += by; }
    }
    private sealed class Journal : ITapDhcpJournal
    {
        internal TapDhcpJournal? Value;
        internal readonly List<string> Events = [];
        internal Action<TapDhcpJournal>? OnSave;
        public TapDhcpJournal? Read() => Value;
        public void Save(TapDhcpJournal value) { OnSave?.Invoke(value); Value = value; Events.Add("journal:" + value.Phase); }
        public void Clear() { Value = null; Events.Add("journal:clear"); }
        public void Dispose() { }
    }
    private sealed class Backend(Journal journal, TapDhcpSnapshot before, TapDhcpSnapshot after) : ITapDhcpBackend
    {
        internal TapDhcpSnapshot Current = before;
        internal TapDhcpSnapshot After = after;
        internal uint Result;
        internal int Calls;
        internal Action? OnCapture;
        internal Action? OnCaptureAfterWait;
        internal ManualResetEventSlim? CaptureBlock, ReleaseBlock;
        internal readonly TaskCompletionSource CaptureEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource CaptureFinished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource ReleaseEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource ReleaseFinished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TapDhcpSnapshot Capture(TapWindows6Binding binding, int index)
        {
            OnCapture?.Invoke();
            if (CaptureBlock is not null)
            {
                CaptureEntered.TrySetResult(); CaptureBlock.Wait();
                try { OnCaptureAfterWait?.Invoke(); return Current; }
                finally { CaptureFinished.TrySetResult(); }
            }
            return Current;
        }
        public uint Release(TapWindows6Binding binding, int index, TapDhcpSnapshot expected, CancellationToken stop)
        {
            if (journal.Value?.Phase != "release_started" || !TapDhcpLeaseLifecycle.SameLease(expected, Current))
                throw new InvalidOperationException("release was not durably predeclared or state changed");
            Calls++; journal.Events.Add("release");
            if (ReleaseBlock is not null) { ReleaseEntered.TrySetResult(); ReleaseBlock.Wait(); }
            if (Result == 0) Current = After;
            ReleaseFinished.TrySetResult();
            return Result;
        }
    }
    private static async Task ExpectFailure(Func<Task> action, string code)
    {
        try { await action(); } catch (Exception error) when (error.Message == code) { return; }
        throw new InvalidOperationException("Expected refusal: " + code);
    }
    internal static async Task Run()
    {
        var binding = new TapWindows6Binding(Guid.NewGuid(), @"ROOT\TAP0901\0001", "020000000001");
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        TapDhcpRoute[] common = [new("224.0.0.0", "240.0.0.0", "0.0.0.0", 2), new("255.255.255.255", "255.255.255.255", "0.0.0.0", 2)];
        var clean = new TapDhcpSnapshot(binding.InterfaceId, binding.MacHex, 11, true, false, "", 0, "", "0.0.0.0", "", 0, 0, [], common);
        var lease = clean with { MediaUp = true, Address = "192.0.2.10", Prefix = 24, Origin = "Dhcp", RegistryAddress = "192.0.2.10",
            Server = "192.0.2.1", Obtained = now, Expires = now + 3600, Dns = ["192.0.2.1"],
            Routes = [new("192.0.2.0", "255.255.255.0", "0.0.0.0", 2), new("192.0.2.10", "255.255.255.255", "0.0.0.0", 2),
                new("192.0.2.255", "255.255.255.255", "0.0.0.0", 2), .. common] };
        var cleared = clean with { MediaUp = true };
        byte[] session = Enumerable.Repeat((byte)1, 16).ToArray();
        var apiJournal = new Journal(); var apiBackend = new Backend(apiJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(apiBackend, apiJournal))
        using (var saveBlock = new ManualResetEventSlim())
        using (var revoked = new CancellationTokenSource())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            Task waiting = life.WaitForLeaseAttributionAsync(CancellationToken.None);
            Task revokedWait = life.WaitForLeaseAttributionAsync(revoked.Token);
            if (life.IsLeaseAttributed || waiting.IsCompleted) throw new InvalidOperationException("prepared state signaled attribution");
            revoked.Cancel();
            try { await revokedWait; throw new InvalidOperationException("revocation ignored while awaiting attribution"); }
            catch (OperationCanceledException) { }
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            apiJournal.OnSave = value => { if (value.Phase == "owned") { entered.TrySetResult(); saveBlock.Wait(); } };
            apiBackend.Current = lease;
            Task attribution = Task.Run(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (life.IsLeaseAttributed || waiting.IsCompleted) throw new InvalidOperationException("attribution published before durable journal");
            saveBlock.Set(); await attribution; await waiting.WaitAsync(TimeSpan.FromSeconds(5));
            if (!life.IsLeaseAttributed || apiJournal.Value?.Phase != "owned") throw new InvalidOperationException("owned state not published");
            try { await life.WaitForLeaseAttributionAsync(revoked.Token); throw new InvalidOperationException("revocation ignored after attribution"); }
            catch (OperationCanceledException) { }
            apiBackend.Current = lease with { Obtained = now + 1 };
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None), "tap_dhcp_lease_changed");
            if (life.IsLeaseAttributed) throw new InvalidOperationException("divergent lease remained attributed");
            await ExpectFailure(() => life.WaitForLeaseAttributionAsync(CancellationToken.None), "tap_dhcp_attribution_unavailable");
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (apiBackend.Calls != 0 || apiJournal.Value?.Phase != "owned") throw new InvalidOperationException("divergence released or erased journal");
        }
        var writeFailureJournal = new Journal(); var writeFailureBackend = new Backend(writeFailureJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(writeFailureBackend, writeFailureJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            Task waiting = life.WaitForLeaseAttributionAsync(CancellationToken.None);
            writeFailureJournal.OnSave = value => { if (value.Phase == "owned") throw new IOException("fixture journal failure"); };
            writeFailureBackend.Current = lease;
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None), "fixture journal failure");
            await ExpectFailure(() => waiting, "tap_dhcp_attribution_unavailable");
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (life.IsLeaseAttributed || writeFailureBackend.Calls != 0 || writeFailureJournal.Value?.Phase != "prepared")
                throw new InvalidOperationException("failed journal published or released ownership");
        }
        var noAttributionJournal = new Journal(); var noAttributionBackend = new Backend(noAttributionJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(noAttributionBackend, noAttributionJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            Task waiting = life.WaitForLeaseAttributionAsync(CancellationToken.None);
            noAttributionBackend.Current = cleared;
            await life.CleanupAsync(CancellationToken.None);
            await ExpectFailure(() => waiting, "tap_dhcp_attribution_unavailable");
            if (life.IsLeaseAttributed || noAttributionBackend.Calls != 0) throw new InvalidOperationException("empty cleanup signaled attribution");
        }
        var closedJournal = new Journal(); var closedBackend = new Backend(closedJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(closedBackend, closedJournal))
        using (var blockedSave = new ManualResetEventSlim())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            closedJournal.OnSave = value => { if (value.Phase == "owned") { entered.TrySetResult(); blockedSave.Wait(); } };
            closedBackend.Current = lease;
            Task waiting = life.WaitForLeaseAttributionAsync(CancellationToken.None);
            Task observation = Task.Run(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            life.Dispose();
            await ExpectFailure(() => waiting, "tap_dhcp_attribution_unavailable");
            blockedSave.Set(); await observation;
            if (life.IsLeaseAttributed || closedBackend.Calls != 0) throw new InvalidOperationException("closed lifecycle republished attribution");
        }
        // A complete address/route snapshot can precede Windows' DNS update.
        var dnsClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var lateDnsJournal = new Journal(); var lateDnsBackend = new Backend(lateDnsJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(lateDnsBackend, lateDnsJournal, dnsClock))
        {
            await life.BeginAsync(binding, 11, session, dnsClock.GetUtcNow(), CancellationToken.None);
            lateDnsBackend.Current = lease with { Dns = [] };
            await life.ObserveAsync(dnsClock.GetUtcNow(), CancellationToken.None);
            if (lateDnsJournal.Value?.Phase != "prepared") throw new InvalidOperationException("DNS-free first snapshot attributed prematurely");
            dnsClock.Advance(TimeSpan.FromSeconds(1)); lateDnsBackend.Current = lease;
            await life.ObserveAsync(dnsClock.GetUtcNow(), CancellationToken.None);
            if (lateDnsJournal.Value?.Lease?.Dns.SequenceEqual(lease.Dns) != true) throw new InvalidOperationException("late DNS not included in lease");
            await life.CleanupAsync(CancellationToken.None);
            if (lateDnsBackend.Calls != 1) throw new InvalidOperationException("converged lease not released");
        }
        string canonicalRoot = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "tap-dhcp-canonical-fixture"));
        int creates = 0, checks = 0;
        TapDhcpProtectedJournal.PrepareRoot(canonicalRoot, canonicalRoot, _ => false,
            path => { if (path != canonicalRoot) throw new InvalidOperationException("wrong directory"); creates++; }, _ => checks++);
        if (creates != 1 || checks != 1) throw new InvalidOperationException("missing canonical root not prepared and validated");
        try
        {
            TapDhcpProtectedJournal.PrepareRoot(canonicalRoot + "-foreign", canonicalRoot, _ => false, _ => creates++, _ => checks++);
            throw new InvalidOperationException("noncanonical missing root created");
        }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_journal_path_invalid") { }
        if (creates != 1 || checks != 1) throw new InvalidOperationException("foreign root triggered filesystem action");
        try
        {
            TapDhcpProtectedJournal.PrepareRoot(canonicalRoot, canonicalRoot, _ => true, _ => creates++,
                _ => throw new InvalidDataException("fixture untrusted ACL"));
            throw new InvalidOperationException("existing untrusted directory accepted");
        }
        catch (InvalidDataException error) when (error.Message == "fixture untrusted ACL") { }
        if (creates != 1) throw new InvalidOperationException("existing untrusted root repaired automatically");
        // The captured lease may be acquired after the caller sampled its clock.
        var clock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var clockJournal = new Journal(); var clockBackend = new Backend(clockJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(clockBackend, clockJournal, clock))
        {
            await life.BeginAsync(binding, 11, session, clock.GetUtcNow(), CancellationToken.None);
            clockBackend.Current = lease with { Obtained = now + 1 };
            clockBackend.OnCapture = () => clock.Advance(TimeSpan.FromSeconds(2));
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (clockJournal.Value?.Phase != "owned") throw new InvalidOperationException("post-capture clock did not establish the lease");
        }
        Console.WriteLine("PASS post-capture DHCP clock");
        // Windows address and registry observations are not an atomic snapshot.
        var settlingJournal = new Journal(); var settlingBackend = new Backend(settlingJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(settlingBackend, settlingJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            settlingBackend.Current = cleared with { RegistryAddress = lease.Address };
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (settlingJournal.Value?.Phase != "prepared" || settlingBackend.Calls != 0) throw new InvalidOperationException("partial observation was claimed");
            settlingBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (settlingJournal.Value?.Phase != "owned") throw new InvalidOperationException("stable lease not claimed after convergence");
        }
        Console.WriteLine("PASS bounded DHCP convergence");
        foreach (string change in new[] { "gateway", "ipv6", "renewal" })
        {
            var monitorJournal = new Journal(); var monitorBackend = new Backend(monitorJournal, clean, cleared);
            using var life = new TapDhcpLeaseLifecycle(monitorBackend, monitorJournal);
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            monitorBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (change == "gateway") monitorBackend.OnCapture = () => throw new InvalidDataException("tap_dhcp_foreign_address_or_gateway");
            if (change == "ipv6") monitorBackend.Current = lease with { Ipv6LinkLocal = ["2001:db8::1"] };
            if (change == "renewal") monitorBackend.Current = lease with { Obtained = now + 1, Expires = now + 3601 };
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None),
                change == "renewal" ? "tap_dhcp_lease_changed" : "tap_dhcp_foreign_address_or_gateway");
            monitorBackend.OnCapture = null; monitorBackend.Current = lease;
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (monitorBackend.Calls != 0 || monitorJournal.Value?.Phase != "owned")
                throw new InvalidOperationException("uncertain observation released or journal changed");
        }
        var ownedClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var ownedClockJournal = new Journal(); var ownedClockBackend = new Backend(ownedClockJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(ownedClockBackend, ownedClockJournal, ownedClock))
        {
            await life.BeginAsync(binding, 11, session, ownedClock.GetUtcNow(), CancellationToken.None);
            ownedClockBackend.Current = lease;
            await life.ObserveAsync(ownedClock.GetUtcNow(), CancellationToken.None);
            ownedClock.Advance(TimeSpan.FromSeconds(31));
            await life.ObserveAsync(ownedClock.GetUtcNow(), CancellationToken.None);
            if (ownedClockJournal.Value?.Phase != "owned" || ownedClockBackend.Calls != 0)
                throw new InvalidOperationException("monitor reapplied acquisition timeout to owned lease");
        }
        var ownedCancelJournal = new Journal(); var ownedCancelBackend = new Backend(ownedCancelJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(ownedCancelBackend, ownedCancelJournal))
        using (var cancel = new CancellationTokenSource())
        using (var blocked = new ManualResetEventSlim())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            ownedCancelBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            ownedCancelBackend.CaptureBlock = blocked;
            Task observation = life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), cancel.Token);
            await ownedCancelBackend.CaptureEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cancel.Cancel();
            try { await observation; throw new InvalidOperationException("owned observation ignored cancellation"); }
            catch (OperationCanceledException) { }
            blocked.Set();
            await ownedCancelBackend.CaptureFinished.Task.WaitAsync(TimeSpan.FromSeconds(5));
            ownedCancelBackend.CaptureBlock = null;
            if (ownedCancelBackend.Calls != 0 || ownedCancelJournal.Value?.Phase != "owned")
                throw new InvalidOperationException("cancelled observation changed state");
            await life.CleanupAsync(CancellationToken.None);
            if (ownedCancelBackend.Calls != 1) throw new InvalidOperationException("confirmed cleanup failed after ordinary cancellation");
        }
        foreach (string late in new[] { "divergence", "exception", "pending", "timeout" })
        {
            var lateJournal = new Journal(); var lateBackend = new Backend(lateJournal, clean, cleared);
            using var life = new TapDhcpLeaseLifecycle(lateBackend, lateJournal);
            using var cancel = new CancellationTokenSource();
            using var blocked = new ManualResetEventSlim();
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            lateBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            lateBackend.CaptureBlock = blocked;
            Task observation = life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), cancel.Token);
            await lateBackend.CaptureEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (late == "timeout")
                await ExpectFailure(() => observation.WaitAsync(TimeSpan.FromSeconds(12)), "tap_dhcp_observation_timeout");
            else
            {
                cancel.Cancel();
                try { await observation; throw new InvalidOperationException("late capture did not cancel its wait"); }
                catch (OperationCanceledException) { }
            }
            if (late == "pending" || late == "timeout")
            {
                await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
                if (lateBackend.Calls != 0 || lateJournal.Value?.Phase != "owned") throw new InvalidOperationException("undrained observation released");
            }
            if (late == "divergence") lateBackend.Current = lease with { Expires = lease.Expires + 1 };
            if (late == "exception") lateBackend.OnCaptureAfterWait = () => throw new IOException("late capture failure");
            blocked.Set();
            await lateBackend.CaptureFinished.Task.WaitAsync(TimeSpan.FromSeconds(5));
            lateBackend.Current = lease; lateBackend.OnCaptureAfterWait = null; lateBackend.CaptureBlock = null;
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (lateBackend.Calls != 0 || lateJournal.Value?.Phase != "owned") throw new InvalidOperationException("late uncertainty released or erased journal");
        }
        foreach (bool cancelDrain in new[] { false, true })
        {
            var concurrentJournal = new Journal(); var concurrentBackend = new Backend(concurrentJournal, clean, cleared);
            using var life = new TapDhcpLeaseLifecycle(concurrentBackend, concurrentJournal);
            using var blocked = new ManualResetEventSlim();
            using var cleanupStop = new CancellationTokenSource();
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            concurrentBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            concurrentBackend.CaptureBlock = blocked;
            Task observation = life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await concurrentBackend.CaptureEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Task cleanup = life.CleanupAsync(cleanupStop.Token);
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (cleanup.IsCompleted || concurrentBackend.Calls != 0) throw new InvalidOperationException("cleanup passed an active observation");
            if (cancelDrain)
            {
                cleanupStop.Cancel();
                try { await cleanup; throw new InvalidOperationException("cleanup ignored cancellation"); }
                catch (OperationCanceledException) { }
            }
            blocked.Set();
            await observation.WaitAsync(TimeSpan.FromSeconds(5));
            concurrentBackend.CaptureBlock = null;
            if (cancelDrain)
            {
                await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
                if (concurrentBackend.Calls != 0 || concurrentJournal.Value?.Phase != "owned") throw new InvalidOperationException("cancelled drain released");
            }
            else
            {
                await cleanup.WaitAsync(TimeSpan.FromSeconds(5));
                if (concurrentBackend.Calls != 1) throw new InvalidOperationException("completed observation did not allow cleanup");
            }
        }
        var preparedLateJournal = new Journal(); var preparedLateBackend = new Backend(preparedLateJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(preparedLateBackend, preparedLateJournal))
        using (var cancel = new CancellationTokenSource())
        using (var blocked = new ManualResetEventSlim())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            preparedLateBackend.Current = cleared; preparedLateBackend.CaptureBlock = blocked;
            Task observation = life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), cancel.Token);
            await preparedLateBackend.CaptureEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cancel.Cancel();
            try { await observation; throw new InvalidOperationException("prepared observation ignored cancellation"); }
            catch (OperationCanceledException) { }
            preparedLateBackend.Current = lease; blocked.Set();
            await preparedLateBackend.CaptureFinished.Task.WaitAsync(TimeSpan.FromSeconds(5));
            preparedLateBackend.Current = cleared; preparedLateBackend.CaptureBlock = null;
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (preparedLateBackend.Calls != 0 || preparedLateJournal.Value?.Phase != "prepared")
                throw new InvalidOperationException("late unattributed lease was forgotten");
        }
        var activationClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var activationJournal = new Journal(); var activationBackend = new Backend(activationJournal, clean, cleared);
        activationBackend.OnCapture = () => activationClock.Advance(TimeSpan.FromSeconds(20));
        using (var life = new TapDhcpLeaseLifecycle(activationBackend, activationJournal, activationClock))
        {
            await life.BeginAsync(binding, 11, session, activationClock.GetUtcNow(), CancellationToken.None);
            activationBackend.OnCapture = null;
            activationClock.Advance(TimeSpan.FromSeconds(20));
            activationBackend.Current = lease with { Obtained = now + 40 };
            await life.ObserveAsync(activationClock.GetUtcNow(), CancellationToken.None);
            if (activationJournal.Value?.Phase != "owned") throw new InvalidOperationException("pre-media time consumed DHCP budget");
        }
        var noDnsClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var noDnsJournal = new Journal(); var noDnsBackend = new Backend(noDnsJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(noDnsBackend, noDnsJournal, noDnsClock))
        {
            await life.BeginAsync(binding, 11, session, noDnsClock.GetUtcNow(), CancellationToken.None);
            noDnsBackend.Current = lease with { Dns = [] };
            await life.ObserveAsync(noDnsClock.GetUtcNow(), CancellationToken.None);
            noDnsClock.Advance(TimeSpan.FromSeconds(2));
            await life.ObserveAsync(noDnsClock.GetUtcNow(), CancellationToken.None);
            if (noDnsJournal.Value?.Phase != "owned" || noDnsJournal.Value.Lease!.Dns.Length != 0) throw new InvalidOperationException("stable lease without DNS refused");
            await life.CleanupAsync(CancellationToken.None);
            if (noDnsBackend.Calls != 1) throw new InvalidOperationException("stable DNS-free lease not released");
        }
        var uncertainClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var uncertainJournal = new Journal(); var uncertainBackend = new Backend(uncertainJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(uncertainBackend, uncertainJournal, uncertainClock))
        {
            await life.BeginAsync(binding, 11, session, uncertainClock.GetUtcNow(), CancellationToken.None);
            uncertainBackend.Current = lease with { Dns = [] };
            await life.ObserveAsync(uncertainClock.GetUtcNow(), CancellationToken.None);
            using var cancel = new CancellationTokenSource(); cancel.Cancel();
            try { await life.ObserveAsync(uncertainClock.GetUtcNow(), cancel.Token); throw new InvalidOperationException("cancel ignored"); }
            catch (OperationCanceledException) { }
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_unattributed_lease");
            uncertainBackend.Current = lease with { Dns = [], Address = "192.0.2.11", RegistryAddress = "192.0.2.11" };
            await ExpectFailure(() => life.ObserveAsync(uncertainClock.GetUtcNow(), CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (uncertainBackend.Calls != 0 || uncertainJournal.Value?.Phase != "prepared") throw new InvalidOperationException("uncertain state released");
        }
        var afterQuietClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var afterQuietJournal = new Journal(); var afterQuietBackend = new Backend(afterQuietJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(afterQuietBackend, afterQuietJournal, afterQuietClock))
        {
            await life.BeginAsync(binding, 11, session, afterQuietClock.GetUtcNow(), CancellationToken.None);
            afterQuietBackend.Current = lease with { Dns = [] };
            await life.ObserveAsync(afterQuietClock.GetUtcNow(), CancellationToken.None);
            afterQuietClock.Advance(TimeSpan.FromSeconds(2));
            await life.ObserveAsync(afterQuietClock.GetUtcNow(), CancellationToken.None);
            afterQuietBackend.Current = lease;
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_lease_changed");
            if (afterQuietBackend.Calls != 0 || afterQuietJournal.Value?.Phase != "owned") throw new InvalidOperationException("late DNS divergence released");
        }
        var routesJournal = new Journal(); var routesBackend = new Backend(routesJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(routesBackend, routesJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            routesBackend.Current = lease with { Routes = common };
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (routesJournal.Value?.Phase != "prepared") throw new InvalidOperationException("lease claimed before connected routes converged");
            routesBackend.Current = lease;
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (routesJournal.Value?.Phase != "owned") throw new InvalidOperationException("complete lease was not observed");
        }
        var timeoutClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var timeoutJournal = new Journal(); var timeoutBackend = new Backend(timeoutJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(timeoutBackend, timeoutJournal, timeoutClock))
        {
            await life.BeginAsync(binding, 11, session, timeoutClock.GetUtcNow(), CancellationToken.None);
            timeoutBackend.Current = cleared with { RegistryAddress = lease.Address };
            await life.ObserveAsync(timeoutClock.GetUtcNow(), CancellationToken.None);
            timeoutClock.Advance(TimeSpan.FromSeconds(31));
            await ExpectFailure(() => life.ObserveAsync(timeoutClock.GetUtcNow(), CancellationToken.None), "tap_dhcp_acquisition_timeout");
            if (timeoutJournal.Value?.Phase != "prepared" || timeoutBackend.Calls != 0) throw new InvalidOperationException("timeout touched the lease");
        }
        var rollbackClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
        var rollbackJournal = new Journal(); var rollbackBackend = new Backend(rollbackJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(rollbackBackend, rollbackJournal, rollbackClock))
        {
            await life.BeginAsync(binding, 11, session, rollbackClock.GetUtcNow(), CancellationToken.None);
            rollbackBackend.Current = cleared with { RegistryAddress = lease.Address };
            await life.ObserveAsync(rollbackClock.GetUtcNow(), CancellationToken.None);
            rollbackClock.Advance(TimeSpan.FromSeconds(31)); rollbackClock.ShiftUtc(TimeSpan.FromHours(-1));
            await ExpectFailure(() => life.ObserveAsync(rollbackClock.GetUtcNow(), CancellationToken.None), "tap_dhcp_acquisition_timeout");
            if (rollbackBackend.Calls != 0 || rollbackJournal.Value?.Phase != "prepared") throw new InvalidOperationException("wall-clock rollback defeated convergence timeout");
        }
        foreach (bool mediaUp in new[] { false, true })
        {
            var lateClock = new FixtureClock(DateTimeOffset.FromUnixTimeSeconds(now));
            var lateJournal = new Journal(); var lateBackend = new Backend(lateJournal, clean, cleared);
            using var life = new TapDhcpLeaseLifecycle(lateBackend, lateJournal, lateClock);
            await life.BeginAsync(binding, 11, session, lateClock.GetUtcNow(), CancellationToken.None);
            lateBackend.Current = mediaUp ? cleared : clean;
            await life.ObserveAsync(lateClock.GetUtcNow(), CancellationToken.None);
            lateClock.Advance(TimeSpan.FromSeconds(31));
            lateBackend.Current = mediaUp ? lease : clean;
            await ExpectFailure(() => life.ObserveAsync(lateClock.GetUtcNow(), CancellationToken.None), "tap_dhcp_acquisition_timeout");
            if (lateJournal.Value?.Phase != "prepared" || lateBackend.Calls != 0) throw new InvalidOperationException("late state was attributed");
        }
        var foreignDuringJournal = new Journal(); var foreignDuringBackend = new Backend(foreignDuringJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(foreignDuringBackend, foreignDuringJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            foreignDuringBackend.Current = cleared with { RegistryAddress = lease.Address, Routes = [new("203.0.113.0", "255.255.255.0", "0.0.0.0", 2)] };
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None), "tap_dhcp_existing_configuration");
            if (foreignDuringBackend.Calls != 0 || foreignDuringJournal.Value?.Phase != "prepared") throw new InvalidOperationException("foreign route accepted during acquisition");
        }
        // A matching renewal-shaped change without a trustworthy provenance
        // remains ambiguous and must never trigger release.
        var renewalJournal = new Journal(); var renewalBackend = new Backend(renewalJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(renewalBackend, renewalJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now - 5), CancellationToken.None);
            renewalBackend.Current = lease with { Obtained = now - 2 };
            await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            renewalBackend.Current = lease with { Obtained = now - 1, Expires = now + 3660 };
            await ExpectFailure(() => life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None), "tap_dhcp_lease_changed");
            if (renewalJournal.Value?.Lease?.Obtained != now - 2) throw new InvalidOperationException("ambiguous renewal was attributed");
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_observation_unconfirmed");
            if (renewalBackend.Calls != 0 || renewalJournal.Value?.Phase != "owned") throw new InvalidOperationException("ambiguous renewal released");
        }
        Console.WriteLine("PASS unproven DHCP renewal remains fenced");
        TapDhcpWindowsBackend.RequireNoStaticDns([null, "", "  "]);
        foreach (object setting in new object[] { "192.0.2.53", "fec0:0:0:ffff::1", new[] { "192.0.2.53" } })
        {
            try { TapDhcpWindowsBackend.RequireNoStaticDns([setting]); throw new InvalidOperationException("static DNS accepted"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_static_dns_present") { }
        }
        TapDhcpWindowsBackend.RequireSafeAddresses([(IPAddress.Parse("169.254.1.1"), PrefixOrigin.WellKnown, 16),
            (IPAddress.Parse("fe80::1"), PrefixOrigin.WellKnown, 64)]);
        foreach (var address in new[] { (IPAddress.Parse("2001:db8::1"), PrefixOrigin.RouterAdvertisement, 64),
            (IPAddress.Parse("fe80::1"), PrefixOrigin.Manual, 64), (IPAddress.Parse("169.254.1.1"), PrefixOrigin.Manual, 16),
            (IPAddress.Parse("169.254.1.1"), PrefixOrigin.WellKnown, 24) })
        {
            try { TapDhcpWindowsBackend.RequireSafeAddresses([address]); throw new InvalidOperationException("foreign address accepted"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_foreign_address_or_gateway") { }
        }
        var journal = new Journal(); var backend = new Backend(journal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(backend, journal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            if (!journal.Events.SequenceEqual(["journal:prepared"])) throw new InvalidOperationException("No durable intent before media");
            var prepared = journal.Value!;
            backend.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            var owned = journal.Value!;
            var transition = typeof(TapDhcpProtectedJournal).GetMethod("ValidTransition", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
            bool Valid(TapDhcpJournal? a, TapDhcpJournal b) => transition.Invoke(null, [a, b]) is true;
            var started = owned with { Phase = "release_started" };
            if (!Valid(null, prepared) || !Valid(prepared, owned) || !Valid(owned, started) ||
                !Valid(started, owned with { Phase = "released" }) || Valid(owned, prepared) ||
                Valid(started, started with { Phase = "released", Lease = lease with { Address = "192.0.2.11" } }))
                throw new InvalidOperationException("Durable journal transitions accepted rollback or divergent ownership");
            await life.CleanupAsync(CancellationToken.None);
            if (journal.Value?.Phase != "released" || !journal.Events.SequenceEqual(["journal:prepared", "journal:owned", "journal:release_started", "release", "journal:released"]))
                throw new InvalidOperationException("Release or journal ordering invalid");
            backend.Current = cleared with { MediaUp = false };
            await life.CompleteAfterMediaDownAsync();
            if (journal.Value is not null || backend.Calls != 1) throw new InvalidOperationException("Completed lease not cleared");
        }

        var foreignJournal = new Journal(); var foreign = new Backend(foreignJournal, lease with { MediaUp = false }, cleared);
        using (var life = new TapDhcpLeaseLifecycle(foreign, foreignJournal))
        {
            try { await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); throw new InvalidOperationException("foreign lease accepted"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_existing_configuration") { }
            if (foreign.Calls != 0 || foreignJournal.Value is not null) throw new InvalidOperationException("foreign lease changed");
        }

        var noLeaseJournal = new Journal(); var noLease = new Backend(noLeaseJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(noLease, noLeaseJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); noLease.Current = cleared;
            await life.CleanupAsync(CancellationToken.None);
            if (noLease.Calls != 0 || noLeaseJournal.Value?.Phase != "released") throw new InvalidOperationException("empty lease invoked release");
            noLease.Current = clean; await life.CompleteAfterMediaDownAsync();
            if (noLeaseJournal.Value is not null) throw new InvalidOperationException("empty lease journal retained");
        }
        var unattributedJournal = new Journal(); var unattributed = new Backend(unattributedJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(unattributed, unattributedJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); unattributed.Current = lease;
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_unattributed_lease");
            if (unattributed.Calls != 0 || unattributedJournal.Value?.Phase != "prepared") throw new InvalidOperationException("unattributed lease changed");
        }

        var changedJournal = new Journal(); var changed = new Backend(changedJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(changed, changedJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); changed.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            changed.Current = lease with { Obtained = now + 1 };
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_lease_changed");
            if (changed.Calls != 0 || changedJournal.Value?.Phase != "owned") throw new InvalidOperationException("divergent lease released");
        }
        using (var restart = new TapDhcpLeaseLifecycle(changed, changedJournal))
        {
            try { await restart.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); throw new InvalidOperationException("unresolved journal accepted"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_previous_journal_unresolved") { }
        }
        var foreignV6Journal = new Journal(); var foreignV6 = new Backend(foreignV6Journal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(foreignV6, foreignV6Journal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            foreignV6.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            foreignV6.Current = lease with { Ipv6LinkLocal = ["2001:db8::1"] };
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_foreign_address_or_gateway");
            if (foreignV6.Calls != 0 || foreignV6Journal.Value?.Phase != "owned")
                throw new InvalidOperationException("routable IPv6 did not fence release");
        }

        var windowsJournal = new Journal(); var windows = new Backend(windowsJournal, clean,
            cleared with { Dns = ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"] });
        using (var life = new TapDhcpLeaseLifecycle(windows, windowsJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); windows.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            windows.Current = lease with { Dns = ["192.0.2.1", "fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"] };
            await life.CleanupAsync(CancellationToken.None);
            if (windows.Calls != 1 || windowsJournal.Value?.Phase != "released")
                throw new InvalidOperationException("Windows discovery placeholders blocked effective DNS cleanup");
            windows.Current = windows.After with { MediaUp = false };
            await life.CompleteAfterMediaDownAsync();
            if (windowsJournal.Value is not null || windows.Current.Dns.Length != 3)
                throw new InvalidOperationException("Windows discovery placeholders were not preserved");
        }
        var localV6 = new[] { new TapDhcpRoute("fe80::", "", "::", 2), new TapDhcpRoute("fe80::42", "", "::", 2),
            new TapDhcpRoute("ff00::", "255.0.0.0", "::", 2) };
        TapDhcpRoute[] Apipa(string host) => [new("169.254.0.0", "255.255.0.0", "0.0.0.0", 2),
            new(host, "255.255.255.255", "0.0.0.0", 2), new("169.254.255.255", "255.255.255.255", "0.0.0.0", 2)];
        var p0Baseline = clean with { Ipv6LinkLocal = ["fe80::42%11"], ApipaAddress = "169.254.1.1", ApipaPrefix = 16,
            Routes = [.. Apipa("169.254.1.1"), .. common, .. localV6] };
        var p0Lease = lease with { Ipv6LinkLocal = ["fe80::42%11"], Routes = [.. lease.Routes, .. localV6] };
        var p0After = cleared with { Ipv6LinkLocal = ["fe80::42%11"], ApipaAddress = "169.254.2.2", ApipaPrefix = 16,
            Dns = ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"],
            Routes = [.. Apipa("169.254.2.2"), .. common, .. localV6] };
        var p0Journal = new Journal(); var p0 = new Backend(p0Journal, p0Baseline, p0After);
        using (var life = new TapDhcpLeaseLifecycle(p0, p0Journal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            p0.Current = p0Lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await life.CleanupAsync(CancellationToken.None);
            p0.Current = p0After with { MediaUp = false };
            await life.CompleteAfterMediaDownAsync();
            if (p0Journal.Value is not null || p0.Current.Dns.Length != 3 || p0.Current.ApipaAddress != "169.254.2.2")
                throw new InvalidOperationException("P0-shaped Windows DNS or APIPA changes were not preserved");
        }
        foreach (string foreignDns in new[] { "192.0.2.99", "2001:db8::53", "fec0:0:0:ffff::4", "fec0:0:0:ffff::1%12" })
        {
            var dnsJournal = new Journal(); var dnsBackend = new Backend(dnsJournal, clean, cleared with { Dns = [foreignDns] });
            using var life = new TapDhcpLeaseLifecycle(dnsBackend, dnsJournal);
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            dnsBackend.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            try { await life.CleanupAsync(CancellationToken.None); throw new InvalidOperationException("foreign DNS accepted"); }
            catch (InvalidDataException) { }
            catch (IOException error) when (error.Message == "tap_dhcp_release_unconfirmed") { }
            if (dnsJournal.Value?.Phase != "release_started") throw new InvalidOperationException("foreign DNS lost journal");
        }

        var failedJournal = new Journal(); var failed = new Backend(failedJournal, clean, cleared) { Result = 5 };
        using (var life = new TapDhcpLeaseLifecycle(failed, failedJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); failed.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_release_failed");
            if (failedJournal.Value?.Phase != "release_started") throw new InvalidOperationException("failed release lost journal");
        }
        var notRemovedJournal = new Journal(); var notRemoved = new Backend(notRemovedJournal, clean, lease);
        using (var life = new TapDhcpLeaseLifecycle(notRemoved, notRemovedJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); notRemoved.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_release_unconfirmed");
            if (notRemoved.Calls != 1 || notRemovedJournal.Value?.Phase != "release_started")
                throw new InvalidOperationException("zero return code accepted without removal");
        }
        var changedRouteJournal = new Journal(); var changedRoute = new Backend(changedRouteJournal, clean,
            cleared with { ApipaAddress = "169.254.1.1", ApipaPrefix = 16,
                Routes = [.. common, new("169.254.1.1", "255.255.255.255", "0.0.0.0", 2)] });
        using (var life = new TapDhcpLeaseLifecycle(changedRoute, changedRouteJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); changedRoute.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await life.CleanupAsync(CancellationToken.None);
            if (changedRouteJournal.Value?.Phase != "released") throw new InvalidOperationException("regenerated APIPA route blocked cleanup");
        }
        var afterDownJournal = new Journal(); var afterDown = new Backend(afterDownJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(afterDown, afterDownJournal))
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            afterDown.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await life.CleanupAsync(CancellationToken.None);
            afterDown.Current = clean with { ApipaAddress = "169.254.1.1", ApipaPrefix = 16,
                Routes = [.. common, new("169.254.1.1", "255.255.255.255", "0.0.0.0", 2)] };
            await life.CompleteAfterMediaDownAsync();
            if (afterDownJournal.Value is not null) throw new InvalidOperationException("valid post-media APIPA route blocked cleanup");
        }
        foreach (var foreignRoute in new[] {
            new TapDhcpRoute("169.254.99.99", "255.255.255.255", "0.0.0.0", 2),
            new TapDhcpRoute("169.254.0.0", "255.255.0.0", "192.0.2.1", 2),
            new TapDhcpRoute("169.254.1.1", "255.255.255.0", "0.0.0.0", 2),
            new TapDhcpRoute("203.0.113.0", "255.255.255.0", "0.0.0.0", 2),
            new TapDhcpRoute("255.255.255.255", "255.255.255.255", "192.0.2.1", 2),
            new TapDhcpRoute("224.0.0.0", "240.0.0.0", "0.0.0.0", 3),
            new TapDhcpRoute("fe80::2", "", "::", 2) })
        {
            var routeJournal = new Journal(); var routeBackend = new Backend(routeJournal, clean,
                cleared with { ApipaAddress = "169.254.1.1", ApipaPrefix = 16, Ipv6LinkLocal = ["fe80::1"], Routes = [.. common, foreignRoute] });
            using var life = new TapDhcpLeaseLifecycle(routeBackend, routeJournal);
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            routeBackend.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            await ExpectFailure(() => life.CleanupAsync(CancellationToken.None), "tap_dhcp_release_unconfirmed");
            if (routeJournal.Value?.Phase != "release_started") throw new InvalidOperationException("foreign route lost journal");
        }
        var delayedJournal = new Journal(); var delayed = new Backend(delayedJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(delayed, delayedJournal))
        using (var block = new ManualResetEventSlim())
        using (var cancel = new CancellationTokenSource())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            delayed.Current = lease; delayed.CaptureBlock = block;
            Task observation = life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), cancel.Token);
            await delayed.CaptureEntered.Task.WaitAsync(TimeSpan.FromSeconds(5)); cancel.Cancel();
            try { await observation; throw new InvalidOperationException("cancelled observation succeeded"); }
            catch (OperationCanceledException) { }
            block.Set(); await delayed.CaptureFinished.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (delayedJournal.Value?.Phase != "prepared" || delayed.Calls != 0)
                throw new InvalidOperationException("late observation changed journal after cancellation");
        }
        var interruptedJournal = new Journal(); var interrupted = new Backend(interruptedJournal, clean, cleared);
        using (var life = new TapDhcpLeaseLifecycle(interrupted, interruptedJournal))
        using (var block = new ManualResetEventSlim())
        using (var cancel = new CancellationTokenSource())
        {
            await life.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            interrupted.Current = lease; await life.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None);
            interrupted.ReleaseBlock = block;
            Task release = life.CleanupAsync(cancel.Token);
            await interrupted.ReleaseEntered.Task.WaitAsync(TimeSpan.FromSeconds(5)); cancel.Cancel();
            try { await release; throw new InvalidOperationException("interrupted release succeeded"); }
            catch (OperationCanceledException) { }
            if (interruptedJournal.Value?.Phase != "release_started") throw new InvalidOperationException("interrupted release journal lost");
            block.Set(); await interrupted.ReleaseFinished.Task.WaitAsync(TimeSpan.FromSeconds(5));
            using var restart = new TapDhcpLeaseLifecycle(interrupted, interruptedJournal);
            try { await restart.BeginAsync(binding, 11, session, DateTimeOffset.FromUnixTimeSeconds(now), CancellationToken.None); throw new InvalidOperationException("late release fence missing"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_previous_journal_unresolved") { }
        }
        var status = new ActiveSessionStatus("fixture", "kermaria", "org", "hub", null);
        status.End(new AggregateException(new OperationCanceledException(),
            new TapDhcpCleanupException("tap_dhcp_windows_ipv6_dns_unconfirmed", new IOException())), true);
        if (status.Read("Faulted").DisconnectReason != "tap_dhcp_windows_ipv6_dns_unconfirmed")
            throw new InvalidOperationException("specific Windows DNS cleanup uncertainty was lost");
        var securityStatus = new ActiveSessionStatus("fixture", "kermaria", "org", "hub", null);
        securityStatus.End(new AggregateException(new System.Security.Authentication.AuthenticationException(),
            new TapDhcpCleanupException("tap_dhcp_windows_ipv6_dns_unconfirmed", new IOException())), false);
        if (securityStatus.Read("Faulted").DisconnectReason != "cleanup_unconfirmed")
            throw new InvalidOperationException("concurrent security failure was masked");

        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new L3ControllerLab(async (ready, stop) =>
        {
            ready(true); running.TrySetResult();
            try { await Task.Delay(Timeout.Infinite, stop); }
            catch (OperationCanceledException error) when (stop.IsCancellationRequested)
            { throw new AggregateException(error, new TapDhcpCleanupException("tap_dhcp_cleanup_unconfirmed", new IOException())); }
        }, _ => { });
        controller.Execute("Connect", true); await running.Task.WaitAsync(TimeSpan.FromSeconds(5));
        controller.Execute("Disconnect", true);
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            while (controller.Status != L3ControlState.Faulted) await Task.Delay(10, timeout.Token);
        await controller.StopAsync();
        Console.WriteLine("PASS TAP DHCP ownership, effective DNS, APIPA, foreign refusal and restart fence (fixtures)");
    }
}
