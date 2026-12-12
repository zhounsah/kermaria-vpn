using Kermaria.Sstp;

// LAB_ONLY: all session/authority/evidence/native adapters below are doubles.
// No native dial, certificate, credentials, interface or route is used.
int passed = 0;
async Task Test(string name, Func<Task> body)
{
    await body();
    passed++;
    Console.WriteLine($"PASS {name}");
}
static void Check(bool value) { if (!value) throw new InvalidOperationException("Échec de régression SSTP LAB_ONLY"); }
static async Task Candidate(Bench b)
{
    var result = await b.Cycle.ConnectAsync();
    Check(result.Phase == SstpLifecyclePhase.QualifiedCandidate && !result.LaunchEnabled && result.Connection == SstpConnectionState.Unknown);
}
static async Task Terminal(Bench b, SstpLifecyclePhase phase, SstpLifecycleReason reason, int hangs = 1)
{
    var result = await b.Cycle.Completion.WaitAsync(TimeSpan.FromSeconds(5));
    Check(result.Phase == phase && result.Reason == reason && !result.LaunchEnabled && result.Connection == SstpConnectionState.Unknown);
    Check(b.Native.Hangs == hangs && b.Native.Starts == 1);
    Check(await b.Cycle.StopAsync() == result);
    Check((await b.Cycle.ConnectAsync()).Phase == phase && b.Native.Starts == 1 && b.Native.Hangs == hangs);
}

try
{
    await Test("autorité révoquée après candidat : arrêt sans demande opérateur", async () =>
    {
        var b = new Bench(fast: true); await Candidate(b); b.Lease.Current = false;
        await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.AuthorityRejected);
        Check(b.Lease.Disposed && b.Native.Releases == 1);
    });
    await Test("perte de propriété : quarantaine sans hangup", async () =>
    {
        var b = new Bench(); await Candidate(b); b.Lease.Owns = false;
        Check((await b.Cycle.RevalidateAsync()).Phase == SstpLifecyclePhase.Quarantine);
        await Terminal(b, SstpLifecyclePhase.Quarantine, SstpLifecycleReason.OwnershipUncertain, hangs: 0);
        Check(!b.Lease.Disposed && b.Native.Releases == 0);
    });
    await Test("callback terminal après retour du candidat", async () =>
    {
        var b = new Bench(fast: true); await Candidate(b); b.Native.Callback!(new(0, 691));
        await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.NativeFailure);
        Check((await b.Cycle.Completion).NativeError == 691);
    });
    await Test("annulation du jeton après retour du candidat", async () =>
    {
        var b = new Bench(); using var cancellation = new CancellationTokenSource();
        Check((await b.Cycle.ConnectAsync(cancellation.Token)).Phase == SstpLifecyclePhase.QualifiedCandidate);
        cancellation.Cancel(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.Cancelled);
    });
    foreach (var status in new[] { new DialStatus(5, 0, 0), new(0, SstpDialLifecycle.Disconnected, 0),
        new(0, SstpDialLifecycle.Connected, 691), new(0, 0x1000, 0), new(0, 1, 0) })
        await Test("statut OS perdu ou interactif après candidat", async () =>
        {
            var b = new Bench(); await Candidate(b); b.Native.CurrentStatus = status;
            await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.NativeFailure);
        });
    foreach (var projection in new[] { new DialProjection(6, false, 0, 0),
        new DialProjection(0, true, 0, 0x0afefe03) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13 },
        new DialProjection(0, true, 0, 0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 25 },
        new DialProjection(0, true, 0, 0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13, Multilink = true } })
        await Test("projection changée : aucune réadoption", async () =>
        {
            var b = new Bench(); await Candidate(b); b.Native.CurrentProjection = projection;
            await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.EvidenceRejected);
        });
    foreach (int fault in Enumerable.Range(0, 7))
        await Test("dérive des preuves session/routes/DNS", async () =>
        {
            var b = new Bench(); await Candidate(b); b.Evidence.Fault = fault;
            await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.EvidenceRejected);
        });
    await Test("révocation pendant la relecture de preuves", async () =>
    {
        var b = new Bench(); await Candidate(b); b.Evidence.OnObserve = () => b.Lease.Current = false;
        await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.EvidenceRejected);
    });
    await Test("exception du fournisseur : message masqué et arrêt", async () =>
    {
        var b = new Bench(); await Candidate(b); b.Evidence.OnObserve = () => throw new InvalidOperationException("secret-fixture");
        await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.NativeFailure);
        Check(!(await b.Cycle.Completion).ToString().Contains("secret-fixture"));
    });
    await Test("nettoyage incertain persistant après révocation", async () =>
    {
        var b = new Bench(); await Candidate(b); b.Evidence.Restored = false; b.Lease.Current = false;
        await b.Cycle.RevalidateAsync(); b.Evidence.Restored = true; b.Lease.Current = true;
        await Terminal(b, SstpLifecyclePhase.Quarantine, SstpLifecycleReason.TeardownUnconfirmed);
        Check(!b.Lease.Disposed && b.Native.Releases == 1);
    });
    await Test("preuves stables : candidat inchangé puis arrêt explicite", async () =>
    {
        var b = new Bench(); await Candidate(b);
        Check((await b.Cycle.RevalidateAsync()).Phase == SstpLifecyclePhase.QualifiedCandidate && !b.Cycle.Completion.IsCompleted);
        Check(b.Evidence.Observations == 2 && b.Native.Hangs == 0);
        await b.Cycle.StopAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.None);
    });
    await Test("arrêt concurrent à une observation : sérialisation et un seul hangup", async () =>
    {
        var b = new Bench(); await Candidate(b);
        using var entered = new ManualResetEventSlim(); using var release = new ManualResetEventSlim();
        b.Evidence.OnObserve = () => { entered.Set(); Check(release.Wait(TimeSpan.FromSeconds(5))); };
        var observing = Task.Run(() => b.Cycle.RevalidateAsync());
        Check(entered.Wait(TimeSpan.FromSeconds(5)));
        var stopping = b.Cycle.StopAsync(); Check(!stopping.IsCompleted && b.Native.Hangs == 0);
        release.Set(); await Task.WhenAll(observing, stopping);
        await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.Cancelled);
        Check(b.Native.Releases == 1 && b.Lease.Disposed);
    });
    await Test("intervalle de surveillance borné", () =>
    {
        foreach (var interval in new[] { TimeSpan.Zero, TimeSpan.FromMilliseconds(9), TimeSpan.FromSeconds(2) })
            Check(!(new DialTiming(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1))
                { SupervisionInterval = interval }).IsValid);
        return Task.CompletedTask;
    });
    await Test("horloge de temporisation défaillante : arrêt du candidat", async () =>
    {
        var b = new Bench(clock: new BadTimerClock()); await Candidate(b);
        await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.NativeFailure);
    });
    await Test("preuve trop lente : observation périmée refusée", async () =>
    {
        var clock = new AdvanceClock(); var b = new Bench(clock: clock); await Candidate(b);
        b.Evidence.OnObserve = () => clock.Advance(TimeSpan.FromSeconds(1));
        await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.Deadline);
    });
    await Test("propriété perdue pendant la surveillance : aucune suppression", async () =>
    {
        var b = new Bench(); await Candidate(b); b.Evidence.OnObserve = () => b.Lease.Owns = false;
        await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Quarantine, SstpLifecycleReason.OwnershipUncertain, hangs: 0);
    });
    await Test("statut changé pendant les preuves de surveillance", async () =>
    {
        var b = new Bench(); await Candidate(b);
        b.Evidence.OnObserve = () => b.Native.CurrentStatus = new(0, SstpDialLifecycle.Disconnected, 0);
        await b.Cycle.RevalidateAsync(); await Terminal(b, SstpLifecyclePhase.Stopped, SstpLifecycleReason.EvidenceRejected);
    });
    Console.WriteLine($"PASS : {passed} scénarios SSTP sur doubles ; zéro dial/hangup natif, aucun tunnel.");
    return 0;
}
catch (Exception e)
{
    Console.Error.WriteLine($"FAIL : {e.GetType().Name}, scénarios terminés={passed} ; détails masqués.");
    return 1;
}

sealed class Bench
{
    internal readonly Lease Lease = new();
    internal readonly Adapter Native = new();
    internal readonly Evidence Evidence = new();
    internal readonly SstpDialLifecycle Cycle;
    internal Bench(bool fast = false, TimeProvider? clock = null) => Cycle = new(new Authority(Lease), Native, Evidence,
        new(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(1), TimeSpan.FromMilliseconds(100))
        { SupervisionInterval = fast ? TimeSpan.FromMilliseconds(10) : TimeSpan.FromSeconds(1) }, clock);
}
sealed class BadTimerClock : TimeProvider
{
    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        => throw new InvalidOperationException("secret-fixture");
}
sealed class AdvanceClock : TimeProvider
{
    private long timestamp;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => timestamp;
    internal void Advance(TimeSpan duration) => timestamp += duration.Ticks;
}
sealed class Authority(Lease lease) : IDialAuthority
{
    public ValueTask<DialAuthorityLease?> AcquireAsync(CancellationToken cancellationToken) => ValueTask.FromResult<DialAuthorityLease?>(lease);
}
sealed class Lease : DialAuthorityLease
{
    internal volatile bool Current = true, Owns = true;
    internal bool Disposed;
    internal override SstpInspectionRequest Request { get; } = new() {
        Scope = "LAB_ONLY", ApprovalReference = "DEV-fixture", PhonebookPath = @"C:\LAB_ONLY\fixture.pbk",
        PhonebookSha256 = new string('A', 64), EntryName = "LAB_ONLY-fixture", EntryId = Guid.NewGuid(), ApprovedDevHost = "sstp.dev.invalid" };
    internal override Guid SessionId { get; } = Guid.NewGuid();
    internal override Guid PolicyId { get; } = Guid.NewGuid();
    internal override RouteSnapshotRequest Routes { get; } = new(42, 7, Prefix());
    private static PrivateIpv4Prefix Prefix()
    {
        if (!PrivateIpv4Prefix.TryParse("10.254.254.0/24", out var prefix)) throw new InvalidOperationException();
        return prefix!;
    }
    internal override uint ApprovedEapTypeId => 13;
    internal override bool IsCurrent => Current;
    internal override bool OwnsExclusiveConnection => Owns;
    public override void Dispose() => Disposed = true;
}
sealed class Adapter : IRasDialAdapter
{
    internal int Starts, Hangs, Releases;
    internal bool Hanging;
    internal Action<DialNotice>? Callback;
    internal DialStatus CurrentStatus = new(0, SstpDialLifecycle.Connected, 0);
    internal DialProjection CurrentProjection = new(0, true, 0, 0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13 };
    public DialStart Start(DialAuthorityLease lease, Action<DialNotice> callback) { Starts++; Callback = callback; return new(0, 123, DialOwnership.Exclusive); }
    public DialStatus Status(nint handle) => Hanging ? new(6, 0, 0) : CurrentStatus;
    public DialProjection Projection(nint handle) => CurrentProjection;
    public uint HangUp(nint handle) { Hangs++; Hanging = true; return 0; }
    public void ReleaseAfterTeardown() => Releases++;
}
sealed class Evidence : ISessionEvidence
{
    internal int Fault = -1, Observations;
    internal bool Restored = true;
    internal Action? OnObserve;
    public bool CaptureBaseline(DialAuthorityLease lease) => true;
    public SessionRouteEvidence? Observe(DialAuthorityLease lease, nint handle, DialProjection projection)
    {
        Observations++; OnObserve?.Invoke();
        return new() {
            ConnectionHandle = handle, SessionId = Fault == 0 ? Guid.NewGuid() : lease.SessionId,
            PolicyId = Fault == 1 ? Guid.NewGuid() : lease.PolicyId,
            InterfaceLuid = Fault == 2 ? 43u : 42u, InterfaceIndex = 7, ClientIpv4 = projection.ClientIpv4,
            SstpTransportVerified = Fault != 3, BaselineReconciled = Fault != 4, Ipv6AndDnsPolicyVerified = Fault != 5,
            Rows = Fault == 6 ? [] : [new(42, 7, 0x0afefe00, 24, 0, 3, uint.MaxValue, false)] };
    }
    public bool ConfirmRoutesRestored(DialAuthorityLease lease) => Restored;
}
