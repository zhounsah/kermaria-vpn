using System.IO;
using System.Net;
using System.Buffers.Binary;
using Kermaria.Agent;

internal static class SessionOrchestratorLabTests
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] Mac = [2, 0, 0, 0, 0, 1];
    private sealed class Control(List<string> events) : ISessionControlLab
    {
        internal DriverIdentityLab Before = Identity(5), Bound = Identity(5);
        internal Action? OnQuery, OnBind;
        internal bool FailBind;
        public void VerifyCapabilities() => events.Add("caps");
        public DriverIdentityLab QueryIdentity(ulong luid) { events.Add("query"); OnQuery?.Invoke(); return Before; }
        public DriverIdentityLab BindIdentity(ulong luid)
        { events.Add("bind"); OnBind?.Invoke(); if (FailBind) throw new IOException("bind refused"); return Bound; }
        public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl)
        {
            events.Add("activate");
            var request = proposal.BeginActivate(ttl);
            Check(request.AsSpan(0, 4).SequenceEqual("KVA1"u8), "activation request");
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 500);
            proposal.AcceptResponse(response);
        }
        public void RevokeLease(SessionLeaseProtocolLab proposal)
        { events.Add("revoke"); Check(proposal.Revoke().AsSpan(0, 4).SequenceEqual("KVX1"u8), "revoke request"); }
        public void Dispose() => events.Add("control-close");
    }
    private sealed class Transport(List<string> events, bool failClose = false) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        { events.Add("transport-close"); if (failClose) throw new IOException("close failed"); return ValueTask.CompletedTask; }
    }
    private sealed class SlowTransport : IAsyncDisposable
    {
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Finish = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async ValueTask DisposeAsync() { Started.SetResult(); await Finish.Task; }
    }
    private static DriverIdentityLab Identity(ulong generation, byte[]? id = null, byte[]? mac = null) =>
        new(42, generation, id ?? Id, mac ?? Mac);
    private static AuthorizedSessionProfileLab Profile() => new(42, Id, Mac, "org-a", "hub-a");
    // Fake connector never uses the certificates or network; this is not TLS or driver validation.
    private static QuicTransportOptionsLab Options() => new(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, 443),
        "localhost", null!, null!, new("untrusted-instance", "org-a", "hub-a", "untrusted-session", 1));
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }

    internal static async Task RunAsync()
    {
        Check(Convert.ToHexString(OrganizationTagLab.ForId("org-a")) == "2BFE08CD6E81F22940B1E39F8707FA5F", "organization tag vector");
        Check(!OrganizationTagLab.ForId("org-a").SequenceEqual(OrganizationTagLab.ForId("ORG-A")), "organization case collision");
        var list = new List<string>(); var control = new Control(list); var profile = Profile();
        var mismatchedOptions = Options() with { Binding = Options().Binding with { Organization = "org-b" } };
        await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, mismatchedOptions,
            () => throw new Exception("driver opened for wrong organization"),
            (_, _) => throw new Exception("wrong organization connected"), CancellationToken.None));
        var mutableId = (byte[])Id.Clone(); var mutableMac = (byte[])Mac.Clone();
        var immutableProfile = new AuthorizedSessionProfileLab(42, mutableId, mutableMac, "org-a", "hub-a");
        mutableId[0] = 0; mutableMac[5] = 9;
        Check(immutableProfile.Matches(Identity(5)), "profile input arrays not copied");
        var result = await SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => { list.Add("open"); return control; },
            (options, _) => {
                list.Add("admit");
                Check(options.Binding.Instance == Convert.ToHexString(Id) && options.Binding.Generation == 5 &&
                    options.Binding.Organization == "org-a" && options.Binding.Hub == "hub-a" &&
                    options.Binding.Session != "untrusted-session", "trusted binding construction");
                return Task.FromResult<IAsyncDisposable>(new Transport(list));
            }, CancellationToken.None, proposal => {
                list.Add("proposal");
                Check(proposal is not null, "lease proposal missing");
            });
        Check(result == SessionResultLab.DriverDataUnavailable && list.SequenceEqual(["open", "caps", "query", "bind", "admit", "proposal", "activate", "revoke", "control-close", "transport-close"]), "order and closure");

        foreach (var wrong in new[] { Identity(5, Enumerable.Repeat((byte)7, 16).ToArray()), Identity(5, mac: [2, 0, 0, 0, 0, 2]) })
        {
            list = []; control = new Control(list) { Before = wrong };
            await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
                (_, _) => throw new Exception("unapproved identity connected"), CancellationToken.None));
            Check(list.SequenceEqual(["caps", "query", "control-close"]), "unapproved identity held or bound");
        }
        list = []; control = new Control(list) { Bound = Identity(6) };
        await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("stale identity connected"), CancellationToken.None));
        Check(list.SequenceEqual(["caps", "query", "bind", "control-close"]), "stale generation not closed");
        list = []; control = new Control(list) { FailBind = true };
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("failed bind connected"), CancellationToken.None));
        Check(list[^1] == "control-close", "bind failure leaked control");
        list = []; control = new Control(list);
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromException<IAsyncDisposable>(new IOException("admission rejected")), CancellationToken.None,
            _ => throw new Exception("proposal before admission")));
        Check(list[^1] == "control-close", "admission failure leaked control");
        list = []; control = new Control(list);
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list, true)), CancellationToken.None));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "control leaked when transport close fails");
        list = []; control = new Control(list); var slow = new SlowTransport();
        var slowRun = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(slow), CancellationToken.None);
        await slow.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(list[^1] == "control-close" && !slowRun.IsCompleted, "control waits for QUIC shutdown");
        slow.Finish.SetResult(); await slowRun;
        using var stop = new CancellationTokenSource();
        list = []; control = new Control(list) { OnQuery = stop.Cancel };
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("cancelled request connected"), stop.Token));
        Check(list.SequenceEqual(["caps", "query", "control-close"]), "cancellation not closed");
        using var stopDuringBind = new CancellationTokenSource();
        list = []; control = new Control(list) { OnBind = stopDuringBind.Cancel };
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("cancelled bind connected"), stopDuringBind.Token));
        Check(list.SequenceEqual(["caps", "query", "bind", "control-close"]), "cancelled bind not released");
        using var stopAfterAdmission = new CancellationTokenSource();
        list = []; control = new Control(list);
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => { stopAfterAdmission.Cancel(); return Task.FromResult<IAsyncDisposable>(new Transport(list)); }, stopAfterAdmission.Token));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "cancel after admission leaked resources");
        using var stopDuringProposal = new CancellationTokenSource();
        list = []; control = new Control(list);
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), stopDuringProposal.Token,
            _ => stopDuringProposal.Cancel()));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "cancel during proposal leaked resources");
        Console.WriteLine("OK: LAB_ONLY PnP/MAC profile, generation, admission ordering and cleanup (mock control and transport; no data)");
    }
}
