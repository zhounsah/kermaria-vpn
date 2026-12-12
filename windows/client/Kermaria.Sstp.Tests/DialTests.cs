using System.Runtime.InteropServices;
using Kermaria.Sstp;
using Windows.Win32;
using Windows.Win32.NetworkManagement.Rras;

internal static partial class Program
{
    private sealed class FixtureDialLease : DialAuthorityLease
    {
        internal bool Current = true, Owns = true, Disposed;
        internal SstpInspectionRequest CurrentRequest = Program.Request();
        internal Guid CurrentSession = Guid.NewGuid(), CurrentPolicy = Guid.NewGuid();
        internal RouteSnapshotRequest CurrentRoutes = RouteRequest();
        internal uint CurrentEapType = 13;
        internal override SstpInspectionRequest Request => CurrentRequest;
        internal override Guid SessionId => CurrentSession;
        internal override Guid PolicyId => CurrentPolicy;
        internal override RouteSnapshotRequest Routes => CurrentRoutes;
        internal override uint ApprovedEapTypeId => CurrentEapType;
        internal override bool IsCurrent => Current;
        internal override bool OwnsExclusiveConnection => Owns;
        public override void Dispose() => Disposed = true;
    }

    private sealed class FixtureAuthority(FixtureDialLease lease) : IDialAuthority
    {
        internal bool Deny;
        internal Action? Acquiring;
        internal int Calls;
        public ValueTask<DialAuthorityLease?> AcquireAsync(CancellationToken cancellationToken)
        { Calls++; Acquiring?.Invoke(); return ValueTask.FromResult<DialAuthorityLease?>(Deny ? null : lease); }
    }

    private sealed class FixtureDialAdapter : IRasDialAdapter
    {
        internal int Starts, Hangs, Statuses, Projections, Releases;
        internal bool Hanging;
        internal DialStart StartResult = new(0, 123, DialOwnership.Exclusive);
        internal DialStatus StatusResult = new(0, SstpDialLifecycle.Connected, 0);
        internal DialStatus StopResult = new(6, 0, 0);
        internal DialProjection ProjectionResult = new(0, true, 0, 0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13 };
        internal uint HangError;
        internal Action<DialNotice>? Callback;
        internal Action? OnStart;
        internal Action? OnHang { get; set; }
        internal Func<int, DialStatus>? ReadStatus;
        internal bool ThrowStart, ThrowHang;
        public DialStart Start(DialAuthorityLease lease, Action<DialNotice> callback)
        {
            Starts++; Callback = callback; OnStart?.Invoke();
            if (ThrowStart) throw new InvalidOperationException("secret-fixture-never-print");
            return StartResult;
        }
        public DialStatus Status(nint handle)
        { Check(handle == 123); Statuses++; return Hanging ? StopResult : ReadStatus?.Invoke(Statuses) ?? StatusResult; }
        public DialProjection Projection(nint handle)
        { Check(handle == 123); Projections++; return ProjectionResult; }
        public uint HangUp(nint handle)
        { Check(handle == 123); Hangs++; Hanging = true; OnHang?.Invoke(); if (ThrowHang) throw new InvalidOperationException(); return HangError; }
        public void ReleaseAfterTeardown() => Releases++;
    }

    private sealed class FixtureSessionEvidence : ISessionEvidence
    {
        internal bool Baseline = true, Restored = true;
        internal int Baselines, Observations, Restorations;
        internal Action? OnObserve, OnBaseline, OnRestore;
        internal Func<DialAuthorityLease, DialProjection, SessionRouteEvidence?>? Sample;
        public bool CaptureBaseline(DialAuthorityLease lease) { Baselines++; OnBaseline?.Invoke(); return Baseline; }
        public SessionRouteEvidence? Observe(DialAuthorityLease lease, nint handle, DialProjection projection)
        { Observations++; OnObserve?.Invoke(); return Sample is null ? GoodSample(lease, projection) : Sample(lease, projection); }
        public bool ConfirmRoutesRestored(DialAuthorityLease lease) { Restorations++; OnRestore?.Invoke(); return Restored; }
    }

    private static SessionRouteEvidence GoodSample(DialAuthorityLease lease, DialProjection projection,
        Guid? session = null, Guid? policy = null, ulong luid = 42, uint index = 7, uint? address = null,
        bool transport = true, bool baseline = true, bool ipv6Dns = true, RouteRow[]? rows = null, nint handle = 123) => new()
    {
        ConnectionHandle = handle,
        SessionId = session ?? lease.SessionId, PolicyId = policy ?? lease.PolicyId,
        InterfaceLuid = luid, InterfaceIndex = index, ClientIpv4 = address ?? projection.ClientIpv4,
        SstpTransportVerified = transport, BaselineReconciled = baseline, Ipv6AndDnsPolicyVerified = ipv6Dns,
        Rows = rows ?? [new(42, 7, 0x0afefe00, 24, 0, 3, uint.MaxValue, false)]
    };

    private sealed class DialBench
    {
        internal readonly FixtureDialLease Lease = new();
        internal readonly FixtureDialAdapter Native = new();
        internal readonly FixtureSessionEvidence Evidence = new();
        internal readonly FixtureAuthority Authority;
        internal readonly SstpDialLifecycle Cycle;
        internal DialBench(DialTiming? timing = null)
        {
            Authority = new(Lease);
            Cycle = new(Authority, Native, Evidence, timing ?? new(TimeSpan.FromMilliseconds(1),
                TimeSpan.FromSeconds(1), TimeSpan.FromMilliseconds(15)));
        }
        internal SstpLifecycleResult Connect() => Cycle.ConnectAsync().GetAwaiter().GetResult();
        internal SstpLifecycleResult Stop() => Cycle.StopAsync().GetAwaiter().GetResult();
    }

    private static void DialFixtures()
    {
        Test("dial-public-entry-always-disabled", () =>
        {
            foreach (var token in new[] { CancellationToken.None, new CancellationToken(true) })
            {
                var r = new WindowsSstpLifecycle().ConnectAsync(Request(), token).GetAwaiter().GetResult();
                Check(r.Phase == SstpLifecyclePhase.ActivationDisabled && !r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
            }
        });
        Test("dial-native-capability-unmintable", () =>
        {
            var b = new DialBench(); Check(b.Lease.NativeCapability is null);
            Check(typeof(NativeDialCapability).GetConstructors().Length == 0);
            Check(new NativeRasDialAdapter().Start(b.Lease, _ => throw new InvalidOperationException()) == new DialStart(5, 0, DialOwnership.None));
        });
        Test("dial-authority-denied-before-native", () =>
        { var b = new DialBench(); b.Authority.Deny = true; Check(b.Connect().Reason == SstpLifecycleReason.AuthorityRejected); Check(b.Native.Starts == 0); });
        Test("dial-expired-authority-before-native", () =>
        { var b = new DialBench(); b.Lease.Current = false; Check(b.Connect().Phase == SstpLifecyclePhase.Rejected); Check(b.Native.Starts == 0 && b.Lease.Disposed); });
        Test("dial-existing-or-unproven-exclusivity-before-native", () =>
        { var b = new DialBench(); b.Lease.Owns = false; Check(b.Connect().Reason == SstpLifecycleReason.AuthorityRejected); Check(b.Native.Starts == 0); });
        Test("dial-baseline-missing-before-native", () =>
        { var b = new DialBench(); b.Evidence.Baseline = false; Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected); Check(b.Native.Starts == 0); });
        Test("dial-authority-substitution-during-baseline-refused-before-native", () =>
        {
            foreach (Action<FixtureDialLease> change in AuthorityChanges())
            {
                var b = new DialBench(); b.Evidence.OnBaseline = () => change(b.Lease);
                Check(b.Connect().Phase == SstpLifecyclePhase.Rejected && b.Native.Starts == 0 && b.Lease.Disposed);
            }
        });
        Test("dial-authority-substitution-during-observation-stops-owned-handle", () =>
        {
            foreach (Action<FixtureDialLease> change in AuthorityChanges())
            {
                var b = new DialBench(); b.Evidence.OnObserve = () => change(b.Lease);
                Check(b.Connect().Phase == SstpLifecyclePhase.Quarantine && b.Native.Hangs == 1 &&
                    b.Native.Releases == 1 && b.Evidence.Restorations == 0 && !b.Lease.Disposed);
            }
        });
        Test("dial-authority-substitution-after-candidate-stops-owned-handle", () =>
        {
            foreach (Action<FixtureDialLease> change in AuthorityChanges())
            {
                var b = new DialBench(); Check(b.Connect().Phase == SstpLifecyclePhase.QualifiedCandidate);
                change(b.Lease);
                Check(b.Cycle.RevalidateAsync().Result.Phase == SstpLifecyclePhase.Quarantine && b.Native.Hangs == 1 &&
                    b.Native.Releases == 1 && b.Evidence.Restorations == 0 && !b.Lease.Disposed);
            }
        });
        Test("dial-authority-substitution-during-restoration-quarantines", () =>
        {
            var b = new DialBench(); Check(b.Connect().Phase == SstpLifecyclePhase.QualifiedCandidate);
            b.Evidence.OnRestore = () => b.Lease.CurrentPolicy = Guid.NewGuid();
            Check(b.Stop().Reason == SstpLifecycleReason.TeardownUnconfirmed && b.Native.Hangs == 1 &&
                b.Native.Releases == 1 && b.Evidence.Restorations == 1 && !b.Lease.Disposed);
        });
        Test("dial-cancel-before-authority", () =>
        { var b = new DialBench(); Check(b.Cycle.ConnectAsync(new CancellationToken(true)).Result.Reason == SstpLifecycleReason.Cancelled); Check(b.Authority.Calls == 0); });
        Test("dial-cancel-during-authority-releases-lease", () =>
        {
            var b = new DialBench(); using var cancel = new CancellationTokenSource(); b.Authority.Acquiring = cancel.Cancel;
            Check(b.Cycle.ConnectAsync(cancel.Token).Result.Reason == SstpLifecycleReason.Cancelled);
            Check(b.Native.Starts == 0 && b.Lease.Disposed);
        });
        Test("dial-fixture-positive-candidate-never-public-connected", () =>
        {
            var b = new DialBench(); var r = b.Connect();
            Check(r.Phase == SstpLifecyclePhase.QualifiedCandidate && !r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown);
            Check(b.Native.Statuses == 2 && b.Native.Projections == 2 && b.Evidence.Baselines == 1 && b.Evidence.Observations == 1);
            Check(b.Stop().Phase == SstpLifecyclePhase.Stopped && b.Lease.Disposed && b.Native.Hangs == 1 && b.Native.Releases == 1);
            Check(b.Stop().Phase == SstpLifecyclePhase.Stopped && b.Native.Hangs == 1);
            Check(b.Connect().Reason == SstpLifecycleReason.AlreadyUsed && b.Native.Starts == 1);
            b.Native.Callback!(new(0, 691)); // late callback cannot reopen a stopped cycle
            Check(b.Stop().Phase == SstpLifecyclePhase.Stopped);
        });
        Test("dial-active-cycle-remains-rooted-until-confirmed-stop", () =>
        {
            var reference = CreateUnreferencedCandidate();
            GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
            Check(reference.TryGetTarget(out var cycle));
            Check(cycle!.StopAsync().Result.Phase == SstpLifecyclePhase.Stopped);
        });
        Test("dial-error-with-owned-handle-still-hangs-up", () =>
        { var b = new DialBench(); b.Native.StartResult = new(691, 123, DialOwnership.Exclusive); Check(b.Connect().NativeError == 691); Check(b.Native.Hangs == 1 && b.Native.Releases == 1); });
        Test("dial-known-no-effect-error-rejected", () =>
        { var b = new DialBench(); b.Native.StartResult = new(5, 0, DialOwnership.None); Check(b.Connect().Phase == SstpLifecyclePhase.Rejected); Check(b.Native.Hangs == 0 && b.Lease.Disposed); });
        Test("dial-zero-handle-success-quarantined", () =>
        { var b = new DialBench(); b.Native.StartResult = new(0, 0, DialOwnership.None); Check(b.Connect().Phase == SstpLifecyclePhase.Quarantine); Check(!b.Lease.Disposed); });
        Test("dial-referenced-handle-never-adopted-or-hung-up", () =>
        {
            var b = new DialBench(); b.Native.StartResult = new(0, 123, DialOwnership.ReferencedOrAmbiguous);
            Check(b.Connect().Reason == SstpLifecycleReason.OwnershipUncertain); Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine);
            Check(b.Connect().Phase == SstpLifecyclePhase.Quarantine && b.Native.Starts == 1 && b.Native.Hangs == 0 && b.Native.Releases == 0 && !b.Lease.Disposed);
        });
        Test("dial-start-exception-effects-unknown-quarantined", () =>
        { var b = new DialBench(); b.Native.ThrowStart = true; Check(b.Connect().Phase == SstpLifecyclePhase.Quarantine); Check(b.Native.Hangs == 0 && !b.Lease.Disposed); });
        Test("dial-callback-before-return-error-sticky", () =>
        {
            var b = new DialBench(); b.Native.OnStart = () => { b.Native.Callback!(new(0, 691)); b.Native.Callback(new(SstpDialLifecycle.Connected, 0)); };
            Check(b.Connect().NativeError == 691 && b.Native.Hangs == 1 && b.Evidence.Observations == 0);
        });
        Test("dial-callback-connected-is-not-os-proof", () =>
        {
            var b = new DialBench(); b.Native.OnStart = () => b.Native.Callback!(new(SstpDialLifecycle.Connected, 0));
            b.Native.StatusResult = new(0, SstpDialLifecycle.Connected, 691);
            Check(b.Connect().Reason == SstpLifecycleReason.NativeFailure && b.Native.Hangs == 1 && b.Evidence.Observations == 0);
        });
        Test("dial-status-api-error-distinct-from-connection-error", () =>
        { var b = new DialBench(); b.Native.StatusResult = new(5, 0, 0); Check(b.Connect().NativeError == 5 && b.Native.Hangs == 1); });
        Test("dial-paused-or-interactive-state-fatal", () =>
        { var b = new DialBench(); b.Native.OnStart = () => b.Native.Callback!(new(0x1000, 0)); Check(b.Connect().Reason == SstpLifecycleReason.NativeFailure && b.Native.Hangs == 1); });
        Test("dial-projection-incomplete-error-ikev2-or-public-ip-rejected", () =>
        {
            foreach (var projection in new[] { new DialProjection(731, false, 0, 0), new(0, false, 0, 0x0afefe02),
                new(0, true, 691, 0x0afefe02), new(0, true, 0, 0), new(0, true, 0, 0xc0000201) })
            { var b = new DialBench(); b.Native.ProjectionResult = projection; Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected && b.Native.Hangs == 1); }
        });
        Test("dial-session-policy-interface-address-transport-and-baseline-correlation", () =>
        {
            Func<DialAuthorityLease, DialProjection, SessionRouteEvidence?>[] invalid =
            [ (l,p) => null, (l,p) => GoodSample(l,p,handle: 124), (l,p) => GoodSample(l,p,session: Guid.NewGuid()), (l,p) => GoodSample(l,p,policy: Guid.NewGuid()),
              (l,p) => GoodSample(l,p,luid: 43), (l,p) => GoodSample(l,p,index: 8), (l,p) => GoodSample(l,p,address: 0x0afefe03),
              (l,p) => GoodSample(l,p,transport: false), (l,p) => GoodSample(l,p,baseline: false), (l,p) => GoodSample(l,p,ipv6Dns: false) ];
            foreach (var sample in invalid)
            { var b = new DialBench(); b.Evidence.Sample = sample; Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected && b.Native.Hangs == 1); }
        });
        Test("dial-negotiated-eap-type-and-single-link-required", () =>
        {
            foreach (var p in new[] { new DialProjection(0,true,0,0x0afefe02),
                new DialProjection(0,true,0,0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 0 },
                new DialProjection(0,true,0,0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 25 },
                new DialProjection(0,true,0,0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13, Multilink = true } })
            { var b = new DialBench(); b.Native.ProjectionResult = p; Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected); }
        });
        Test("dial-route-missing-default-unexpected-duplicate-and-foreign-overlap", () =>
        {
            RouteRow good = new(42,7,0x0afefe00,24,0,3,uint.MaxValue,false);
            RouteRow[][] invalid = [[], [good, good], [good, new(42,7,0,0,0,3,uint.MaxValue,false)],
                [good, new(42,7,0x0afefd00,24,0,3,uint.MaxValue,false)], [good, new(43,8,0x0afefe00,24,0,3,uint.MaxValue,false)]];
            foreach (var rows in invalid)
            { var b = new DialBench(); b.Evidence.Sample = (l,p) => GoodSample(l,p,rows: rows); Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected && b.Native.Hangs == 1); }
        });
        Test("dial-status-changes-during-route-snapshot", () =>
        { var b = new DialBench(); b.Native.ReadStatus = n => new(0, n == 1 ? SstpDialLifecycle.Connected : SstpDialLifecycle.Disconnected, 0); Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected); });
        Test("dial-projection-changes-during-route-snapshot", () =>
        { var b = new DialBench(); b.Evidence.OnObserve = () => b.Native.ProjectionResult = new(0,true,0,0x0afefe03); Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected); });
        Test("dial-callback-error-during-route-snapshot", () =>
        { var b = new DialBench(); b.Evidence.OnObserve = () => b.Native.Callback!(new(0,691)); Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected); });
        Test("dial-authority-revoked-during-verification-still-cleans-owned-handle", () =>
        { var b = new DialBench(); b.Evidence.OnObserve = () => b.Lease.Current = false; Check(b.Connect().Reason == SstpLifecycleReason.EvidenceRejected && b.Native.Hangs == 1); });
        Test("dial-lost-ownership-forbids-cleanup", () =>
        { var b = new DialBench(); b.Native.OnStart = () => b.Lease.Owns = false; Check(b.Connect().Phase == SstpLifecyclePhase.Quarantine && b.Native.Hangs == 0); });
        Test("dial-cancel-during-verification-cleanup-not-cancelled", () =>
        {
            var b = new DialBench(); using var cancel = new CancellationTokenSource(); b.Evidence.OnObserve = cancel.Cancel;
            Check(b.Cycle.ConnectAsync(cancel.Token).Result.Reason == SstpLifecycleReason.Cancelled && b.Native.Hangs == 1 && b.Native.Releases == 1);
        });
        Test("dial-cancel-during-os-poll-cleans-owned-attempt", () =>
        {
            var b = new DialBench(); using var cancel = new CancellationTokenSource();
            b.Native.ReadStatus = _ => { cancel.Cancel(); return new(0,1,0); };
            Check(b.Cycle.ConnectAsync(cancel.Token).Result.Reason == SstpLifecycleReason.Cancelled && b.Native.Hangs == 1);
        });
        Test("dial-cancel-inflight-start-waits-for-handle-and-concurrent-stop", () =>
        {
            var b = new DialBench(); using var entered = new ManualResetEventSlim(); using var release = new ManualResetEventSlim();
            b.Native.OnStart = () => { entered.Set(); Check(release.Wait(TimeSpan.FromSeconds(5))); };
            using var cancel = new CancellationTokenSource(); var connecting = b.Cycle.ConnectAsync(cancel.Token);
            Check(entered.Wait(TimeSpan.FromSeconds(5))); cancel.Cancel(); Check(!connecting.IsCompleted);
            Check(b.Cycle.ConnectAsync().Result.Phase == SstpLifecyclePhase.Busy);
            var stopping = b.Cycle.StopAsync(); Check(!stopping.IsCompleted); release.Set();
            Check(connecting.Result.Phase == SstpLifecyclePhase.Stopped && stopping.Result.Phase == SstpLifecyclePhase.Stopped);
            Check(b.Native.Hangs == 1 && b.Native.Releases == 1);
        });
        Test("dial-connect-deadline-cleans-owned-attempt", () =>
        {
            var b = new DialBench(new(TimeSpan.FromMilliseconds(1),TimeSpan.FromMilliseconds(5),TimeSpan.FromMilliseconds(15)));
            b.Native.StatusResult = new(0,1,0); Check(b.Connect().Reason == SstpLifecycleReason.Deadline && b.Native.Hangs == 1);
        });
        Test("dial-hangup-success-not-teardown-proof", () =>
        { var b = new DialBench(); b.Connect(); b.Native.StopResult = new(0,SstpDialLifecycle.Disconnected,0); Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine && b.Native.Releases == 0 && !b.Lease.Disposed); Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine && b.Native.Hangs == 1); });
        Test("dial-hangup-error-or-exception-no-second-hangup", () =>
        {
            foreach (bool exception in new[] { false, true })
            { var b = new DialBench(); b.Connect(); b.Native.ThrowHang = exception; b.Native.HangError = 5; Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine); b.Stop(); Check(b.Native.Hangs == 1 && b.Native.Releases == 0); }
        });
        Test("dial-hangup-invalid-still-queries-os", () =>
        { var b = new DialBench(); b.Connect(); int before = b.Native.Statuses; b.Native.HangError = 6; Check(b.Stop().Phase == SstpLifecyclePhase.Stopped && b.Native.Statuses > before); });
        Test("dial-teardown-status-error-keeps-lease-and-callback", () =>
        { var b = new DialBench(); b.Connect(); b.Native.StopResult = new(5,0,0); Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine && !b.Lease.Disposed && b.Native.Releases == 0); });
        Test("dial-ownership-lost-after-hangup-quarantined", () =>
        { var b = new DialBench(); b.Connect(); b.Native.OnHang = () => b.Lease.Owns = false; Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine && b.Native.Releases == 0 && !b.Lease.Disposed); });
        Test("dial-route-restoration-unknown-after-handle-invalid", () =>
        { var b = new DialBench(); b.Connect(); b.Evidence.Restored = false; Check(b.Stop().Phase == SstpLifecyclePhase.Quarantine && !b.Lease.Disposed && b.Native.Releases == 1); });
        Test("dial-stop-before-connect-prevents-dial", () =>
        { var b = new DialBench(); Check(b.Stop().Phase == SstpLifecyclePhase.Rejected); Check(b.Connect().Reason == SstpLifecycleReason.AlreadyUsed && b.Native.Starts == 0); });
        Test("dial-redaction-and-bounded-time-configuration", () =>
        {
            var b = new DialBench(); Check(!b.Lease.ToString().Contains("invalid")); Check(!GoodSample(b.Lease,b.Native.ProjectionResult).ToString().Contains("10."));
            foreach (SstpLifecyclePhase phase in Enum.GetValues<SstpLifecyclePhase>())
            { var r = new SstpLifecycleResult(phase,SstpLifecycleReason.None); Check(!r.LaunchEnabled && r.Connection == SstpConnectionState.Unknown); }
            Check(!new DialTiming(TimeSpan.Zero,TimeSpan.FromSeconds(1),TimeSpan.FromSeconds(1)).IsValid);
        });
        Test("dial-projection-layout-fixture-validation", ProjectionFixtures);
        Test("dial-projection-native-buffer-and-errors", ProjectionReaderFixtures);
        RasWitnessFixtures();
        Test("dial-eap-identity-buffer-bounded-and-zeroed", EapIdentityFixtures);
        Test("dial-server-auth-and-ipv6-drift-stops-candidate", () =>
        {
            foreach (int kind in Enumerable.Range(0, 5))
            {
                var b = new DialBench(); Check(b.Connect().Phase == SstpLifecyclePhase.QualifiedCandidate);
                var original = b.Native.ProjectionResult;
                b.Native.ProjectionResult = kind switch {
                    0 => original with { ServerAuthenticationProtocol = 0xc227 },
                    1 => original with { ServerEapTypeId = 25 },
                    2 => original with { Ipv6Error = 720 },
                    3 => original with { CcpError = 733 },
                    _ => original with { ServerIpv4 = 0x0afefe01 }
                };
                Check(b.Cycle.RevalidateAsync().Result.Reason == SstpLifecycleReason.EvidenceRejected && b.Native.Hangs == 1);
            }
        });
    }

    private static Action<FixtureDialLease>[] AuthorityChanges() =>
    [
        lease => lease.CurrentSession = Guid.NewGuid(),
        lease => lease.CurrentPolicy = Guid.NewGuid(),
        lease => lease.CurrentEapType = 25,
        lease => lease.CurrentRequest = Request(host: "other.dev.invalid"),
        lease => lease.CurrentRoutes = new RouteSnapshotRequest(42, 7, Prefix("10.253.253.0/24"))
    ];

    private static unsafe void ProjectionFixtures()
    {
        var p = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601, type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP };
        p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b1 = 10;
        p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b2 = 254;
        p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b3 = 254;
        p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b4 = 2;
        p.Anonymous.ppp.dwAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
        p.Anonymous.ppp.dwEapTypeId = 13;
        uint bytes = (uint)sizeof(RAS_PROJECTION_INFO);
        Check(NativeRasDialAdapter.DecodeProjection(p,bytes) == new DialProjection(0,true,0,0x0afefe02) { ClientAuthenticationProtocol = 0xc227, EapTypeId = 13 });
        p.Anonymous.ppp.dwIPv4NegotiationError = 691;
        Check(NativeRasDialAdapter.DecodeProjection(p,bytes).Ipv4Error == 691 && NativeRasDialAdapter.DecodeProjection(p,bytes).ClientIpv4 == 0);
        Check(NativeRasDialAdapter.DecodeProjection(p,bytes-1).Error == 13);
        Check(NativeRasDialAdapter.DecodeProjection(p,bytes+1).Error == 13);
        p.type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2;
        Check(!NativeRasDialAdapter.DecodeProjection(p,bytes).IsPpp);
    }

    private static unsafe void ProjectionReaderFixtures()
    {
        // Check the generated x64 layout against the published ras.h fields, not just managed round trips.
        Check(sizeof(RASPPP_PROJECTION_INFO) == 100);
        Check((int)Marshal.OffsetOf<RASPPP_PROJECTION_INFO>("dwAuthenticationProtocol") == 48);
        Check((int)Marshal.OffsetOf<RASPPP_PROJECTION_INFO>("dwServerAuthenticationProtocol") == 56);
        Check((int)Marshal.OffsetOf<RASPPP_PROJECTION_INFO>("dwEapTypeId") == 64);
        Check((int)Marshal.OffsetOf<RASPPP_PROJECTION_INFO>("dwServerEapTypeId") == 68);
        int calls = 0;
        uint Read(nint handle, RAS_PROJECTION_INFO* p, uint* bytes)
        {
            calls++;
            Check(handle == 123 && *bytes == sizeof(RAS_PROJECTION_INFO) && p->version == RASAPIVERSION.RASAPIVERSION_601);
            p->type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP;
            p->Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b1 = 10;
            p->Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b4 = 2;
            p->Anonymous.ppp.ipv4ServerAddress.S_un.S_un_b.s_b1 = 10;
            p->Anonymous.ppp.ipv4ServerAddress.S_un.S_un_b.s_b4 = 1;
            p->Anonymous.ppp.dwIPv6NegotiationError = 720;
            p->Anonymous.ppp.dwCcpError = 733;
            p->Anonymous.ppp.dwAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
            p->Anonymous.ppp.dwEapTypeId = 13;
            p->Anonymous.ppp.dwServerAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
            p->Anonymous.ppp.dwServerEapTypeId = 25;
            return 0;
        }
        var good = NativeRasDialAdapter.ReadProjection(123, Read);
        Check(calls == 1 && good.IsPpp && good.ClientUsesEap && good.EapTypeId == 13 && good.ServerEapTypeId == 25 &&
            good.ClientIpv4 == 0x0a000002 && good.ServerIpv4 == 0x0a000001 && good.Ipv6Error == 720 && good.CcpError == 733);
        Check(good.ToString() == "DialProjection [masquée]");
        uint Failed(nint handle, RAS_PROJECTION_INFO* p, uint* bytes)
        { calls++; *bytes = uint.MaxValue; return 603; }
        var failed = NativeRasDialAdapter.ReadProjection(123, Failed);
        Check(calls == 2 && failed.Error == 603 && !failed.IsPpp && failed.EapTypeId == 0);
        uint Short(nint handle, RAS_PROJECTION_INFO* p, uint* bytes)
        { calls++; p->type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP; *bytes -= 1; return 0; }
        Check(NativeRasDialAdapter.ReadProjection(123, Short).Error == 13 && calls == 3);

        var raw = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601,
            type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP };
        raw.Anonymous.ppp.dwAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_CHAP;
        raw.Anonymous.ppp.dwEapTypeId = 13; // invalid for CHAP, must not be surfaced as EAP
        raw.Anonymous.ppp.dwServerEapTypeId = 25; // no server EAP, ignored
        var chap = NativeRasDialAdapter.DecodeProjection(raw, (uint)sizeof(RAS_PROJECTION_INFO));
        Check(!chap.ClientUsesEap && chap.EapTypeId == 0 && chap.ServerEapTypeId is null && chap.ClientAuthenticationData is not null);
        raw.Anonymous.ppp.dwServerAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
        raw.Anonymous.ppp.dwServerEapTypeId = 0;
        Check(NativeRasDialAdapter.DecodeProjection(raw, (uint)sizeof(RAS_PROJECTION_INFO)).Error == 13);
        raw.version = default;
        Check(NativeRasDialAdapter.DecodeProjection(raw, (uint)sizeof(RAS_PROJECTION_INFO)).Error == 13);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WeakReference<SstpDialLifecycle> CreateUnreferencedCandidate()
    {
        var b = new DialBench();
        Check(b.Connect().Phase == SstpLifecyclePhase.QualifiedCandidate);
        return new(b.Cycle);
    }

    private static void DialNative()
    {
        Check(OperatingSystem.IsWindows() && Environment.Is64BitProcess);
        var native = new NativeRasDialAdapter();
        Test("dial-native-readonly-null-status-adapter", () =>
        { var r = native.Status(0); Console.WriteLine($"NATIVE adapter_null_status_error={r.Error}"); Check(r.Error == 6); });
        Test("dial-native-readonly-null-projection-adapter", () =>
        { var r = native.Projection(0); Console.WriteLine($"NATIVE adapter_null_projection_error={r.Error}"); Check(r.Error == 6 && !r.IsPpp); });
        Test("dial-native-readonly-connection-witness", () =>
        {
            var witness = RasConnectionWitnessReader.Read();
            Console.WriteLine($"NATIVE ras_witness_available={witness is not null} count={witness?.Count ?? 0}");
            Check(witness is not null);
        });
        Test("dial-native-gate-denies-before-any-ras-start", () =>
        { using var lease = new FixtureDialLease(); Check(native.Start(lease, _ => throw new InvalidOperationException()) == new DialStart(5,0,DialOwnership.None)); });
        Console.WriteLine($"NATIVE ras_dial_params_bytes={Marshal.SizeOf<RASDIALPARAMSW>()}; ras_extensions_bytes={Marshal.SizeOf<RASDIALEXTENSIONS>()}");
    }
}
