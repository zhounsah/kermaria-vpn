using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.TcpIngress;

public static class RemoteObservationTransportTests
{
    public static async Task TestAsync(CancellationToken cancellationToken, string? authorityFixture = null, bool heartbeatOnly = false)
    {
        const string name = "observation.example.test";
        var now = DateTimeOffset.UtcNow;
        using var crlListener = new TcpListener(IPAddress.Loopback, 0);
        crlListener.Start();
        var crlPath = $"/{Guid.NewGuid():N}.crl";
        var crlUrl = $"http://127.0.0.1:{((IPEndPoint)crlListener.LocalEndpoint).Port}{crlPath}";
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=Observation test CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        using var ca = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var server = Issue(ca, name, true, now, crlUrl);
        using var client = Issue(ca, "client", false, now, crlUrl);
        using var stranger = Issue(ca, "stranger", false, now, crlUrl);
        using var revoked = Issue(ca, "revoked", false, now, crlUrl);
        var list = new CertificateRevocationListBuilder();
        list.AddEntry(revoked, now.AddMinutes(-1));
        var crl = list.Build(ca, 1, now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        using var crlStop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var crlService = ServeCrlAsync(crlListener, crlPath, crl, crlStop.Token);
        try
        {
            await TestHeartbeatAsync(ca, server, client, stranger, name, cancellationToken);
            if (heartbeatOnly) return;
            await TestChannelsAsync(ca, server, client, stranger, revoked, name, cancellationToken);
            await TestMixedRelayAsync(server, client, ca, name, cancellationToken);
            if (authorityFixture is not null)
            {
                const string otherName = "handoff-peer.example.test";
                using var otherServer = Issue(ca, otherName, true, now, crlUrl);
                await TestRoleHandoffAsync(authorityFixture, ca, server, client, name,
                    otherServer, stranger, otherName, cancellationToken);
                if (OperatingSystem.IsWindows())
                {
                    await TestIngressVipAuthorityAsync(authorityFixture, ca, server, client, name,
                        otherServer, stranger, otherName, cancellationToken);
                    foreach (bool interruptArchive in new[] { false, true })
                        await TestLocalAccountMigrationAsync(authorityFixture, ca, server, client, name,
                            otherServer, stranger, otherName, interruptArchive, cancellationToken);
                }
            }
        }
        finally
        {
            crlStop.Cancel();
            await crlService;
        }
    }

    private static async Task TestHeartbeatAsync(X509Certificate2 ca, X509Certificate2 server,
        X509Certificate2 client, X509Certificate2 stranger, string name, CancellationToken stop)
    {
        var receiver = new HaRoleTopology("heartbeat-fixture", 7, "node-b", "node-a", "node-a", "node-b");
        var sender = receiver with { LocalNode = "node-a", PeerNode = "node-b" };
        byte[] ordinary = "ordinary-role-request"u8.ToArray();
        byte[] ordinaryReply = "ordinary-role-response"u8.ToArray();
        int forwarded = 0;
        Task<byte[]?> Next(byte[] request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Interlocked.Increment(ref forwarded);
            return Task.FromResult<byte[]?>(request.SequenceEqual(ordinary) ? ordinaryReply : null);
        }

        var wrapped = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), server, Pin(client), 4,
            TimeSpan.FromSeconds(3), HaPeerHeartbeat.Wrap(receiver, Next), Trust(ca, false));
        var legacy = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), server, Pin(client), 4,
            TimeSpan.FromSeconds(3), (_, _) => Task.FromResult<byte[]?>(null), Trust(ca, false));
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var address = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var legacyAddress = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var run = wrapped.RunAsync(ep => address.SetResult(ep), done.Token);
        var legacyRun = legacy.RunAsync(ep => legacyAddress.SetResult(ep), done.Token);
        try
        {
            var endpoint = await address.Task.WaitAsync(stop);
            RemoteRoleEvidenceClient Create(IPEndPoint ep, X509Certificate2 identity, string pin) =>
                new(ep, name, pin, identity, TimeSpan.FromSeconds(3), Trust(ca, true));
            var peer = Create(endpoint, client, Pin(server));
            async Task<bool> Probe(HaRoleTopology topology, RemoteRoleEvidenceClient target) =>
                await HaPeerHeartbeat.ProbeAsync(topology, target, TimeSpan.FromSeconds(3), stop);

            Check(await Probe(sender, peer), "matching heartbeat reaches peer over pinned mTLS");
            Check(!await Probe(sender with { ClusterId = "other-cluster" }, peer), "heartbeat rejects different cluster");
            Check(!await Probe(sender with { Generation = sender.Generation + 1 }, peer), "heartbeat rejects different generation");
            Check(!await Probe(sender with { LocalNode = "other-node" }, peer), "heartbeat rejects different source node");
            Check(!await Probe(sender with { PeerNode = "other-node" }, peer), "heartbeat rejects different destination node");
            Check(!await Probe(sender, Create(endpoint, stranger, Pin(server))), "heartbeat rejects unauthorized client identity");
            Check(!await Probe(sender, Create(endpoint, client, new string('0', 64))), "heartbeat rejects incorrect server pin");
            Check(Volatile.Read(ref forwarded) == 0, "heartbeat frames are not forwarded to legacy handler");
            var response = await peer.QueryAsync(ordinary, stop);
            Check(response is not null && response.SequenceEqual(ordinaryReply) && Volatile.Read(ref forwarded) == 1,
                "ordinary request and response pass unchanged through wrapper");
            var oldPeer = Create(await legacyAddress.Task.WaitAsync(stop), client, Pin(server));
            Check(!await Probe(sender, oldPeer), "legacy null response does not establish reachability");
            Console.WriteLine("PASS heartbeat pinned mTLS: matching topology, mismatches, identity and pin refusal, legacy null, ordinary passthrough");
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(run, legacyRun);
        }
    }

    private static async Task TestIngressVipAuthorityAsync(string root, X509Certificate2 ca, X509Certificate2 serverA,
        X509Certificate2 clientA, string nameA, X509Certificate2 serverB, X509Certificate2 clientB, string nameB, CancellationToken stop)
    {
        const HaExclusiveRole role = HaExclusiveRole.IngressVip;
        string fixture = Path.Combine(Path.GetFullPath(root), "vip-" + Guid.NewGuid().ToString("N"));
        var topology = new HaRoleTopology("fixture-vip", 8, "a", "b", "b", "a");
        var (a, pathA, storeA) = Node("a", topology);
        var (b, pathB, storeB) = Node("b", topology with { LocalNode = "b", PeerNode = "a" });
        string identity = new('a', 64);
        Guid interfaceA = Guid.NewGuid(), interfaceB = Guid.NewGuid();
        var effectA = new VipEffectFixture();
        var effectB = new VipEffectFixture();
        var admissionScopeA = new IngressVipAdmissionScope(pathA, topology.ClusterId, topology.Generation, topology.LocalNode, identity);
        var vipA = new HaIngressVip(a, pathA, identity, interfaceA, effectA.Effect, machineOwned: false);
        var vipB = new HaIngressVip(b, pathB, identity, interfaceB, effectB.Effect, machineOwned: false);
        var otherVip = new HaIngressVip(b, pathB, new string('b', 64), interfaceB, effectB.Effect, machineOwned: false);
        var otherInterface = new HaIngressVip(a, pathA, identity, Guid.NewGuid(), effectA.Effect, machineOwned: false);
        Check(await vipA.ObserveAsync(stop) is { State: null, Presence: null, LocalPermit: false }, "VIP starts without runtime objects");
        await vipA.InitializeAsync(stop);
        await vipB.InitializeAsync(stop);
        await RefuseAsync(() => otherInterface.ObserveAsync(stop));
        var writerBefore = a.Read(HaExclusiveRole.Configuration);

        var configA = HaRolePeerExchange.ForConfigurationPublisher(a, storeA, () => true);
        var configB = HaRolePeerExchange.ForConfigurationPublisher(b, storeB, () => true);
        var fromA = vipA.WithConfigurationPublisher(configA);
        var fromB = vipB.WithConfigurationPublisher(configB);
        var wrongB = otherVip.WithConfigurationPublisher(configB);
        int wrongIdentity = 1;
        var publisherA = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), serverA, Pin(clientB), 4,
            TimeSpan.FromSeconds(3), fromA, 4096, Trust(ca, false));
        var publisherB = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), serverB, Pin(clientA), 4,
            TimeSpan.FromSeconds(3), (body, token) => (Volatile.Read(ref wrongIdentity) == 1 ? wrongB : fromB)(body, token), 4096, Trust(ca, false));
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var addressA = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var addressB = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var runA = publisherA.RunAsync(ep => addressA.SetResult(ep), done.Token);
        var runB = publisherB.RunAsync(ep => addressB.SetResult(ep), done.Token);
        try
        {
            var toA = new RemoteRoleEvidenceClient(await addressA.Task.WaitAsync(stop), nameA, Pin(serverA), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            var toB = new RemoteRoleEvidenceClient(await addressB.Task.WaitAsync(stop), nameB, Pin(serverB), clientA,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            await RefuseAsync(() => vipA.AcquireAsync(toB, () => true, stop));
            Volatile.Write(ref wrongIdentity, 0);
            effectB.Presence = IngressVipPresence.Conflict;
            await RefuseAsync(() => vipA.AcquireAsync(toB, () => true, stop));
            Check(effectA.Assignments == 0 && a.Read(role).Phase == HaLocalRolePhase.Initial,
                "VIP descriptor mismatch and unverifiable peer absence block assignment");
            effectB.Presence = IngressVipPresence.Absent;
            effectA.AssignmentFails = true;
            await RefuseAsync(() => vipA.AcquireAsync(toB, () => true, stop));
            Check(await vipA.ObserveAsync(stop) is { LocalPermit: false, Presence: IngressVipPresence.Absent,
                State: { Phase: HaLocalRolePhase.Held, Holder: "a" } }, "an assignment failure compensates without transferring authority");
            effectA.AssignmentFails = false;
            Check(await vipA.AcquireAsync(toB, () => true, stop) is { Epoch: 1, Holder: "a" } &&
                await vipA.ObserveAsync(stop) is { LocalPermit: true, Presence: IngressVipPresence.Present, RelayAdmissionPublished: true } &&
                IngressVipAdmission.ReadActivation(admissionScopeA, machineOwned: false) is not null,
                "VIP assignment follows authenticated exact peer exclusion");

            effectA.WithdrawalFails = true;
            effectA.BeforeWithdrawal = () => Check(IngressVipAdmission.ReadActivation(admissionScopeA, machineOwned: false) is null,
                "relay admission closes before the withdrawal effect");
            await RefuseAsync(() => vipA.ReleaseAsync(stop));
            var pending = a.Read(role);
            Check(pending.Phase == HaLocalRolePhase.Fencing && effectA.Presence == IngressVipPresence.Present,
                "failed withdrawal leaves fencing durable without claiming absence");
            await RefuseAsync(() => vipB.AcquireAsync(toA, () => true, stop));
            int attemptedWithdrawals = effectA.Withdrawals;
            await RefuseAsync(() => vipA.FinishReleaseAsync(Guid.NewGuid(), stop));
            Check(effectB.Assignments == 0 && effectA.Withdrawals == attemptedWithdrawals, "no peer promotion or wrong-transfer mutation");
            effectA.WithdrawalFails = false;
            Check(await vipA.FinishReleaseAsync(pending.Transfer, stop) is { Phase: HaLocalRolePhase.Released, Epoch: 2, Holder: "b" } &&
                effectA.Presence == IngressVipPresence.Absent, "release is durable only after observed absence");
            _ = await vipA.FinishReleaseAsync(pending.Transfer, stop);
            Check(effectA.Withdrawals == attemptedWithdrawals + 1, "an already released role only rechecks absence");
            Check(await vipB.AcquireAsync(toA, () => true, stop) is { Epoch: 2, Holder: "b" } &&
                effectB.Presence == IngressVipPresence.Present, "successor obtains the same VIP under its new permit");
            await RefuseAsync(() => vipA.AcquireAsync(toB, () => true, stop));
            Check(a.Read(HaExclusiveRole.Configuration) == writerBefore, "VIP role operations are independent of configuration authority");
            await vipB.StopAsync();
            Check(await vipB.ObserveAsync(stop) is { LocalPermit: false, Presence: IngressVipPresence.Absent,
                State: { Phase: HaLocalRolePhase.Held, Holder: "b", Epoch: 2 } }, "shutdown withdraws without transferring the role");
            Console.WriteLine("PASS mTLS ingress VIP authority checks descriptor, failed withdrawal, exact fencing, handoff and orderly stop (effect fixtures)");
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(runA, runB);
        }

        (HaRoleAuthority Authority, string Journal, ConfigurationStore Store) Node(string name, HaRoleTopology pair)
        {
            string path = Path.Combine(fixture, name);
            string journal = ConfigurationStore.AuthorityDirectory(path);
            StorageSecurity.EnsurePrivateDirectory(journal);
            var authority = new HaRoleAuthority(journal, pair, machineOwned: false);
            authority.Initialize(HaExclusiveRole.Configuration);
            return (authority, journal, new ConfigurationStore(path));
        }

        static async Task RefuseAsync(Func<Task> call)
        {
            try { await call(); }
            catch (InvalidOperationException) { return; }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("An unverified ingress VIP operation succeeded.");
        }
    }

    private sealed class VipEffectFixture
    {
        internal IngressVipPresence Presence { get; set; } = IngressVipPresence.Absent;
        internal bool AssignmentFails { get; set; }
        internal bool WithdrawalFails { get; set; }
        internal Action? BeforeWithdrawal { get; set; }
        internal int Assignments { get; private set; }
        internal int Withdrawals { get; private set; }
        internal IngressVipEffect Effect => new(_ => Task.FromResult(Presence), _ =>
        {
            Assignments++;
            Presence = IngressVipPresence.Present;
            if (AssignmentFails) throw new InvalidOperationException("Injected assignment failure after local effect.");
            return Task.CompletedTask;
        }, _ =>
        {
            BeforeWithdrawal?.Invoke();
            Withdrawals++;
            if (WithdrawalFails) throw new InvalidOperationException("Injected withdrawal failure.");
            Presence = IngressVipPresence.Absent;
            return Task.CompletedTask;
        });
    }

    private static async Task TestLocalAccountMigrationAsync(string root, X509Certificate2 ca, X509Certificate2 serverA,
        X509Certificate2 clientA, string nameA, X509Certificate2 serverB, X509Certificate2 clientB, string nameB,
        bool interruptArchive, CancellationToken stop)
    {
        const HaExclusiveRole role = HaExclusiveRole.Configuration;
        const string org = "fixture-migration-org", hub = "fixture-migration-hub", user = "fixture-user";
        var topology = new HaRoleTopology("tls-migration-fixture", 8, "node-a", "node-b", "node-a", "node-b");
        string folderA = Path.Combine(Path.GetFullPath(root), "migration-" + Guid.NewGuid().ToString("N"), "a");
        string folderB = Path.Combine(Path.GetDirectoryName(folderA)!, "b");
        StorageSecurity.EnsurePrivateDirectory(folderA);
        StorageSecurity.EnsurePrivateDirectory(folderB);
        var storeA = new ConfigurationStore(folderA);
        var storeB = new ConfigurationStore(folderB);
        var configuration = ProductConfiguration.Empty with
        {
            Organizations = [new Organization(org, "Fixture migration")], Hubs = [new Hub(hub, org)]
        };
        _ = storeA.Commit(configuration, 0, "fixture-admin", "create migration fixture scope");
        const string history = "configuration-history.json";
        File.Copy(Path.Combine(folderA, history), Path.Combine(folderB, history));
        var accounts = new LocalHubAccounts(folderA);
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var create = new LocalHubAccountChange([new LocalHubGroup("fixture-group", "Fixture group", ["l3"], [])],
            [new LocalHubAccountInput(user, true, ["fixture-group"], [], [], password)]);
        _ = accounts.Commit(org, hub, create, 0, storeA, "fixture-admin", "create standalone account");
        var update = create with { Accounts = [create.Accounts[0] with { Password = null }] };
        var account = accounts.Commit(org, hub, update, 1, storeA, "fixture-admin", "preserve standalone password").Accounts.Single();
        Check(accounts.Verify(org, hub, user, password, "l3") == account.SubjectId, "standalone account works before enrollment");

        var a = Enroll(folderA, topology);
        var b = Enroll(folderB, topology with { LocalNode = "node-b", PeerNode = "node-a" });
        var publisherA = Publisher(a, storeA, serverA, clientB);
        var publisherB = Publisher(b, storeB, serverB, clientA);
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var addrA = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var addrB = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var runA = publisherA.RunAsync(endpoint => addrA.SetResult(endpoint), done.Token);
        var runB = publisherB.RunAsync(endpoint => addrB.SetResult(endpoint), done.Token);
        try
        {
            var toA = new RemoteRoleEvidenceClient(await addrA.Task.WaitAsync(stop), nameA, Pin(serverA), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            var endpointB = await addrB.Task.WaitAsync(stop);
            var toB = new RemoteRoleEvidenceClient(endpointB, nameB, Pin(serverB), clientA,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            var wrongPeer = new RemoteRoleEvidenceClient(endpointB, nameB, Pin(serverB), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            var review = HaLocalAccountMigration.Review(a, storeA);
            Check(review.Plan is { ConfigurationRevision: 1, AccountRevision: 2 } &&
                review.Plan.ConfigurationSha256 == storeB.HistorySha256(), "migration review covers standalone source and exact replica history");
            await RequireRefusedAsync(review with { Epoch = review.Epoch + 1 }, toB);
            await RequireRefusedAsync(review, wrongPeer);
            Check(a.Read(role).Phase == HaLocalRolePhase.Initial && storeA.Read().Revision == 1,
                "scope and mTLS refusals leave the role and history unchanged");

            string source = Path.Combine(folderA, "local-hub-accounts.json");
            if (interruptArchive)
            {
                using var pending = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
                bool archiveBlocked = false;
                try { _ = await ApplyAsync(review, toB); }
                catch (IOException) { archiveBlocked = true; }
                Check(archiveBlocked && storeA.Read().Revision == 2 && File.Exists(source),
                    "authenticated import publishes exactly once even when the source rename is blocked");
                bool exportRefused = false;
                try { _ = await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop, includeLocalHubAccounts: true); }
                catch (InvalidDataException) { exportRefused = true; }
                Check(exportRefused && storeB.Read().Revision == 1, "pending archive keeps the history from being served");
            }
            else
            {
                var applied = await ApplyAsync(review, toB);
                Check(applied is { ConfigurationRevision: 2, AccountRevision: 2, AlreadyCommitted: false } &&
                    !File.Exists(source), "initial import publishes and archives the standalone source");
            }

            var reopened = new ConfigurationStore(folderA);
            var recoveredReview = HaLocalAccountMigration.Review(a, reopened);
            Check(recoveredReview == review, "the original review can be retrieved from a reopened store");
            var resumed = await HaLocalAccountMigration.ApplyAsync(a, wrongPeer, reopened, recoveredReview, "fixture-admin",
                "resume reviewed import", () => true, stop);
            Check(resumed is { ConfigurationRevision: 2, AccountRevision: 2, AlreadyCommitted: true } &&
                !File.Exists(source) && File.Exists(Path.Combine(folderA, "local-hub-accounts-pre-ha.json")),
                "a matching publication completes or confirms its archive after reopening the store");
            Check(await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop, includeLocalHubAccounts: true)
                is { Applied: true, Revision: 2 }, "completed migration replicates over mTLS");
            using var permit = await HaRolePeerExchange.AcquireConfigurationAsync(a, toB, reopened.HistorySha256(), stop);
            Check(reopened.VerifyHaLocalAccount(permit, org, hub, user, password, "l3") == account.SubjectId &&
                reopened.VerifyHaLocalAccount(permit, org, hub, user, password, "l2") is null &&
                new LocalHubAccounts(folderB).Read(org, hub).Accounts.Single().SubjectId == account.SubjectId,
                "migration preserves identity, credential and permitted mode");
            Console.WriteLine(interruptArchive
                ? "PASS mTLS local-account migration resumes interrupted archive and preserves account state"
                : "PASS mTLS local-account migration publishes once, archives its source and preserves account state");

            Task<LocalAccountMigrationResult> ApplyAsync(HaLocalAccountMigrationReview plan, RemoteRoleEvidenceClient peer) =>
                HaLocalAccountMigration.ApplyAsync(a, peer, storeA, plan, "fixture-admin", "reviewed import", () => true, stop);

            async Task RequireRefusedAsync(HaLocalAccountMigrationReview plan, RemoteRoleEvidenceClient peer)
            {
                try { _ = await ApplyAsync(plan, peer); }
                catch (InvalidOperationException) { return; }
                throw new InvalidOperationException("An unverified migration was accepted.");
            }
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(runA, runB);
        }

        RemoteRoleEvidencePublisher Publisher(HaRoleAuthority authority, ConfigurationStore store,
            X509Certificate2 server, X509Certificate2 client) =>
            new(new(IPAddress.Loopback, 0), server, Pin(client), 4, TimeSpan.FromSeconds(3),
                HaRolePeerExchange.ForConfigurationPublisher(authority, store, () => true, () => null,
                    allowLocalHubAccounts: true), HaConfigurationReplication.MaxReplyBytes, Trust(ca, false));

        static HaRoleAuthority Enroll(string directory, HaRoleTopology topology)
        {
            string journal = ConfigurationStore.AuthorityDirectory(directory);
            StorageSecurity.EnsurePrivateDirectory(journal);
            var authority = new HaRoleAuthority(journal, topology, machineOwned: false);
            authority.Initialize(role);
            return authority;
        }
    }

    private static async Task TestRoleHandoffAsync(string root, X509Certificate2 ca, X509Certificate2 serverA,
        X509Certificate2 clientA, string nameA, X509Certificate2 serverB, X509Certificate2 clientB,
        string nameB, CancellationToken stop)
    {
        const HaExclusiveRole role = HaExclusiveRole.Configuration;
        var pair = new HaRoleTopology("tls-handoff-fixture", 7, "node-a", "node-b", "node-a", "node-b");
        root = Path.Combine(Path.GetFullPath(root), "handoff-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(root);
        var folderA = Path.Combine(root, "a");
        var folderB = Path.Combine(root, "b");
        StorageSecurity.EnsurePrivateDirectory(folderA);
        StorageSecurity.EnsurePrivateDirectory(folderB);
        var authorityA = ConfigurationStore.AuthorityDirectory(folderA);
        var authorityB = ConfigurationStore.AuthorityDirectory(folderB);
        StorageSecurity.EnsurePrivateDirectory(authorityA);
        StorageSecurity.EnsurePrivateDirectory(authorityB);
        var a = new HaRoleAuthority(authorityA, pair, machineOwned: false);
        var b = new HaRoleAuthority(authorityB, pair with { LocalNode = "node-b", PeerNode = "node-a" }, machineOwned: false);
        a.Initialize(role);
        b.Initialize(role);
        HaRoleLease? liveA = null, liveB = null;
        var storeA = new ConfigurationStore(folderA, () => Volatile.Read(ref liveA));
        var storeB = new ConfigurationStore(folderB, () => Volatile.Read(ref liveB));

        var produceA = HaRolePeerExchange.ForConfigurationPublisher(a, storeA,
            () => Volatile.Read(ref liveA) is null, () => Volatile.Read(ref liveA));
        var produceAWithAccounts = HaRolePeerExchange.ForConfigurationPublisher(a, storeA,
            () => Volatile.Read(ref liveA) is null, () => Volatile.Read(ref liveA), allowLocalHubAccounts: true);
        bool publishLocalAccounts = false;
        byte[]? previousFrame = null;
        int replay = 0;
        int legacyOnly = 0;
        var publisherA = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), serverA, Pin(clientB), 4,
            TimeSpan.FromSeconds(3), async (body, cancellation) =>
            {
                if (!HaConfigurationReplication.IsPull(body)) return await produceA(body, cancellation);
                using var request = System.Text.Json.JsonDocument.Parse(body);
                if (Volatile.Read(ref legacyOnly) == 1 &&
                    request.RootElement.GetProperty("operation").GetString() == "pull-history-v2")
                    return null;
                if (Volatile.Read(ref replay) == 1) return Volatile.Read(ref previousFrame);
                var producer = Volatile.Read(ref publishLocalAccounts) ? produceAWithAccounts : produceA;
                var frame = await producer(body, cancellation);
                Volatile.Write(ref previousFrame, frame);
                return frame;
            },
            HaConfigurationReplication.MaxReplyBytes, Trust(ca, false));
        byte[]? firstMutationReply = null;
        bool dropMutationReply = false, replayMutationReply = false;
        var publisherB = new RemoteRoleEvidencePublisher(new(IPAddress.Loopback, 0), serverB, Pin(clientA), 4,
            TimeSpan.FromSeconds(3), HaRolePeerExchange.ForConfigurationPublisher(b, storeB,
                () => Volatile.Read(ref liveB) is null, () => Volatile.Read(ref liveB)),
            HaConfigurationReplication.MaxReplyBytes, Trust(ca, false), (frame, token) =>
            {
                if (Volatile.Read(ref replayMutationReply)) return Task.FromResult(Volatile.Read(ref firstMutationReply));
                var reply = HaConfigurationMutation.Apply(frame, storeB, Volatile.Read(ref liveB), token);
                if (!Volatile.Read(ref dropMutationReply)) return Task.FromResult(reply);
                Volatile.Write(ref firstMutationReply, reply);
                return Task.FromResult<byte[]?>(null);
            });
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var addressA = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var addressB = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var runA = publisherA.RunAsync(endpoint => addressA.SetResult(endpoint), done.Token);
        var runB = publisherB.RunAsync(endpoint => addressB.SetResult(endpoint), done.Token);
        try
        {
            var endpointA = await addressA.Task.WaitAsync(stop);
            var endpointB = await addressB.Task.WaitAsync(stop);
            var toA = new RemoteRoleEvidenceClient(endpointA, nameA, Pin(serverA), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            var toB = new RemoteRoleEvidenceClient(endpointB, nameB, Pin(serverB), clientA,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            using var oldProtocol = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var mistakenChannel = new RemoteObservationClient(endpointA, nameA, Pin(serverA), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            await Reject(() => mistakenChannel.QueryAsync(oldProtocol.Token));
            Check(await toA.QueryAsync("{}"u8.ToArray(), stop) is null, "malformed authenticated request");

            using var holderA = await HaRolePeerExchange.AcquireConfigurationAsync(a, toB, storeA.HistorySha256(), stop);
            Volatile.Write(ref liveA, holderA);
            Check(holderA.State.Epoch == 1 && holderA.State.Holder == "node-a", "initial authority proven by remote node");
            var changed = ProductConfiguration.Empty with
            {
                Organizations = Enumerable.Range(1, 64)
                    .Select(number => new Organization($"fixture-org-{number}", new string('x', 100))).ToArray()
            };
            var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            byte[] update = JsonSerializer.SerializeToUtf8Bytes(changed, json);
            Check(update.Length > 4096, "mutation fixture exceeds ordinary proof limit");
            Check(await HaConfigurationMutation.ForwardAsync(b.Read(role), toA, Guid.NewGuid(), 0, "fixture-admin",
                "mutation path disabled", update, null, stop) is null && storeA.Read().Revision == 0,
                "publisher with no mutation handler refuses otherwise eligible authenticated request");
            try
            {
                _ = await toB.QueryConfigurationMutationAsync(new byte[2 * 1024 * 1024 + 1], stop);
                throw new InvalidOperationException("Oversized mutation request accepted.");
            }
            catch (ArgumentException) { }
            Check(storeA.Commit(changed, 0, "test-admin", "source guarded write").Revision == 1, "initial writer executes");
            var firstDigest = storeA.HistorySha256();
            Check(!await HaRolePeerExchange.ConfirmConfigurationAsync(holderA.State, toB, firstDigest, stop),
                "release preflight refuses a stale peer");
            Check(storeA.ExportForReplication(holderA).Payload.Length > 4096, "fixture exceeds ordinary evidence frame");
            var oldClientRequest = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new
            {
                operation = "pull-history-v1", clusterId = pair.ClusterId, generation = pair.Generation, epoch = 1,
                leader = "node-a", follower = "node-b", nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32))
            });
            bool oldClientBound = false;
            try { _ = await toA.QueryAsync(oldClientRequest, stop); }
            catch (InvalidDataException) { oldClientBound = true; }
            Check(oldClientBound, "ordinary evidence client retains the 4 KiB limit");
            Volatile.Write(ref legacyOnly, 1);
            var copied = await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop);
            Volatile.Write(ref legacyOnly, 0);
            Check(copied is { Applied: true, Revision: 1 } && copied.Sha256 == firstDigest,
                "replica persists a large snapshot from a v1 peer over mTLS");
            Check(await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop) is { Applied: false, Revision: 1 },
                "duplicate pull leaves revision unchanged");
            Check(Volatile.Read(ref previousFrame) is { Length: < 4096 },
                "unchanged v2 response transfers metadata without the history");
            Volatile.Write(ref replay, 1);
            await RequireCatchUpRefusedAsync();
            Volatile.Write(ref replay, 0);
            Check(storeB.HistorySha256() == firstDigest, "captured reply from prior challenge did not change the replica");
            Check(await HaRolePeerExchange.ConfirmConfigurationAsync(holderA.State, toB, firstDigest, stop),
                "release preflight accepts replicated durable history");
            var savedOlderReplica = File.ReadAllBytes(Path.Combine(folderB, "configuration-history.json"));
            Check(storeA.Commit(changed, 1, "test-admin", "source concurrent revision").Revision == 2, "history advances after review");
            try
            {
                holderA.BeginRelease(() => storeA.HistorySha256() == firstDigest);
                throw new Exception("Release accepted an outdated review.");
            }
            catch (InvalidOperationException) { Check(holderA.IsLive, "failed review preserves the live writer"); }

            Volatile.Write(ref liveA, null);
            holderA.Dispose();
            try
            {
                _ = storeA.Commit(changed, 2, "test-admin", "cold store should not write");
                throw new Exception("A cold configuration store wrote without a permit.");
            }
            catch (ConfigurationAuthorityUnavailableException) { }

            Check(await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop) is { Applied: true, Revision: 2 },
                "replica catches up from the retained prior writer after stop");
            var restarted = new HaRoleAuthority(authorityA, pair, machineOwned: false);
            using var resumedA = await HaRolePeerExchange.AcquireConfigurationAsync(restarted, toB,
                storeA.HistorySha256(), stop);
            Check(resumedA.State.Epoch == 1 && resumedA.IsLive, "fresh proof restores the permit after catch-up");
            Volatile.Write(ref liveA, resumedA);
            var reviewed = storeA.HistorySha256();
            Check(await HaRolePeerExchange.ConfirmConfigurationAsync(resumedA.State, toB, reviewed, stop),
                "fresh review matches");
            var pending = resumedA.BeginRelease(() => storeA.HistorySha256() == reviewed);
            Volatile.Write(ref liveA, null);
            await RequireRejectedAsync(b, toA);
            Check(a.CompleteRelease(role, pending.Transfer, () => true).Epoch == 2, "verified fixture effect completed");
            await RequireCatchUpRefusedAsync();
            var wrongIdentity = new RemoteRoleEvidenceClient(endpointA, nameA, Pin(serverA), clientA,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            await RequireRejectedAsync(b, wrongIdentity);
            var knownReplica = File.ReadAllBytes(Path.Combine(folderB, "configuration-history.json"));
            File.WriteAllBytes(Path.Combine(folderB, "configuration-history.json"), savedOlderReplica);
            await RequireRejectedAsync(b, toA);
            File.WriteAllBytes(Path.Combine(folderB, "configuration-history.json"), knownReplica);
            using var holderB = await HaRolePeerExchange.AcquireConfigurationAsync(b, toA, storeB.HistorySha256(), stop);
            Volatile.Write(ref liveB, holderB);
            Check(holderB.State.Epoch == 2 && holderB.State.Holder == "node-b" &&
                holderB.State.Transfer == pending.Transfer, "typed proof over distinct mTLS channel transfers authority");
            Check(storeB.Commit(changed, 2, "test-admin", "receiver guarded write").Revision == 3,
                "receiver can commit a real configuration through its live permit");
            var reversed = await HaConfigurationReplication.CatchUpAsync(a, toB, storeA, stop);
            Check(reversed is { Applied: true, Revision: 3 } && reversed.Sha256 == storeB.HistorySha256(),
                "replication direction follows the new writer");
            Console.WriteLine("PASS durable mTLS catch-up, v1 compatibility, v2 short response, cold read-only recovery and authority transfer");

            var follower = a.Read(role);
            var operation = Guid.NewGuid();
            const string administrator = "fixture-follower-admin", reason = "change depuis le suiveur";
            byte[] mutation = JsonSerializer.SerializeToUtf8Bytes(changed with
            {
                Organizations = [..changed.Organizations, new Organization("explicit-fixture", "Fixture mutation")]
            }, json);
            var impostor = new RemoteRoleEvidenceClient(endpointB, nameB, Pin(serverB), clientB,
                TimeSpan.FromSeconds(3), Trust(ca, true));
            Check(await HaConfigurationMutation.ForwardAsync(follower, impostor, operation, 3, administrator,
                reason, mutation, null, stop) is null, "mutating peer pin is verified");
            Check(await HaConfigurationMutation.ForwardAsync(follower with { Epoch = follower.Epoch - 1 }, toB,
                operation, 3, administrator, reason, mutation, null, stop) is null && storeB.Read().Revision == 3,
                "prior epoch mutation is refused before persistence");
            Volatile.Write(ref dropMutationReply, true);
            Check(await HaConfigurationMutation.ForwardAsync(follower, toB, operation, 3, administrator,
                reason, mutation, null, stop) is null && storeB.Read().Revision == 4 && storeA.Read().Revision == 3,
                "lost response leaves an actual leader-local commit and no follower write");
            Volatile.Write(ref dropMutationReply, false);
            Volatile.Write(ref replayMutationReply, true);
            Check(await HaConfigurationMutation.ForwardAsync(follower, toB, operation, 3, administrator,
                reason, mutation, null, stop) is null, "a previous acknowledgement cannot answer a fresh nonce");
            Volatile.Write(ref replayMutationReply, false);
            Check(await HaConfigurationMutation.ForwardAsync(follower, toB, operation, 3, administrator,
                reason, mutation, null, stop) is { Applied: false, Configuration.Revision: 4 },
                "retry returns the durable revision after losing the first acknowledgement");
            bool differentMutationRefused = false;
            try { _ = await HaConfigurationMutation.ForwardAsync(follower, toB, operation, 3, administrator,
                reason, update, null, stop); }
            catch (InvalidOperationException) { differentMutationRefused = true; }
            Check(differentMutationRefused && storeB.Read().Revision == 4, "reusing a key for another mutation is refused");
            Check(await HaConfigurationMutation.ForwardAsync(follower, toB, Guid.NewGuid(), 4, administrator,
                "rollback fixture", null, 3, stop) is { Applied: true, Configuration.Revision: 5 },
                "forwarded rollback produces a new durable revision");
            Check(await HaConfigurationReplication.CatchUpAsync(a, toB, storeA, stop) is { Applied: true, Revision: 5 },
                "replica catches up including mutation keys and audit metadata");
            using (var history = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(folderA, "configuration-history.json"))))
            {
                var entry = history.RootElement.GetProperty("entries")[3];
                Check(entry.GetProperty("actor").GetString() == administrator && entry.GetProperty("reason").GetString() == reason,
                    "authenticated administrator and audit reason survive replication");
            }
            var returning = holderB.BeginRelease();
            Volatile.Write(ref liveB, null);
            Check(b.CompleteRelease(role, returning.Transfer, () => true).Epoch == 3, "return to the original holder");
            using var returnedA = await HaRolePeerExchange.AcquireConfigurationAsync(a, toB, storeA.HistorySha256(), stop);
            Check(storeA.CommitHaMutation(returnedA, operation, 3, administrator, reason,
                    ConfigurationStore.Parse(mutation), null) is { Applied: false, Configuration.Revision: 4 } &&
                storeA.Read().Revision == 5, "replicated idempotency survives promotion without rewinding history");
            Console.WriteLine("PASS mTLS follower mutations, opt-in, lost acknowledgement, retries and rollback across promotion");

            Volatile.Write(ref liveA, returnedA);
            var accountProduct = storeA.Read();
            string org = accountProduct.Organizations[0].Id;
            const string hub = "fixture-account-hub", user = "fixture-account";
            string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            Check(storeA.Commit(accountProduct with { Hubs = [new Hub(hub, org)] }, 5, administrator,
                "fixture account scope").Revision == 6, "configured hub before account mutation");
            var offer = new LocalHubAccountChange([new LocalHubGroup("fixture-group", "Fixture group", ["l2"], [])],
                [new LocalHubAccountInput(user, true, ["fixture-group"], [], [], password)]);
            var desired = storeA.CommitHaLocalAccounts(returnedA, org, hub, offer, 0, administrator, "fixture account creation");
            Check(storeA.Read().Revision == 7 && desired is { Revision: "1", Accounts.Length: 1 }, "account and product revisions advance atomically");
            string subject = desired.Accounts[0].SubjectId;
            Check(storeA.VerifyHaLocalAccount(returnedA, org, hub, user, password, "l2") == subject,
                "active holder verifies the local password and inherited grants");
            await RequireCatchUpRefusedAsync(includeAccounts: true);
            Volatile.Write(ref publishLocalAccounts, true);
            await RequireCatchUpRefusedAsync();
            Check(storeB.Read().Revision == 5, "account history stays private unless both ends opt in");
            Check(await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop, includeLocalHubAccounts: true)
                is { Revision: 7, Applied: true }, "authenticated opted-in peer catches up account state");
            Check(new LocalHubAccounts(folderB).Read(org, hub).Accounts.Single().SubjectId == subject &&
                new LocalHubAccounts(folderB).Verify(org, hub, user, password, "l2") is null,
                "follower can show the account but cannot authenticate it");

            var accountDigest = storeA.HistorySha256();
            Check(await HaRolePeerExchange.ConfirmConfigurationAsync(returnedA.State, toB, accountDigest, stop),
                "configuration authority proof covers the full account state before release");
            var accountRelease = returnedA.BeginRelease(() => storeA.HistorySha256() == accountDigest);
            Volatile.Write(ref liveA, null);
            Check(a.CompleteRelease(role, accountRelease.Transfer, () => true).Epoch == 4, "verified fixture effect releases account writer");
            using var promotedAccounts = await HaRolePeerExchange.AcquireConfigurationAsync(b, toA, storeB.HistorySha256(), stop);
            Check(storeB.VerifyHaLocalAccount(promotedAccounts, org, hub, user, password, "l2") == subject,
                "promoted writer preserves the subject and verifies the existing password");
            var disabled = offer with { Accounts = [offer.Accounts[0] with { Enabled = false, Password = null }] };
            _ = storeB.CommitHaLocalAccounts(promotedAccounts, org, hub, disabled, 1, administrator, "fixture account disabled");
            Check(storeB.VerifyHaLocalAccount(promotedAccounts, org, hub, user, password, "l2") is null,
                "disabled account is denied after the configuration commit");
            Console.WriteLine("PASS mTLS local accounts opt-in, persisted authentication after promotion and immediate disable");

            async Task RequireRejectedAsync(HaRoleAuthority candidate, RemoteRoleEvidenceClient channel)
            {
                try { using var unexpected = await HaRolePeerExchange.AcquireConfigurationAsync(candidate, channel, storeB.HistorySha256(), stop); }
                catch (InvalidOperationException) { return; }
                throw new InvalidOperationException("Unverified role was accepted.");
            }

            async Task RequireCatchUpRefusedAsync(bool includeAccounts = false)
            {
                try { _ = await HaConfigurationReplication.CatchUpAsync(b, toA, storeB, stop, includeLocalHubAccounts: includeAccounts); }
                catch (InvalidDataException) { return; }
                throw new InvalidOperationException("Unverified history was accepted.");
            }
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(runA, runB);
        }
    }

    private static async Task TestChannelsAsync(X509Certificate2 ca, X509Certificate2 server, X509Certificate2 client,
        X509Certificate2 stranger, X509Certificate2 revoked, string name, CancellationToken cancellationToken)
    {
        int calls = 0;
        byte[]? response = [1, 2, 3];
        var publisher = new RemoteObservationPublisher(new(IPAddress.Loopback, 0), server, [Pin(client), Pin(revoked)], 2,
            TimeSpan.FromSeconds(3), _ => { Interlocked.Increment(ref calls); return Task.FromResult<byte[]?>(response); }, Trust(ca, false));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task run = publisher.RunAsync(ep => listening.SetResult(ep), stop.Token);
        try
        {
            var endpoint = await listening.Task.WaitAsync(cancellationToken);
            RemoteObservationClient Create(X509Certificate2 cert, string host, string pin) =>
                new(endpoint, host, pin, cert, TimeSpan.FromSeconds(3), Trust(ca, true));
            var valid = Create(client, name, Pin(server));
            Check((await valid.QueryAsync(cancellationToken))!.SequenceEqual(new byte[] { 1, 2, 3 }), "payload");
            response = null;
            Check(await valid.QueryAsync(cancellationToken) is null, "unavailable");
            response = new byte[4096];
            Check((await valid.QueryAsync(cancellationToken))!.Length == 4096, "maximum length");
            int before = calls;
            await Reject(() => Create(stranger, name, Pin(server)).QueryAsync(cancellationToken));
            await Reject(() => Create(revoked, name, Pin(server)).QueryAsync(cancellationToken));
            await Reject(() => Create(client, name, new string('0', 64)).QueryAsync(cancellationToken));
            await Reject(() => Create(client, "wrong.example.test", Pin(server)).QueryAsync(cancellationToken));
            await Reject(async () =>
            {
                using var socket = new TcpClient();
                await socket.ConnectAsync(endpoint, cancellationToken);
                using var tls = new SslStream(socket.GetStream());
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = name, EnabledSslProtocols = SslProtocols.Tls13, AllowTlsResume = false,
                    ApplicationProtocols = [new SslApplicationProtocol("kermaria-ingress-observation/1")],
                    CertificateChainPolicy = Trust(ca, true)
                }, cancellationToken);
                await tls.WriteAsync("KVP-OBS1"u8.ToArray(), cancellationToken);
                await tls.ReadExactlyAsync(new byte[4], cancellationToken);
            });
            Check(calls == before, "unauthenticated requests reached callback");
            Console.WriteLine("PASS remote observation mTLS, name and pins, revoked client rejected using a signed online test CRL");
        }
        finally { stop.Cancel(); await run.WaitAsync(cancellationToken); }
    }

    private static async Task ServeCrlAsync(TcpListener listener, string path, byte[] crl, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(stop);
                await using var stream = client.GetStream();
                using var input = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                var request = await input.ReadLineAsync(stop);
                while (await input.ReadLineAsync(stop) is { Length: > 0 }) { }
                if (request != $"GET {path} HTTP/1.1" && request != $"GET {path} HTTP/1.0")
                {
                    await stream.WriteAsync("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), stop);
                    continue;
                }
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {crl.Length}\r\nConnection: close\r\n\r\n"), stop);
                await stream.WriteAsync(crl, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (IOException) when (stop.IsCancellationRequested) { }
    }

    private static async Task TestMixedRelayAsync(X509Certificate2 server, X509Certificate2 client,
        X509Certificate2 authority, string serverName, CancellationToken stop)
    {
        const string digest = "abababababababababababababababababababababababababababababababab";
        var maxAge = TimeSpan.FromSeconds(4);
        using var localData = new TcpListener(IPAddress.Loopback, 0);
        using var remoteData = new TcpListener(IPAddress.Loopback, 0);
        using var localStatus = new TcpListener(IPAddress.Loopback, 0);
        using var remoteStatus = new TcpListener(IPAddress.Loopback, 0);
        foreach (var listener in new[] { localData, remoteData, localStatus, remoteStatus }) listener.Start();

        var local = new Backend("local", (IPEndPoint)localData.LocalEndpoint);
        var remote = new Backend("remote", (IPEndPoint)remoteData.LocalEndpoint);
        LocalAdmissionSource Source(Backend backend, TcpListener listener) => new(backend.Id,
            ((IPEndPoint)listener.LocalEndpoint).Port, "org-a", 1, digest, LocalAdmissionProbeTests.FixtureKey);
        var membership = new ObservationMember("fixture-cluster", "fixture-node", 7);
        var produce = RemoteAdmissionEvidence.CreatePublisher(Source(remote, remoteStatus), remote, membership, maxAge);
        var publisher = new RemoteObservationPublisher(new(IPAddress.Loopback, 0), server, [Pin(client)], 8,
            TimeSpan.FromSeconds(2), produce, Trust(authority, false));
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        using var publisherStop = CancellationTokenSource.CreateLinkedTokenSource(done.Token);
        int localEligible = 0;
        var localFeed = LocalAdmissionProbeTests.PublishAsync(localStatus, local.Address, digest,
            () => Volatile.Read(ref localEligible) == 1, done.Token);
        var remoteFeed = LocalAdmissionProbeTests.PublishAsync(remoteStatus, remote.Address, digest, () => true, done.Token);
        var publisherAddress = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var publish = publisher.RunAsync(ep => publisherAddress.SetResult(ep), publisherStop.Token);
        Task? relay = null;
        try
        {
            var transport = new RemoteObservationClient(await publisherAddress.Task.WaitAsync(stop), serverName,
                Pin(server), client, TimeSpan.FromSeconds(2), Trust(authority, true));
            var peer = new RemoteAdmissionSource(remote.Id, "org-a", 1, digest, membership, transport);
            var proof = await transport.QueryAsync(stop) ?? throw new InvalidOperationException("Missing remote proof.");
            var now = DateTimeOffset.UtcNow;
            Check(RemoteAdmissionEvidence.Parse(proof, peer, remote, now, maxAge) is { Ready: true }, "remote scope");
            Check(RemoteAdmissionEvidence.Parse(proof, peer with { Expected = membership with { Generation = 8 } }, remote,
                now, maxAge) is null, "different generation");
            Check(RemoteAdmissionEvidence.Parse(proof, peer with { Expected = membership with { NodeId = "other-node" } }, remote,
                now, maxAge) is null, "different node");
            Check(RemoteAdmissionEvidence.Parse(proof, peer with { Expected = membership with { ClusterId = "other-cluster" } }, remote,
                now, maxAge) is null, "different cluster");
            Check(RemoteAdmissionEvidence.Parse(proof, peer with { PolicyRevision = 2 }, remote, now, maxAge) is null, "different policy");
            Check(RemoteAdmissionEvidence.Parse(proof, peer, remote with { Address = local.Address }, now, maxAge) is null, "different data listener");
            Check(RemoteAdmissionEvidence.Parse(proof, peer, remote, now.AddSeconds(5), maxAge) is null, "stale mTLS observation");

            var runtime = new AdmissionIngress(new(new(IPAddress.Loopback, 0), [local, remote], 8,
                TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan, maxAge), [Source(local, localStatus)],
                [peer], local.Id, TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(2));
            var relayAddress = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
            relay = runtime.RunAsync(ep => relayAddress.SetResult(ep), done.Token);
            var ingress = await relayAddress.Task.WaitAsync(stop);
            await WaitForAsync(runtime, remote.Id, true, stop);
            using var old = new TcpClient(AddressFamily.InterNetwork);
            await old.ConnectAsync(ingress, stop);
            using var established = await remoteData.AcceptTcpClientAsync(stop);
            await ExchangeAsync(old, established, 33, stop);

            publisherStop.Cancel();
            await publish.WaitAsync(stop);
            await WaitForAsync(runtime, remote.Id, false, stop);
            using var denied = new TcpClient(AddressFamily.InterNetwork);
            await denied.ConnectAsync(ingress, stop);
            var buffer = new byte[1];
            Check(await denied.GetStream().ReadAsync(buffer, stop) == 0, "new connection without proof");
            await ExchangeAsync(old, established, 34, stop);

            Volatile.Write(ref localEligible, 1);
            await WaitForAsync(runtime, local.Id, true, stop);
            using var next = new TcpClient(AddressFamily.InterNetwork);
            await next.ConnectAsync(ingress, stop);
            using var recovered = await localData.AcceptTcpClientAsync(stop);
            await ExchangeAsync(next, recovered, 35, stop);
            Console.WriteLine("PASS mTLS evidence drives relay routing, generation/scope checked, peer loss guards new connections");
        }
        finally
        {
            publisherStop.Cancel();
            done.Cancel();
            await Task.WhenAll(publish, relay ?? Task.CompletedTask, localFeed, remoteFeed);
        }

    }

    private static async Task WaitForAsync(AdmissionIngress ingress, string id, bool ready, CancellationToken stop)
    {
        while (ingress.ReadSnapshot().Readiness.Any(observation => observation.BackendId == id) != ready)
            await Task.Delay(20, stop);
    }

    private static async Task ExchangeAsync(TcpClient client, TcpClient backend, byte value, CancellationToken stop)
    {
        var sent = new byte[] { value };
        var received = new byte[1];
        await client.GetStream().WriteAsync(sent, stop);
        await backend.GetStream().ReadExactlyAsync(received, stop);
        Check(received[0] == value, "data reached selected backend");
        await backend.GetStream().WriteAsync(sent, stop);
        await client.GetStream().ReadExactlyAsync(received, stop);
        Check(received[0] == value, "return on expected client");
    }

    private static async Task Reject(Func<Task> action)
    {
        try { await action(); }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException) { return; }
        throw new Exception("Expected authentication rejection.");
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static string Pin(X509Certificate2 cert) => Convert.ToHexString(SHA256.HashData(cert.RawData));
    private static X509ChainPolicy Trust(X509Certificate2 ca, bool server)
    {
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(2), DisableCertificateDownloads = true };
        policy.CustomTrustStore.Add(ca);
        policy.ApplicationPolicy.Add(new Oid(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2"));
        return policy;
    }
    private static X509Certificate2 Issue(X509Certificate2 ca, string name, bool server, DateTimeOffset now, string crlUrl)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") }, true));
        req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        if (server) { var san = new SubjectAlternativeNameBuilder(); san.AddDnsName(name); req.CertificateExtensions.Add(san.Build()); }
        using var leaf = req.Create(ca, now.AddMinutes(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
        using var keyed = leaf.CopyWithPrivateKey(key);
        if (!OperatingSystem.IsWindows()) return leaf.CopyWithPrivateKey(key);
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var pfx = keyed.Export(X509ContentType.Pkcs12, password);
        try { return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }
}
