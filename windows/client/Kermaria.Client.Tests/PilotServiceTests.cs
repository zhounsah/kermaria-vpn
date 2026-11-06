#if PILOT_SERVICE_TESTS
using System.Net;
using System.IO.Pipes;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.Agent;

// Linked by a standalone test runner; no Windows service or driver is started.
internal static class PilotServiceTests
{
    private sealed class MemoryJournal : INetworkJournal
    {
        internal NetworkJournal? Entry;
        public NetworkJournal? Read() => Entry;
        public void Save(NetworkJournal entry) => Entry = entry;
        public void Clear() => Entry = null;
    }
    private sealed class NetworkBackend : INetworkChangeBackend
    {
        internal bool Present, FailDelete;
        public void VerifyAdapter(string identity, int index) { }
        public NetworkObjectState Inspect(NetworkChangeSet set, NetworkOperation op) => Present ? NetworkObjectState.Owned : NetworkObjectState.Absent;
        public void Create(NetworkChangeSet set, NetworkOperation op) => Present = true;
        public void DeleteOwned(NetworkChangeSet set, NetworkOperation op)
        { if (FailDelete) throw new IOException("rollback refusé"); Present = false; }
    }
    private static void Require(bool value, string message) { if (!value) throw new Exception(message); }
    private static void TestEffectiveL3(PilotProfile profile, byte[] certificate)
    {
        var s = profile.Settings;
        var proof = new AcceptedSessionLab(new FrameBridgeBinding(Convert.ToHexString(s.Profile.InstanceId), "org", "hub", new string('A', 32), 1), 7,
            (ulong)DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds());
        var cert = Convert.ToHexString(s.ClientSha256).ToLowerInvariant();
        var routes = new[] { new { prefix = "10.20.0.0/16", next_hop = "10.1.0.1" } };
        var dns = new[] { new { suffix = "lab.example", servers = new[] { "10.20.1.53" } } };
        var doc = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new {
            version = 2, lab_only = true, organization_id = "org", revision = 7,
            issued_at = DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds(), expires_at = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds(),
            revoked_subjects = Array.Empty<string>(), bindings = new[] { new { organization_id = "org", hub_id = "hub", port_id = 1, vlan_id = 10,
                source_mac = s.Profile.Mac.ToArray().Select(x => (int)x).ToArray(), certificate_der = certificate.Select(x => (int)x).ToArray() } },
            router = new { client_networks = new[] { new { hub_id = "hub", port_id = 1, certificate_sha256 = cert, routes, dns } } }
        });
        var envelope = System.Text.Json.JsonSerializer.SerializeToNode(new { mode = "LAB_ONLY", organization = "org", hubId = "hub", portId = 1,
            certificateSha256 = cert, revision = "7", generation = new string('a', 32),
            policySha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(doc)).ToLowerInvariant(),
            policyDocumentBase64 = Convert.ToBase64String(doc), policySignatureBase64 = Convert.ToBase64String(new byte[64]), routes, dns })!;
        var adapter = new PilotMiniport("LAB-PNP", Guid.NewGuid(), 42, s.Profile.Luid, Convert.ToHexString(s.Profile.InstanceId), Convert.ToHexString(s.Profile.Mac));
        var session = Guid.NewGuid();
        byte[] Bytes() => System.Text.Encoding.UTF8.GetBytes(envelope.ToJsonString());
        var set = EffectiveL3ClientLab.Parse(Bytes(), profile with { L3Required = true }, session, proof, adapter);
        Require(set.SessionGeneration == session && set.Routes.Single().NextHop == "10.1.0.1" && set.Dns.Single().Suffix == "lab.example",
            "droits L3 non extraits de la preuve synthétique");
        bool dnsUnavailable = false;
        try { EffectiveL3ClientLab.EnsureSupported(set); } catch (NotSupportedException) { dnsUnavailable = true; }
        Require(dnsUnavailable, "autorisation DNS acceptée sans backend natif");
        EffectiveL3ClientLab.EnsureSupported(set with { Dns = [] });
        foreach (string key in new[] { "organization", "certificateSha256", "revision", "generation", "policySha256" })
        {
            var saved = envelope[key]!.DeepClone(); envelope[key] = "invalid";
            bool denied = false;
            try { EffectiveL3ClientLab.Parse(Bytes(), profile, session, proof, adapter); } catch (InvalidDataException) { denied = true; }
            Require(denied, "enveloppe altérée acceptée : " + key);
            envelope[key] = saved;
        }
        envelope["routes"]![0]!["next_hop"] = "10.1.0.2";
        bool changed = false;
        try { EffectiveL3ClientLab.Parse(Bytes(), profile, session, proof, adapter); } catch (InvalidDataException) { changed = true; }
        Require(changed, "route différente de la politique acceptée");
        Require(EffectiveL3ClientLab.CompatibleNextHop(IPAddress.Parse("10.1.0.2"), IPAddress.Parse("255.255.255.0"), IPAddress.Parse("10.1.0.1")), "passerelle privée valide refusée");
        foreach (var pair in new[] { ("0.0.0.0", "10.1.0.1"), ("255.255.255.0", "10.1.1.1"),
            ("255.255.255.0", "10.1.0.255"), ("255.255.255.0", "10.1.0.2"), ("255.255.0.255", "10.1.0.1") })
            Require(!EffectiveL3ClientLab.CompatibleNextHop(IPAddress.Parse("10.1.0.2"), IPAddress.Parse(pair.Item1), IPAddress.Parse(pair.Item2)), "passerelle invalide acceptée");
    }
    private static PilotRequest Request(string op, string? profile = null, Guid? command = null, Guid? session = null) =>
        new(1, new string('A', 64), Guid.NewGuid(), op, profile, command, session);
    private static PilotProfile Profile(string id, string sid)
    {
        var identity = new AuthorizedSessionProfileLab(1, Enumerable.Repeat((byte)1, 16).ToArray(), [2, 0, 0, 0, 0, 1], "org", "hub", 1, 1);
        var settings = new LabServiceSettings(identity, new IPEndPoint(IPAddress.Parse("198.18.10.3"), 0),
            new IPEndPoint(IPAddress.Parse("198.18.10.1"), 443), "server", new byte[32], new byte[32], ActiveTrialEnabled: true);
        return new(id, id, new HashSet<string> { sid }, settings);
    }
    private static async Task Until(Func<bool> condition)
    {
        for (int n = 0; n < 100; n++) { if (condition()) return; await Task.Delay(10); }
        throw new Exception("Transition expirée");
    }
    // The route API, adapter check, relay response and session are doubles. No native calls.
    private sealed class RouteOnlyApi : IWindowsRouteApi
    {
        internal readonly List<NativeIpv4Route> Rows = [];
        internal int Creates, Deletes;
        internal bool FailCreate, FailDelete, FailReadAfterCreate;
        public NativeIpv4Route[] List()
        {
            if (FailReadAfterCreate && Creates > 0) throw new IOException("lecture IP Helper incertaine");
            return Rows.ToArray();
        }
        public void Create(NativeIpv4Route row)
        {
            Creates++;
            if (FailCreate) { Rows.Add(row); throw new IOException("création incertaine"); }
            Rows.Add(row);
        }
        public void Delete(NativeIpv4Route row)
        {
            Deletes++;
            if (FailDelete) throw new IOException("suppression refusée");
            if (!Rows.Remove(row)) throw new IOException("route absente");
        }
    }

    private static async Task TestRouteOnlyIntegration()
    {
        const string sid = "S-1-5-21-1-2-3-1001";
        var fixture = Path.GetFullPath("lab/fixtures/sprint11-2-route-only");
        var document = File.ReadAllBytes(Path.Combine(fixture, "policy.json"));
        var signature = File.ReadAllBytes(Path.Combine(fixture, "policy.sig"));
        var certBytes = System.Text.Encoding.UTF8.GetBytes("LAB_ONLY synthetic certificate bytes - not DER or mTLS");
        var baseProfile = Profile("route-only", sid);
        var settings = baseProfile.Settings with { ClientSha256 = System.Security.Cryptography.SHA256.HashData(certBytes) };
        var profile = baseProfile with { Settings = settings, L3Required = true };
        var proof = new AcceptedSessionLab(new FrameBridgeBinding(Convert.ToHexString(settings.Profile.InstanceId),
            "org", "hub", new string('A', 32), 1), 7, (ulong)DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds());
        var adapter = new PilotMiniport("LAB-PNP", Guid.NewGuid(), 42, settings.Profile.Luid,
            Convert.ToHexString(settings.Profile.InstanceId), Convert.ToHexString(settings.Profile.Mac));
        var cert = Convert.ToHexString(settings.ClientSha256).ToLowerInvariant();
        var routes = new[] { new { prefix = "10.20.1.0/24", next_hop = "10.1.0.1" } };
        var envelope = System.Text.Json.JsonSerializer.SerializeToNode(new {
            mode = "LAB_ONLY", organization = "org", hubId = "hub", portId = 1, certificateSha256 = cert,
            revision = "7", generation = new string('a', 32),
            policySha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(document)).ToLowerInvariant(),
            policyDocumentBase64 = Convert.ToBase64String(document), policySignatureBase64 = Convert.ToBase64String(signature), routes,
            dns = Array.Empty<object>() })!;
        byte[] Bytes() => System.Text.Encoding.UTF8.GetBytes(envelope.ToJsonString());
        // Parse consumes the relay's attestation; it does not verify Ed25519 locally.
        NetworkChangeSet Parse(Guid generation) => EffectiveL3ClientLab.Parse(Bytes(), profile, generation, proof, adapter);
        var signedSet = Parse(Guid.NewGuid());
        Require(signedSet.Routes.Single().Prefix == "10.20.1.0/24", "préfixe signé non conservé");
        bool emptyDenied = false;
        try { EffectiveL3ClientLab.EnsureSupported(signedSet with { Routes = [], Dns = [] }); }
        catch (InvalidDataException) { emptyDenied = true; }
        Require(emptyDenied, "profil L3Required accepté sans droit réseau");
        foreach (var field in new[] { "certificateSha256", "generation" })
        {
            var original = envelope[field]!.DeepClone(); envelope[field] = new string('b', field == "generation" ? 32 : 64);
            bool rejected = false;
            try { Parse(Guid.NewGuid()); } catch (InvalidDataException) { rejected = true; }
            Require(rejected, "enveloppe route-only acceptée avec " + field + " incorrect"); envelope[field] = original;
        }
        envelope["routes"]![0]!["prefix"] = "10.20.2.0/24";
        bool unsignedDenied = false;
        try { Parse(Guid.NewGuid()); } catch (InvalidDataException) { unsignedDenied = true; }
        Require(unsignedDenied, "préfixe non signé accepté"); envelope["routes"]![0]!["prefix"] = "10.20.1.0/24";

        foreach (var scenario in new[] { "success", "default", "wrong-adapter", "wrong-session", "interface-conflict", "create", "read-uncertain", "delete", "ambiguous" })
        {
            var api = new RouteOnlyApi();
            var baseline = new NativeIpv4Route { Destination = 123, Mask = 456, InterfaceIndex = 91, Metric1 = 77 };
            api.Rows.Add(baseline);
            if (scenario == "interface-conflict") api.Rows.Add(new NativeIpv4Route {
                Destination = BitConverter.ToUInt32(IPAddress.Parse("10.20.1.0").GetAddressBytes()),
                Mask = BitConverter.ToUInt32(IPAddress.Parse("255.255.255.0").GetAddressBytes()),
                InterfaceIndex = 91 });
            var journal = new MemoryJournal();
            var backend = new WindowsIpv4RouteBackend(api, (id, index) => {
                if (scenario == "wrong-adapter" || id != "LAB-PNP" || index != 42) throw new InvalidDataException("miniport incorrect");
            });
            var network = new NetworkChangeManager(new NetworkBackendRouter(backend, new WindowsNrptBackend(new UnavailableNrptApi())), journal);
            Action<string>? report = null;
            var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task Session(LabServiceSettings _, Action<string> observer, CancellationToken stop)
            {
                report = observer;
                try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
                await finish.Task;
                observer("final_revoke_acknowledged");
            }
            var controller = new PilotControllerLab([profile], _ => { }, Session, _ => "ready", network,
                effectiveNetworkPolicy: (_, id, _) => {
                    var set = Parse(id); EffectiveL3ClientLab.EnsureSupported(set);
                    if (scenario == "default") set = set with { Routes = [new("0.0.0.0/0", "10.1.0.1")], ApprovedPrefixes = ["0.0.0.0/0"] };
                    if (scenario == "wrong-session") set = set with { SessionGeneration = Guid.NewGuid() };
                    return set;
                });
            var start = controller.Handle(sid, Request("connect", profile.Id, Guid.NewGuid()));
            Require(start.state == "Connecting", scenario + ": connexion anticipée");
            await Until(() => report is not null);
            report!("readiness stage=acknowledged session=forged generation=1 admission=1");
            Require(controller.Handle(sid, Request("status")).state == "Connecting" && api.Creates == 0,
                scenario + ": ACK textuel ou effet avant admission");
            api.FailCreate = scenario == "create";
            api.FailReadAfterCreate = scenario == "read-uncertain";
            controller.ObserveAccepted(settings, proof);
            if (scenario is "default" or "wrong-adapter" or "wrong-session" or "interface-conflict" or "create" or "read-uncertain")
            {
                Require(controller.Handle(sid, Request("status")).state == "Quarantine", scenario + ": refus non mis en quarantaine");
                if (scenario is "default" or "wrong-adapter" or "wrong-session" or "interface-conflict")
                    Require(api.Creates == 0, scenario + ": création après refus");
                else Require(api.Rows.Count == 2 && api.Deletes == 0 && journal.Entry is not null, "effet incertain non conservé");
                finish.SetResult(); try { await controller.StopAsync(); } catch (IOException) { }
                continue;
            }
            Require(controller.Handle(sid, Request("status")).state == "Connected" && api.Rows.Count == 2 &&
                api.Rows[1].InterfaceIndex == 42 && journal.Entry is not null, scenario + ": route attendue absente");
            if (scenario == "delete") api.FailDelete = true;
            if (scenario == "ambiguous") { var changed = api.Rows[1]; changed.Metric1++; api.Rows[1] = changed; }
            var response = controller.Handle(sid, Request("disconnect", profile.Id, Guid.NewGuid(), start.sessionId));
            Require(response.state == "Disconnecting" && api.Rows.Count == 2, scenario + ": déconnexion anticipée");
            finish.SetResult();
            await Until(() => controller.Handle(sid, Request("status")).state is "Disconnected" or "Quarantine");
            if (scenario == "success")
                Require(controller.Handle(sid, Request("status")).state == "Disconnected" && journal.Entry is null &&
                    api.Rows.Count == 1 && api.Rows[0].Equals(baseline) && api.Deletes == 1, "rollback exact sur double");
            else
                Require(controller.Handle(sid, Request("status")).state == "Quarantine" && journal.Entry is not null &&
                    api.Rows.Count == 2 && api.Rows[0].Equals(baseline) && (scenario != "ambiguous" || api.Deletes == 0),
                    scenario + ": propriété incertaine ou échec de suppression masqué");
        }
        // The latest controller fetches policy outside its lock: a late response
        // must not create a route after a concurrent disconnect.
        var lookupEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var releaseLookup = new ManualResetEventSlim();
        var sessionEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var overlapApi = new RouteOnlyApi(); var overlapJournal = new MemoryJournal();
        var overlapNetwork = new NetworkChangeManager(new WindowsIpv4RouteBackend(overlapApi, (_, _) => { }), overlapJournal);
        async Task OverlapSession(LabServiceSettings _, Action<string> observer, CancellationToken stop)
        {
            sessionEntered.SetResult();
            try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
            observer("final_revoke_acknowledged");
        }
        var overlap = new PilotControllerLab([profile], _ => { }, OverlapSession, _ => "ready", overlapNetwork,
            effectiveNetworkPolicy: (_, id, _) => {
                lookupEntered.SetResult();
                if (!releaseLookup.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("attente du test");
                return Parse(id);
            });
        var overlapStart = overlap.Handle(sid, Request("connect", profile.Id, Guid.NewGuid()));
        await sessionEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var lateAck = Task.Run(() => overlap.ObserveAccepted(settings, proof));
        try
        {
            await lookupEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Require(overlap.Handle(sid, Request("status")).state == "Connecting" && overlapApi.Creates == 0,
                "recherche de politique doit précéder Connected");
            var disconnect = overlap.Handle(sid, Request("disconnect", profile.Id, Guid.NewGuid(), overlapStart.sessionId));
            Require(disconnect.state == "Disconnecting", "déconnexion bloquée par la recherche de politique");
            await Until(() => overlap.Handle(sid, Request("status")).state == "Disconnected");
        }
        finally { releaseLookup.Set(); }
        await lateAck.WaitAsync(TimeSpan.FromSeconds(5));
        Require(overlap.Handle(sid, Request("status")).state == "Disconnected" && overlapApi.Creates == 0 && overlapJournal.Entry is null,
            "réponse tardive de politique a créé une route après déconnexion");
        var restartApi = new RouteOnlyApi();
        var restartJournal = new MemoryJournal();
        var beforeRestart = new NetworkChangeManager(new WindowsIpv4RouteBackend(restartApi, (_, _) => { }), restartJournal);
        var restartSet = Parse(Guid.NewGuid());
        beforeRestart.ApplyConnected(restartSet);
        Require(restartApi.Rows.Count == 1 && restartJournal.Entry is not null, "préparation du redémarrage non appliquée");
        var afterRestart = new NetworkChangeManager(new WindowsIpv4RouteBackend(restartApi, (_, _) => { }), restartJournal);
        bool restartDenied = false;
        try { afterRestart.ReconcileAndRollback(); } catch (InvalidOperationException) { restartDenied = true; }
        Require(restartDenied && restartApi.Deletes == 0 && restartApi.Rows.Count == 1 && restartJournal.Entry is not null,
            "propriété de route recréée à tort après redémarrage");
        Console.WriteLine("OK: route-only, session et API IPv4 doublées ; aucune preuve native ou serveur");
    }
    internal static async Task Run()
    {
        await TestRouteOnlyIntegration();
        const string alice = "S-1-5-21-1-2-3-1001", bob = "S-1-5-21-1-2-3-1002";
        var profile = Profile("A", alice); Action<string>? report = null; int runs = 0; bool sendFinal = true;
        async Task Session(LabServiceSettings _, Action<string> observer, CancellationToken stop)
        {
            Interlocked.Increment(ref runs); report = observer;
            try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
            if (sendFinal) observer("final_revoke_acknowledged");
            throw new OperationCanceledException(stop);
        }
        var ctl = new PilotControllerLab([profile], _ => { }, Session, _ => "ready");
        Require(ctl.Handle(bob, Request("list")).profiles!.Length == 0, "SID non filtré");
        Require(ctl.Handle(bob, Request("connect", "A", Guid.NewGuid())).result == "denied", "SID non refusé");
        // INTERACTIVE is only a session property checked by the pipe. It is not
        // an individual profile grant, even when the caller carries that group.
        Require(ctl.Handle("S-1-5-4", Request("list")).profiles!.Length == 0, "Groupe INTERACTIVE utilisé comme autorisation individuelle");
        Require(ctl.Handle("S-1-5-4", Request("connect", "A", Guid.NewGuid())).result == "denied", "Groupe INTERACTIVE autorisé à connecter");
        var createPipe = typeof(PilotPipeLab).GetMethod("Create", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new Exception("Fabrique du pipe absente");
        using (var pipe = createPipe.Invoke(null, [new PilotProfile[] { profile }]) as NamedPipeServerStream
            ?? throw new Exception("Pipe de test absent"))
        {
            var rules = pipe.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<PipeAccessRule>().ToArray();
            Require(rules.Any(r => r.IdentityReference.Value == alice && r.AccessControlType == AccessControlType.Allow),
                "SID individuel absent de la DACL du pipe");
            Require(!rules.Any(r => r.IdentityReference.Value == "S-1-5-4" && r.AccessControlType == AccessControlType.Allow),
                "DACL du pipe ouvre INTERACTIVE sans autorisation individuelle");
        }
        var command = Guid.NewGuid(); var connect = Request("connect", "A", command);
        var first = ctl.Handle(alice, connect);
        Require(first.result == "accepted" && first.state == "Connecting" && first.sessionId is not null, "Connexion anticipée");
        Require(!ctl.ReplaceProfiles([Profile("B", bob)]), "Rechargement pendant session accepté");
        await Until(() => report is not null);
        Require(ctl.Handle(alice, connect).sessionId == first.sessionId && runs == 1, "Rejeu relancé");
        Require(ctl.Handle(alice, Request("disconnect", "A", command, first.sessionId)).result == "conflict", "UUID réutilisé");
        Require(ctl.Handle(alice, Request("connect", "A", Guid.NewGuid())).result == "conflict", "Double connexion");
        Require(ctl.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), Guid.NewGuid())).result == "conflict", "Ancienne session acceptée");
        report!("readiness stage=acknowledged session=real generation=1 admission=1");
        Require(ctl.Handle(alice, Request("status")).state == "Connected", "ACK non observé");
        var stopping = ctl.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), first.sessionId));
        Require(stopping.result == "accepted" && stopping.state == "Disconnecting", "Déconnexion prématurée");
        await Until(() => ctl.Handle(alice, Request("status")).state == "Disconnected");
        Require(ctl.ReplaceProfiles([profile, Profile("B", bob)]), "Rechargement après déconnexion refusé");
        Require(ctl.Handle(bob, Request("list")).profiles!.Single().id == "B", "Nouveau profil non visible");
        Require(ctl.ReplaceProfiles([profile]), "Restauration du test impossible");
        sendFinal = false; report = null;
        var second = ctl.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => report is not null);
        ctl.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), second.sessionId));
        await Until(() => ctl.Handle(alice, Request("status")).state == "Quarantine");
        Require(ctl.Handle(alice, Request("connect", "A", Guid.NewGuid())).result == "denied", "Quarantaine contournée");
        try { await ctl.StopAsync(); throw new Exception("Arrêt non confirmé accepté"); } catch (IOException) { }
        var expired = new PilotControllerLab([profile], _ => { }, Session, _ => "expired");
        Require(expired.Handle(alice, Request("connect", "A", Guid.NewGuid())).errorCode == "profile_not_ready", "Certificat expiré");
        var refreshed = new PilotControllerLab([profile], _ => { }, Session, _ => "ready");
        Require(refreshed.ReplaceProfiles([Profile("B", bob)]), "Rechargement du profil B refusé");
        Require(refreshed.Handle(alice, Request("connect", "B", Guid.NewGuid())).result == "denied", "Connexion SID non autorisé après rechargement");
        Require(refreshed.Handle(bob, Request("connect", "B", Guid.NewGuid())).result == "accepted", "Connexion du profil rechargé refusée");
        sendFinal = true;
        await refreshed.StopAsync();
        var refused = new PilotControllerLab([profile], _ => { }, (_, _, _) => Task.FromException(new IOException("admission refused")), _ => "ready");
        refused.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => refused.Handle(alice, Request("status")).state == "Error");
        var diagnosticEvents = new List<string>();
        var ambiguous = new PilotControllerLab([profile], diagnosticEvents.Add, (_, observer, _) => {
            observer("final_revoke_unconfirmed error_kind=win32 native_code=170");
            observer("session_quarantined reason=KVX1_unconfirmed");
            return Task.FromException(new IOException()); }, _ => "ready");
        ambiguous.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => ambiguous.Handle(alice, Request("status")).state == "Quarantine");
        Require(diagnosticEvents.Any(x => x.Contains("\"event_name\":\"pilot_revoke_diagnostic\"") &&
            x.Contains("final_revoke_unconfirmed error_kind=win32 native_code=170")) &&
            diagnosticEvents.Any(x => x.Contains("session_quarantined reason=KVX1_unconfirmed")),
            "Diagnostic typé de révocation absent de l'audit");
        var beforeLease = new PilotControllerLab([profile], _ => { }, async (_, observer, stop) => {
            try { await Task.Delay(Timeout.Infinite, stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            observer("session_cleanup_no_lease");
            throw new OperationCanceledException(stop);
        }, _ => "ready");
        var early = beforeLease.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => beforeLease.Handle(alice, Request("status")).state == "Connecting");
        beforeLease.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), early.sessionId));
        await Until(() => beforeLease.Handle(alice, Request("status")).state == "Disconnected");
        Require(beforeLease.Handle(alice, Request("status")).errorCode is null,
            "nettoyage avant bail présenté en quarantaine");
        sendFinal = true; report = null; runs = 0;
        var raced = new PilotControllerLab([profile, Profile("B", bob)], _ => { }, Session, _ => "ready");
        var clicks = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => raced.Handle(alice, Request("connect", "A", Guid.NewGuid())))));
        Require(clicks.Count(c => c.result == "accepted") == 1 && clicks.Count(c => c.result == "conflict") == 7, "Course de connexion");
        await Until(() => report is not null);
        var hidden = raced.Handle(bob, Request("connect", "B", Guid.NewGuid()));
        Require(hidden.sessionId is null && hidden.profileId is null && hidden.state == "Disconnected", "Session révélée à un autre SID");
        await raced.StopAsync();
        Require(raced.Handle(alice, Request("status")).state == "Disconnected", "Arrêt pendant connexion");
        bool remoteRejected = false;
        try { PilotProfilesLab.Load(@"\\other-host\share\profiles.json"); } catch (InvalidDataException) { remoteRejected = true; }
        Require(remoteRejected, "Chemin réseau accepté");
        report = null; sendFinal = true;
        var fakeJournal = new MemoryJournal(); var fakeBackend = new NetworkBackend();
        var network = new NetworkChangeManager(fakeBackend, fakeJournal);
        // Dedicated handshake prevents an observer from an earlier session satisfying this test.
        var routedObserver = new TaskCompletionSource<Action<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task RoutedSession(LabServiceSettings _, Action<string> observer, CancellationToken stop)
        {
            routedObserver.SetResult(observer);
            try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
            observer("final_revoke_acknowledged");
        }
        var routed = new PilotControllerLab([profile], _ => { }, RoutedSession, _ => "ready", network, (p, generation) =>
            new NetworkChangeSet(p.Id, generation, "pnp", 42, ["10.20.1.0/24"], [], [new("10.20.1.0/24", "10.20.1.1")], []));
        var routedStart = routed.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        var routedReport = await routedObserver.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Require(!fakeBackend.Present, "route appliquée avant ACK");
        routedReport("readiness stage=acknowledged session=real generation=1 admission=1");
        var routedStatus = routed.Handle(alice, Request("status"));
        Require(fakeBackend.Present && routedStatus.state == "Connected", $"route absente après ACK : état={routedStatus.state}, erreur={routedStatus.errorCode}");
        fakeBackend.FailDelete = true;
        _ = routed.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), routedStart.sessionId));
        await Until(() => routed.Handle(alice, Request("status")).state == "Quarantine");
        Require(fakeJournal.Entry is not null && fakeBackend.Present, "échec rollback masqué");
        fakeBackend.FailDelete = false; network.ReconcileAndRollback();
        report = null;
        var unavailable = new PilotControllerLab([profile], _ => { }, Session, _ => "ready", network,
            (_, _) => throw new EffectivePolicyUnavailableException());
        unavailable.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => report is not null);
        Require(!fakeBackend.Present, "effet réseau avant ACK");
        report!("readiness stage=acknowledged session=real generation=1 admission=1");
        await Until(() => unavailable.Handle(alice, Request("status")).state == "Quarantine");
        Require(unavailable.Handle(alice, Request("status")).errorCode == "effective_policy_unavailable" && !fakeBackend.Present,
            "politique effective absente masquée ou réseau modifié");
        try { await unavailable.StopAsync(); } catch (IOException) { }
        report = null;
        var l3Profile = profile with { L3Required = true };
        var l3 = new PilotControllerLab([l3Profile], _ => { }, Session, _ => "ready", network,
            effectiveNetworkPolicy: (_, _, _) => throw new EffectivePolicyUnavailableException());
        l3.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        await Until(() => report is not null);
        report!("readiness stage=acknowledged session=forged generation=1 admission=1");
        Require(l3.Handle(alice, Request("status")).state == "Connecting", "texte ACK accepté comme preuve L3");
        l3.ObserveAccepted(l3Profile.Settings, new AcceptedSessionLab(new FrameBridgeBinding(
            Convert.ToHexString(l3Profile.Settings.Profile.InstanceId), "org", "hub", new string('A', 32), 1), 1,
            (ulong)DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()));
        await Until(() => l3.Handle(alice, Request("status")).state == "Quarantine");
        Require(l3.Handle(alice, Request("status")).errorCode == "effective_policy_unavailable" && !fakeBackend.Present,
            "autorisation effective L3 absente masquée");
        try { await l3.StopAsync(); } catch (IOException) { }
        var machineObserver = new TaskCompletionSource<Action<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task MachineSession(LabServiceSettings _, Action<string> observer, CancellationToken stop)
        {
            machineObserver.SetResult(observer);
            try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
            observer("final_revoke_acknowledged");
        }
        var machine = new PilotControllerLab([profile], _ => { }, MachineSession, _ => "ready",
            requireAcceptedProof: true);
        var machineStart = machine.Handle(alice, Request("connect", "A", Guid.NewGuid()));
        var machineReport = await machineObserver.Task.WaitAsync(TimeSpan.FromSeconds(5));
        machineReport("readiness stage=acknowledged session=forged generation=1 admission=1");
        Require(machine.Handle(alice, Request("status")).state == "Connecting", "diagnostic L2 accepté comme admission machine");
        var machineProof = new AcceptedSessionLab(new FrameBridgeBinding(
            Convert.ToHexString(profile.Settings.Profile.InstanceId), profile.Settings.Profile.Organization,
            profile.Settings.Profile.Hub, new string('A', 32), 1), 1,
            (ulong)DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds());
        machine.ObserveAccepted(profile.Settings, machineProof);
        Require(machine.Handle(alice, Request("status")).state == "Connected", "admission L2 structurée non observée");
        machine.Handle(alice, Request("disconnect", "A", Guid.NewGuid(), machineStart.sessionId));
        await Until(() => machine.Handle(alice, Request("status")).state == "Disconnected");
        var enroll = new MachineEnrollmentRequest(1, "org", "A", 1, new string('1', 32), "020000000001", new string('A', 64));
        MachineEnrollmentLab.ValidateRequest(enroll);
        foreach (var bad in new[] { enroll with { Organization = "other, CN=x" }, enroll with { Luid = 0 },
            enroll with { InstanceHex = new string('0', 32) }, enroll with { MacHex = "010000000001" },
            enroll with { ProfileId = "../other" }, enroll with { RootSha256 = new string('a', 64) } })
        {
            bool rejectedEnrollment = false;
            try { MachineEnrollmentLab.ValidateRequest(bad); } catch (InvalidDataException) { rejectedEnrollment = true; }
            Require(rejectedEnrollment, "demande d'enrôlement invalide acceptée");
        }
        using (var key = System.Security.Cryptography.RSA.Create(2048))
        using (var otherKey = System.Security.Cryptography.RSA.Create(2048))
        {
            string csr = MachineEnrollmentLab.CreateCsr(enroll, key);
            var parsedCsr = System.Security.Cryptography.X509Certificates.CertificateRequest.LoadSigningRequestPem(csr,
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
                System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            Require(parsedCsr.SubjectName.Name == "CN=A, O=org" &&
                parsedCsr.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(key.ExportSubjectPublicKeyInfo()), "CSR identité ou signature");
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=A, O=org"), key,
                System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
            var publicHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
            var enrollmentState = new MachineEnrollmentState(enroll, "test-only", publicHash, null);
            MachineEnrollmentLab.ValidateCertificate(enrollmentState, issued, key);
            foreach (var badState in new[] { enrollmentState with { Request = enroll with { Organization = "other" } },
                enrollmentState with { PublicKeySha256 = new string('B', 64) } })
            {
                bool rejectedIdentity = false;
                try { MachineEnrollmentLab.ValidateCertificate(badState, issued, key); } catch (InvalidDataException) { rejectedIdentity = true; }
                Require(rejectedIdentity, "identité de certificat invalide acceptée");
            }
            bool wrongKey = false;
            try { MachineEnrollmentLab.ValidateCertificate(enrollmentState, issued, otherKey); } catch (InvalidDataException) { wrongKey = true; }
            Require(wrongKey, "clé différente acceptée");
        }
        string challenge = new('A', 64);
        string valid = "{\"version\":1,\"challenge\":\"" + challenge + "\",\"requestId\":\"" + Guid.NewGuid() + "\",\"operation\":\"list\",\"profileId\":null,\"commandId\":null,\"sessionId\":null}";
        Require(PilotPipeLab.Parse(valid, challenge).operation == "list", "Requête valide refusée");
        using (var key = System.Security.Cryptography.RSA.Create(2048))
        {
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=LAB_ONLY", key,
                System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true));
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            var der = certificate.RawData;
            var hash = System.Security.Cryptography.SHA256.HashData(der);
            var encoded = Convert.ToBase64String(der);
            PilotProfilesLab.ValidatePublicCertificate(encoded, hash);
            var settings = new Dictionary<string, string> {
                ["LOCAL_IP"] = "198.18.10.2", ["REMOTE_IP"] = "198.18.10.1", ["REMOTE_PORT"] = "4433", ["LUID"] = "1",
                ["INSTANCE_ID"] = new string('1', 32), ["MAC"] = "020000000001", ["ORGANIZATION"] = "org", ["HUB"] = "hub",
                ["PORT"] = "1", ["VLAN"] = "10", ["SERVER_NAME"] = "lab.invalid", ["ROOT_SHA256"] = Convert.ToHexString(hash), ["CLIENT_SHA256"] = Convert.ToHexString(hash)
            };
            var entry = new PilotProfileEntry("A", "A", [alice], settings, encoded, encoded);
            var manifest = new PilotProfileFile(2, [entry], 2, "org");
            byte[] serialized = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(manifest);
            var parsed = PilotProfilesLab.Parse(new MemoryStream(serialized));
            TestEffectiveL3(parsed.Profiles[0], der);
            using (var https = EffectiveL3ClientLab.CreateHandler(parsed.Profiles[0].Settings, certificate, certificate))
            {
                Require(https.SslOptions.TargetHost == parsed.Profiles[0].Settings.ServerName && https.SslOptions.EnabledSslProtocols == System.Security.Authentication.SslProtocols.Tls13 &&
                    https.SslOptions.CertificateChainPolicy!.RevocationMode == System.Security.Cryptography.X509Certificates.X509RevocationMode.Online &&
                    https.SslOptions.CertificateChainPolicy.TrustMode == System.Security.Cryptography.X509Certificates.X509ChainTrustMode.CustomRootTrust &&
                    !https.AllowAutoRedirect && !https.UseProxy && !https.UseCookies, "configuration mTLS incorrecte");
                Require(!https.SslOptions.RemoteCertificateValidationCallback!(null!, certificate, null!, System.Net.Security.SslPolicyErrors.None),
                    "racine acceptée comme certificat serveur");
                using var leafKey = System.Security.Cryptography.RSA.Create(2048);
                var leafRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=autre", leafKey,
                    System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
                using var leaf = leafRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
                Require(https.SslOptions.RemoteCertificateValidationCallback!(null!, leaf, null!, System.Net.Security.SslPolicyErrors.None) &&
                    !https.SslOptions.RemoteCertificateValidationCallback!(null!, leaf, null!, System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch),
                    "erreur de nom TLS non refusée");
            }
            Require(!parsed.Profiles[0].L3Required, "L2 historique modifié");
            var l3Manifest = manifest with { Profiles = [entry with { L3Required = true }] };
            Require(PilotProfilesLab.Parse(new MemoryStream(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(l3Manifest))).Profiles[0].L3Required,
                "drapeau L3 perdu");
            MachineManifestLab.CheckTransition(parsed.Document, new PilotProfileFile(2, [entry], 1, "org"), "org");
            foreach (var pair in new[] { (manifest, new PilotProfileFile(2, [entry], 2, "org"), "org"),
                (manifest, new PilotProfileFile(2, [entry], 3, "org"), "org"),
                (manifest, new PilotProfileFile(2, [entry], 1, "other"), "org"),
                (manifest, (PilotProfileFile?)null, "other") })
            {
                bool denied = false;
                try { MachineManifestLab.CheckTransition(pair.Item1, pair.Item2, pair.Item3); }
                catch (InvalidDataException) { denied = true; }
                Require(denied, "Ancienne révision ou organisation étrangère acceptée");
            }
            var missing = manifest with { Profiles = [entry with { CaDerBase64 = null }] };
            bool missingDenied = false;
            try { PilotProfilesLab.Parse(new MemoryStream(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(missing))); }
            catch (InvalidDataException) { missingDenied = true; }
            Require(missingDenied, "CA absente acceptée");
            foreach (var invalid in new[] { (encoded, new byte[32]), (encoded + " ", hash), (Convert.ToBase64String(new byte[] { 1, 2, 3 }), System.Security.Cryptography.SHA256.HashData(new byte[] { 1, 2, 3 })) })
            {
                bool certificateRefused = false;
                try { PilotProfilesLab.ValidatePublicCertificate(invalid.Item1, invalid.Item2); }
                catch (InvalidDataException) { certificateRefused = true; }
                Require(certificateRefused, "Certificat public invalide accepté");
            }
        }
        foreach (var bad in new[] { valid.Replace(challenge, new string('B', 64)), valid.Replace("\"version\":1", "\"version\":2"),
            valid.Replace("\"version\":1", "\"version\":1,\"version\":1"), valid.Replace("\"profileId\":null", "\"profileId\":null,\"endpoint\":\"x\""),
            valid.Replace("\"operation\":\"list\"", "\"operation\":\"providers\""),
            valid.Replace("\"operation\":\"list\"", "\"operation\":\"provider-switch\"") })
        {
            bool rejected = false; try { PilotPipeLab.Parse(bad, challenge); } catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException) { rejected = true; }
            Require(rejected, "Requête invalide acceptée");
        }
    }
}
#endif
