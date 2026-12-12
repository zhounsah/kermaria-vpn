using System.IO;
using Kermaria.Agent;

internal static class NetworkChangeSetTests
{
    private sealed class RouteApi : IWindowsRouteApi
    {
        internal readonly List<NativeIpv4Route> Routes = [];
        internal bool KeepAfterDelete;
        internal int Deletes;
        public NativeIpv4Route[] List() => Routes.ToArray();
        public void Create(NativeIpv4Route route) => Routes.Add(route);
        public void Delete(NativeIpv4Route route)
        {
            Deletes++;
            if (!KeepAfterDelete && !Routes.Remove(route)) throw new IOException("route absente");
        }
    }
    private sealed class NrptApi : INrptApi
    {
        internal readonly List<NrptRule> Rules = [];
        internal readonly List<string> ExternalEffective = [];
        internal string? EffectiveName, EffectivePolicy;
        internal string[]? EffectiveServers;
        internal bool FailBeforeDelete, FailAfterDelete;
        internal int Deletes;
        public NrptRule[] ListLocal() => Rules.ToArray();
        public NrptEffectiveRule[] ListEffective() => Rules.SelectMany(x => x.Namespaces.Select(n => new NrptEffectiveRule(EffectiveName ?? n, EffectiveServers ?? x.Servers, "snapshot", EffectivePolicy ?? x.Policy)))
            .Concat(ExternalEffective.Select(n => new NrptEffectiveRule(n, [], "external"))).ToArray();
        public NrptRule Create(string nameSpace, string[] servers, string marker)
        {
            var rule = new NrptRule(Guid.NewGuid().ToString(), [nameSpace], servers, marker, "snapshot");
            Rules.Add(rule); return rule;
        }
        public void DeleteIfUnchanged(NrptRule snapshot)
        {
            if (FailBeforeDelete) throw new NrptDeleteNotAttemptedException("suppression non invoquée");
            var current = Rules.SingleOrDefault(x => x.Id == snapshot.Id);
            if (current is null || current.Snapshot != snapshot.Snapshot || current.Marker != snapshot.Marker) throw new IOException("règle modifiée");
            Rules.Remove(current); Deletes++;
            if (FailAfterDelete) throw new IOException("résultat inconnu après suppression");
        }
    }
    private sealed class Journal : INetworkJournal
    {
        internal NetworkJournal? Entry;
        public NetworkJournal? Read() => Entry;
        public void Save(NetworkJournal entry) => Entry = entry;
        public void Clear() => Entry = null;
    }
    private sealed class Backend : INetworkChangeBackend
    {
        internal readonly Dictionary<string, Guid> Objects = new();
        internal bool AdapterValid = true, ThrowAfterCreate, FailDelete;
        internal string? UnknownStateKey;
        internal int Creates;
        private static string Key(NetworkOperation op) => op.Kind + ":" + op.Key;
        public void VerifyAdapter(string identity, int index)
        { if (!AdapterValid || identity != "pnp-lab" || index != 42) throw new InvalidOperationException("adaptateur"); }
        public NetworkObjectState Inspect(NetworkChangeSet c, NetworkOperation op) =>
            Key(op) == UnknownStateKey ? (NetworkObjectState)999 :
            !Objects.TryGetValue(Key(op), out var owner) ? NetworkObjectState.Absent :
            owner == op.Id ? NetworkObjectState.Owned : NetworkObjectState.Conflict;
        public void Create(NetworkChangeSet c, NetworkOperation op)
        {
            Objects.Add(Key(op), op.Id); Creates++;
            if (ThrowAfterCreate) throw new IOException("panne après création");
        }
        public void DeleteOwned(NetworkChangeSet c, NetworkOperation op)
        {
            if (FailDelete) throw new IOException("échec suppression");
            if (Inspect(c, op) != NetworkObjectState.Owned) throw new InvalidOperationException();
            Objects.Remove(Key(op));
        }
    }
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static void Reject(Action action)
    {
        try { action(); } catch (InvalidDataException) { return; } catch (InvalidOperationException) { return; } catch (IOException) { return; }
        throw new Exception("opération dangereuse acceptée");
    }
    internal static void Run()
    {
        NrptSnapshotIsolationTests.Run();
        var set = new NetworkChangeSet("profile-a", Guid.NewGuid(), "pnp-lab", 42,
            ["10.20.1.0/24"], [new("lab.example", ["10.20.1.53"])], [new("10.20.1.0/24", "10.20.1.1")], [new("lab.example", ["10.20.1.53"])]);
        var backend = new Backend(); var journal = new Journal(); var manager = new NetworkChangeManager(backend, journal);
        manager.ApplyConnected(set);
        manager.ApplyConnected(set);
        Check(backend.Creates == 2 && journal.Entry is not null, "application répétée");
        Reject(() => manager.ApplyConnected(set with { SessionGeneration = Guid.NewGuid() }));
        manager.ReconcileAndRollback();
        Check(backend.Objects.Count == 0 && journal.Entry is null, "rollback complet");
        manager.ReconcileAndRollback();
        foreach (var bad in new[] {
            set with { Routes = [new("0.0.0.0/0", "10.20.1.1")] },
            set with { Routes = [new("10.21.0.0/16", "10.20.1.1")] },
            set with { Routes = [new("10.20.1.128/25", "10.20.1.1")] },
            set with { Routes = [new("10.20.1.1/24", "10.20.1.1")] },
            set with { Dns = [new("other.example", ["10.20.1.53"])] },
            set with { Dns = [new("lab.example", ["10.20.1.54"])] },
            set with { Dns = [new("lab.example", ["::1"])] },
            set with { Dns = [new("lab.example", ["8.8.8.8"])], ApprovedDns = [new("lab.example", ["8.8.8.8"])] },
            set with { Routes = [new("8.8.8.0/24", "10.20.1.1")], ApprovedPrefixes = ["8.8.8.0/24"] },
            set with { Routes = [set.Routes[0], set.Routes[0]] }
        }) Reject(() => manager.ApplyConnected(bad));
        Check(backend.Objects.Count == 0 && journal.Entry is null, "validation avant mutation");
        backend.AdapterValid = false; Reject(() => manager.ApplyConnected(set)); backend.AdapterValid = true;
        backend.ThrowAfterCreate = true; Reject(() => manager.ApplyConnected(set)); backend.ThrowAfterCreate = false;
        Check(backend.Objects.Count == 0 && journal.Entry is null, "panne après mutation");
        manager.ApplyConnected(set);
        var dns = journal.Entry!.Operations.Single(x => x.Kind == "dns");
        backend.Objects["dns:" + dns.Key] = Guid.NewGuid();
        Reject(manager.ReconcileAndRollback);
        Check(journal.Entry is not null && backend.Objects.Count == 1, "conflit préservé et route supprimée");
        backend.Objects.Remove("dns:" + dns.Key);
        new NetworkChangeManager(backend, journal).ReconcileAndRollback();
        Check(journal.Entry is null, "reprise après interruption");
        manager.ApplyConnected(set); backend.FailDelete = true;
        Reject(manager.ReconcileAndRollback);
        Check(journal.Entry is not null, "journal conservé sur échec");
        backend.FailDelete = false; manager.ReconcileAndRollback();
        manager.ApplyConnected(set);
        var saved = journal.Entry!;
        journal.Entry = saved with { Operations = [saved.Operations[0] with { Value = "10.99.99.99" }, saved.Operations[1]] };
        Reject(manager.ReconcileAndRollback);
        Check(backend.Objects.Count == 2, "journal altéré ne doit rien supprimer");
        journal.Entry = saved;
        backend.AdapterValid = false; Reject(manager.ReconcileAndRollback);
        Check(backend.Objects.Count == 2, "adaptateur modifié ne doit rien supprimer");
        backend.AdapterValid = true; manager.ReconcileAndRollback();
        backend.Objects["route:10.20.1.0/24"] = Guid.NewGuid();
        Reject(() => manager.ApplyConnected(set));
        Check(backend.Objects.Count == 1 && journal.Entry is not null, "route externe préservée");
        backend.Objects.Clear(); manager.ReconcileAndRollback();
        manager.ApplyConnected(set);
        backend.UnknownStateKey = "dns:lab.example";
        Reject(manager.ReconcileAndRollback);
        Check(journal.Entry is not null && backend.Objects.ContainsKey("dns:lab.example"),
            "état inconnu : conserver le journal et l'objet non confirmé");
        backend.UnknownStateKey = null;
        manager.ReconcileAndRollback();
        Check(journal.Entry is null && backend.Objects.Count == 0, "reprise après état inconnu");
        var api = new RouteApi();
        var windows = new WindowsIpv4RouteBackend(api, (identity, index) => { });
        var route = new NetworkOperation(Guid.NewGuid(), "route", "10.20.1.0/24", "10.20.1.1");
        Check(windows.Inspect(set, route) == NetworkObjectState.Absent, "table vide");
        Reject(() => windows.Create(set, route with { Key = "0.0.0.0/0" }));
        windows.Create(set, route);
        Check(windows.Inspect(set, route) == NetworkObjectState.Owned && api.Routes.Count == 1, "création IPv4");
        windows.DeleteOwned(set, route);
        Check(api.Deletes == 1 && windows.Inspect(set, route) == NetworkObjectState.Absent, "suppression et relecture");
        windows.Create(set, route);
        var changed = api.Routes[0]; changed.Metric1++;
        api.Routes[0] = changed;
        Check(windows.Inspect(set, route) == NetworkObjectState.Ambiguous, "modification de la ligne détectée");
        Reject(() => windows.DeleteOwned(set, route));
        Check(api.Deletes == 1 && api.Routes.Count == 1, "route modifiée préservée");
        api.Routes.Clear();
        windows.Create(set, route);
        var restarted = new WindowsIpv4RouteBackend(api, (identity, index) => { });
        Check(restarted.Inspect(set, route) == NetworkObjectState.Ambiguous, "propriété après redémarrage ambiguë");
        Reject(() => restarted.DeleteOwned(set, route));
        Reject(() => restarted.Create(set, route));
        Check(api.Routes.Count == 1 && api.Deletes == 1, "route conservée après redémarrage");
        api.KeepAfterDelete = true;
        Reject(() => windows.DeleteOwned(set, route));
        Check(windows.Inspect(set, route) == NetworkObjectState.Ambiguous, "absence non confirmée interdit une nouvelle suppression");
        api.Routes.Clear(); api.KeepAfterDelete = false;
        var routeJournal = new Journal();
        var routeManager = new NetworkChangeManager(windows, routeJournal);
        var routeSet = set with { Dns = [], ApprovedDns = [] };
        routeManager.ApplyConnected(routeSet);
        routeManager.ReconcileAndRollback();
        Check(api.Routes.Count == 0 && routeJournal.Entry is null, "cycle du gestionnaire et journal");
        routeManager.ApplyConnected(routeSet);
        Reject(new NetworkChangeManager(new WindowsIpv4RouteBackend(api, (identity, index) => { }), routeJournal).ReconcileAndRollback);
        Check(api.Routes.Count == 1 && routeJournal.Entry is not null, "journal conservé après reprise ambiguë");
        api.Routes.Clear();
        new NetworkChangeManager(new WindowsIpv4RouteBackend(api, (identity, index) => { }), routeJournal).ReconcileAndRollback();
        var nrptApi = new NrptApi(); var nrpt = new WindowsNrptBackend(nrptApi);
        var dnsOp = new NetworkOperation(Guid.NewGuid(), "dns", "lab.example", "10.20.1.53");
        nrptApi.ExternalEffective.Add(".example");
        Reject(() => nrpt.Create(set, dnsOp));
        Check(nrptApi.Rules.Count == 0, "conflit suffixe parent conservé");
        nrptApi.ExternalEffective.Clear(); nrpt.Create(set, dnsOp);
        Check(nrpt.Inspect(set, dnsOp) == NetworkObjectState.Owned, "règle créée");
        foreach (var variant in new[] { "name", "servers", "policy" })
        {
            var separateApi = new NrptApi(); var separateBackend = new WindowsNrptBackend(separateApi);
            separateBackend.Create(set, dnsOp);
            if (variant == "name") separateApi.EffectiveName = ".sub.lab.example";
            if (variant == "servers") separateApi.EffectiveServers = ["10.20.1.54"];
            if (variant == "policy") separateApi.EffectivePolicy = "different";
            Check(separateBackend.Inspect(set, dnsOp) == NetworkObjectState.Ambiguous, "politique effective différente : " + variant);
            Reject(() => separateBackend.DeleteOwned(set, dnsOp));
            Check(separateApi.Deletes == 0, "aucune suppression après divergence : " + variant);
        }
        nrptApi.FailBeforeDelete = true;
        Reject(() => nrpt.DeleteOwned(set, dnsOp));
        Check(nrpt.Inspect(set, dnsOp) == NetworkObjectState.Owned && nrptApi.Deletes == 0, "propriété conservée avant effet");
        nrptApi.FailBeforeDelete = false;
        nrpt.DeleteOwned(set, dnsOp);
        Check(nrptApi.Rules.Count == 0 && nrptApi.Deletes == 1, "nouvel essai sûr et rollback NRPT");
        nrpt.Create(set, dnsOp);
        var uncertainRule = nrptApi.Rules[0]; nrptApi.FailAfterDelete = true;
        Reject(() => nrpt.DeleteOwned(set, dnsOp));
        nrptApi.Rules.Add(uncertainRule); nrptApi.FailAfterDelete = false;
        Check(nrpt.Inspect(set, dnsOp) == NetworkObjectState.Ambiguous, "suppression incertaine puis objet identique");
        Reject(() => nrpt.DeleteOwned(set, dnsOp));
        Check(nrptApi.Deletes == 2 && nrptApi.Rules.Count == 1, "nouvelle suppression interdite après effet incertain");
        nrptApi.Rules.Clear(); Check(nrpt.Inspect(set, dnsOp) == NetworkObjectState.Absent, "absence vérifiée après incertitude");
        nrpt.Create(set, dnsOp);
        nrptApi.Rules[0] = nrptApi.Rules[0] with { Snapshot = "changed" };
        Reject(() => nrpt.DeleteOwned(set, dnsOp));
        Check(nrptApi.Rules.Count == 1 && nrptApi.Deletes == 2, "mutation externe conservée");
        nrptApi.Rules.Clear(); nrpt.Create(set, dnsOp);
        Reject(() => new WindowsNrptBackend(nrptApi).DeleteOwned(set, dnsOp));
        Check(nrptApi.Rules.Count == 1, "règle après redémarrage conservée");
        nrptApi.ExternalEffective.Add(".sub.lab.example");
        Reject(() => nrpt.DeleteOwned(set, dnsOp));
        Check(nrptApi.Rules.Count == 1 && nrptApi.Deletes == 2, "conflit concurrent conservé");
        Reject(() => new WindowsNrptBackend(new UnavailableNrptApi()).Create(set, dnsOp));
        var dnsOnly = set with { Routes = [] };
        var untouchedJournal = new Journal();
        var unreadableDns = new NetworkBackendRouter(new WindowsIpv4RouteBackend(new RouteApi(), (_, _) => { }),
            new WindowsNrptBackend(new UnavailableNrptApi()));
        var passwordDns = new NetworkChangeManager(unreadableDns, untouchedJournal, preflightBeforeApply: true);
        Reject(() => passwordDns.ApplyConnected(dnsOnly));
        Check(untouchedJournal.Entry is null, "un prévol NRPT refusé avant mutation ne doit pas créer un journal de restitution");
        var mixedApi = new NrptApi(); mixedApi.ExternalEffective.Add(".example");
        var mixedRouteApi = new RouteApi(); var mixedJournal = new Journal();
        var mixedBackend = new NetworkBackendRouter(new WindowsIpv4RouteBackend(mixedRouteApi, (_, _) => { }), new WindowsNrptBackend(mixedApi));
        var mixedManager = new NetworkChangeManager(mixedBackend, mixedJournal);
        Reject(() => mixedManager.ApplyConnected(set));
        Check(mixedRouteApi.Routes.Count == 0 && mixedApi.ExternalEffective.Count == 1 && mixedJournal.Entry is not null,
            "conflit DNS : rollback de la route, règle externe et journal conservés");
        mixedApi.ExternalEffective.Clear(); mixedManager.ReconcileAndRollback();
        Check(mixedJournal.Entry is null, "réconciliation après retrait du conflit externe");
        var first = new PilotMiniport("ROOT\\DEVGEN\\A", Guid.NewGuid(), 41, 101, new string('A', 32), "020000000001");
        var second = new PilotMiniport("ROOT\\DEVGEN\\B", Guid.NewGuid(), 42, 102, new string('B', 32), "020000000002");
        var assignment = new MiniportAssignment("A", first.Luid, first.InstanceHex, first.MacHex);
        Check(PilotMiniports.Assign(assignment, [first, second]) == first, "affectation exacte");
        Reject(() => PilotMiniports.Assign(assignment with { MacHex = second.MacHex }, [first, second]));
        Reject(() => PilotMiniports.Assign(assignment, [first, second with { MacHex = first.MacHex }]));
        Reject(() => PilotMiniports.Assign(assignment, [first, second with { InstanceHex = first.InstanceHex }]));
        Reject(() => PilotMiniports.ValidateAssignments([assignment, assignment with { ProfileId = "B" }]));
        PilotMiniports.ValidateAssignments([assignment, new("B", second.Luid, second.InstanceHex, second.MacHex)]);
        Console.WriteLine("OK: NetworkChangeSet, journal et rollback sur doubles uniquement");
    }
}
