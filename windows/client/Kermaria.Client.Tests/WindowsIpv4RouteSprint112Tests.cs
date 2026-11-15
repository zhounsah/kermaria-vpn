using System.IO;
using System.Runtime.CompilerServices;
using Kermaria.Agent;

internal static class WindowsIpv4RouteSprint112Tests
{
    private sealed class Api : IWindowsRouteApi
    {
        internal readonly List<NativeIpv4Route> Routes = [];
        internal int Creates, Deletes, Lists;
        internal bool ThrowBeforeCreate, ThrowAfterCreate, ThrowAfterDelete, KeepAfterDelete, FailNextList, FailListAfterDelete;
        internal Action<Api>? AfterCreate;
        public NativeIpv4Route[] List()
        {
            Lists++;
            if (FailNextList) { FailNextList = false; throw new IOException("lecture indisponible"); }
            return Routes.ToArray();
        }
        public void Create(NativeIpv4Route row)
        {
            Creates++;
            if (ThrowBeforeCreate) throw new IOException("création non effectuée");
            Routes.Add(row); AfterCreate?.Invoke(this);
            if (ThrowAfterCreate) throw new IOException("création incertaine");
        }
        public void Delete(NativeIpv4Route row)
        {
            Deletes++;
            if (!KeepAfterDelete)
            {
                var expected = row; expected.Age = 0;
                int index = Routes.FindIndex(current => { current.Age = 0; return current.Equals(expected); });
                if (index < 0) throw new IOException("route absente");
                Routes.RemoveAt(index);
            }
            if (FailListAfterDelete) FailNextList = true;
            if (ThrowAfterDelete) throw new IOException("suppression incertaine");
        }
    }
    private sealed class Journal : INetworkJournal
    {
        internal NetworkJournal? Entry;
        public NetworkJournal? Read() => Entry;
        public void Save(NetworkJournal entry) => Entry = entry;
        public void Clear() => Entry = null;
    }
    private static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        catch (InvalidOperationException) { return; }
        catch (IOException) { return; }
        throw new Exception("opération dangereuse acceptée");
    }
    private static NetworkChangeSet Set() => new("profile-a", Guid.NewGuid(), "pnp-lab", 42,
        ["10.20.1.0/24"], [], [new("10.20.1.0/24", "10.20.1.1")], []);
    private static NetworkOperation Op() => new(Guid.NewGuid(), "route", "10.20.1.0/24", "10.20.1.1");
    private static WindowsIpv4RouteBackend Backend(Api api) => new(api, (_, _) => { });

    // The existing runner has no extension point; execute only for its targeted
    // network test selection, using doubles exclusively.
    [ModuleInitializer]
    internal static void RunWhenSelected()
    {
        if (!Environment.GetCommandLineArgs().Contains("--sprint11-2-network")) return;
        Run();
    }
    private static void Run()
    {
        var set = Set(); var op = Op(); var api = new Api(); var backend = Backend(api);
        foreach (var invalid in new[] {
            op with { Key = "0.0.0.0/0" }, op with { Key = "8.8.8.0/24" },
            op with { Key = "10.0.0.0/7" }, op with { Key = "172.16.0.0/11" },
            op with { Key = "10.20.1.1/24" }, op with { Key = "10.20.1.0/024" },
            op with { Key = "10.20.1.0/24", Value = "8.8.8.8" },
            op with { Value = "::1" }, op with { Id = Guid.Empty } })
            Reject(() => backend.Create(set, invalid));
        Check(api.Creates == 0 && api.Lists == 0, "validation backend avant appel OS");

        // GetIpForwardTable reports a changing age for the same route.
        var agingApi = new Api(); var agingBackend = Backend(agingApi); var agingOp = Op();
        agingBackend.Create(set, agingOp);
        var agingRow = agingApi.Routes[0]; agingRow.Age = 90; agingApi.Routes[0] = agingRow;
        Check(agingBackend.Inspect(set, agingOp) == NetworkObjectState.Owned, "âge volatil ne doit pas retirer la propriété");
        agingRow.Age = 180; agingApi.Routes[0] = agingRow;
        agingBackend.DeleteOwned(set, agingOp);
        Check(agingApi.Deletes == 1 && agingApi.Routes.Count == 0, "suppression de route malgré variation de l'âge");

        var hopApi = new Api(); var hopBackend = Backend(hopApi); var hopOp = Op();
        hopBackend.Create(set, hopOp);
        var hopRow = hopApi.Routes[0]; hopRow.Age = 90; hopRow.NextHop++; hopApi.Routes[0] = hopRow;
        Check(hopBackend.Inspect(set, hopOp) == NetworkObjectState.Conflict, "prochain saut modifié détecté");
        Reject(() => hopBackend.DeleteOwned(set, hopOp));
        Check(hopApi.Deletes == 0, "suppression du prochain saut modifié refusée");

        backend.Create(set, op);
        Check(backend.Inspect(set, op) == NetworkObjectState.Owned, "création reconnue");
        Reject(() => backend.Create(set, op));
        Check(backend.Inspect(set with { InterfaceIndex = 43 }, op) == NetworkObjectState.Ambiguous, "index lié au claim");
        Check(backend.Inspect(set, op with { Key = "10.20.2.0/24" }) == NetworkObjectState.Ambiguous, "identifiant réutilisé");
        Check(backend.Inspect(set, op) == NetworkObjectState.Owned, "claim conservé après requête étrangère");
        var original = api.Routes[0]; var changed = original; changed.Age = 90; changed.Metric1++;
        api.Routes[0] = changed;
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "changement de capture");
        api.Routes[0] = original;
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "ambiguïté persistante après retour identique");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 0, "suppression refusée");
        api.Routes.Clear();
        Check(backend.Inspect(set, op) == NetworkObjectState.Absent, "absence observée");

        api = new(); backend = Backend(api); op = Op(); api.ThrowBeforeCreate = true;
        Reject(() => backend.Create(set, op));
        Check(backend.Inspect(set, op) == NetworkObjectState.Absent, "absence confirmée après erreur création");

        api = new(); backend = Backend(api); op = Op(); api.ThrowAfterCreate = true;
        Reject(() => backend.Create(set, op));
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "erreur après mutation");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 0, "aucune suppression après erreur création");

        api = new(); backend = Backend(api); op = Op();
        api.AfterCreate = a => a.FailNextList = true;
        Reject(() => backend.Create(set, op));
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "lecture échouée après création");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 0, "aucune suppression après lecture échouée");

        api = new(); backend = Backend(api); op = Op();
        api.AfterCreate = a => { var r = a.Routes[0]; r.Metric1++; a.Routes[0] = r; };
        Reject(() => backend.Create(set, op));
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "capture incohérente");

        api = new(); backend = Backend(api); op = Op(); backend.Create(set, op);
        Check(Backend(api).Inspect(set, op) == NetworkObjectState.Ambiguous, "reprise sans propriétaire");
        api.KeepAfterDelete = true;
        Reject(() => backend.DeleteOwned(set, op));
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "suppression partielle");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 1, "pas de deuxième suppression");

        api = new(); backend = Backend(api); op = Op(); backend.Create(set, op);
        api.ThrowAfterDelete = true;
        Reject(() => backend.DeleteOwned(set, op));
        api.Routes.Add(original);
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "recréation après suppression incertaine");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 1, "recréation non supprimée");

        api = new(); backend = Backend(api); op = Op(); backend.Create(set, op);
        api.FailListAfterDelete = true;
        Reject(() => backend.DeleteOwned(set, op));
        api.Routes.Add(original);
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "lecture échouée après suppression");
        Reject(() => backend.DeleteOwned(set, op));
        Check(api.Deletes == 1, "aucune suppression après lecture échouée");

        api = new(); backend = Backend(api); op = Op(); backend.Create(set, op);
        var conflict = api.Routes[0]; conflict.NextHop++;
        api.Routes.Add(conflict);
        Check(backend.Inspect(set, op) == NetworkObjectState.Conflict, "routes concurrentes");
        api.Routes.Remove(conflict);
        Check(backend.Inspect(set, op) == NetworkObjectState.Ambiguous, "conflit disparu ne restaure pas la propriété");
        Reject(() => backend.DeleteOwned(set, op));

        api = new(); var journal = new Journal(); api.ThrowAfterCreate = true;
        var manager = new NetworkChangeManager(new NetworkBackendRouter(Backend(api), new WindowsNrptBackend(new UnavailableNrptApi())), journal);
        Reject(() => manager.ApplyConnected(set));
        Check(journal.Entry is not null && api.Routes.Count == 1 && api.Deletes == 0, "journal conservé après mutation incertaine");
        Reject(manager.ReconcileAndRollback);
        Check(journal.Entry is not null && api.Deletes == 0, "quarantaine maintenue");

        // A single exact grant keeps this scenario compatible with the manager's policy.
        set = set with { ApprovedPrefixes = ["10.20.1.0/24"] };
        api = new(); journal = new Journal();
        manager = new NetworkChangeManager(new NetworkBackendRouter(Backend(api), new WindowsNrptBackend(new UnavailableNrptApi())), journal);
        manager.ApplyConnected(set);
        Check(api.Routes.Count == 1 && journal.Entry is not null, "route seule sans fournisseur DNS");
        manager.ReconcileAndRollback();
        Check(api.Routes.Count == 0 && journal.Entry is null && api.Deletes == 1, "rollback route seule");
        Console.WriteLine("OK: Sprint 11.2 routes IPv4 sur doubles uniquement");
    }
}
