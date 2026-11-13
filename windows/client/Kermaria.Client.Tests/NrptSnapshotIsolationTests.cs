using Kermaria.Agent;

internal static class NrptSnapshotIsolationTests
{
    private sealed class AliasingApi : INrptApi
    {
        internal NrptRule? Rule;
        internal int Deletes;
        internal bool MutateArgument;
        public NrptRule[] ListLocal() => Rule is null ? [] : [Rule];
        public NrptEffectiveRule[] ListEffective() => Rule is null ? [] :
            [new(Rule.Namespaces[0], Rule.Servers, "effective", Rule.Policy)];
        public NrptRule Create(string nameSpace, string[] servers, string marker) =>
            Rule = new("id", [nameSpace], servers, marker, "stable-snapshot", "policy");
        public void DeleteIfUnchanged(NrptRule snapshot)
        {
            if (MutateArgument)
            {
                snapshot.Servers[0] = "192.0.2.99";
                throw new NrptDeleteNotAttemptedException("double : aucun appel natif");
            }
            Deletes++; Rule = null;
        }
    }

    internal static void Run()
    {
        var api = new AliasingApi();
        var backend = new WindowsNrptBackend(api);
        var set = new NetworkChangeSet("p", Guid.NewGuid(), "adapter", 1, [], [], [], []);
        var op = new NetworkOperation(Guid.NewGuid(), "dns", "x.s11s12.invalid", "192.0.2.53");
        backend.Create(set, op);
        api.Rule!.Servers[0] = "192.0.2.54";
        if (backend.Inspect(set, op) != NetworkObjectState.Ambiguous)
            throw new Exception("NRPT : mutation partagée non détectée");
        try { backend.DeleteOwned(set, op); throw new Exception("NRPT : suppression acceptée"); }
        catch (InvalidOperationException) { }
        if (api.Deletes != 0) throw new Exception("NRPT : suppression invoquée après mutation");
        var api2 = new AliasingApi();
        var backend2 = new WindowsNrptBackend(api2);
        backend2.Create(set, op);
        api2.Rule!.Namespaces[0] = ".sub.x.s11s12.invalid";
        if (backend2.Inspect(set, op) != NetworkObjectState.Ambiguous)
            throw new Exception("NRPT : mutation du namespace non détectée");
        var api3 = new AliasingApi();
        var backend3 = new WindowsNrptBackend(api3);
        backend3.Create(set, op);
        api3.MutateArgument = true;
        try { backend3.DeleteOwned(set, op); throw new Exception("NRPT : refus attendu"); }
        catch (NrptDeleteNotAttemptedException) { }
        if (backend3.Inspect(set, op) != NetworkObjectState.Owned)
            throw new Exception("NRPT : argument de suppression a modifié la propriété");
        Console.WriteLine("NRPT isolation instantané : double OK");
    }
}
