using System.Collections.Immutable;
using Kermaria.Agent;
using Kermaria.ManagedAdapters;

internal static class ManagedLocalConnectionTests
{
    internal static void Run()
    {
        static void Check(bool value) { if (!value) throw new Exception("Contrat local administré invalide."); }
        static void Deny(Action action)
        {
            try { action(); } catch (UnauthorizedAccessException) { return; }
            throw new Exception("Refus de la commande locale attendu.");
        }
        var scope = new MachineScope("org-lab", "device", Guid.NewGuid());
        var adapter = new ManagedAdapter(Guid.NewGuid(), 2, "Carte de test", AdapterKind.L3);
        var profile = new MachineProfile(Guid.NewGuid(), "Profil attribué", AdapterKind.L3, adapter.Id, "access",
            new(AddressMode.Assigned, ["10.254.88.2/30"], [], []), [TrafficMode.AllowedNetworks], TrafficMode.AllowedNetworks);
        var config = new DesiredConfiguration(1, scope, 3, [adapter], [profile], null, new(true, false, false, false, false), null);
        var state = new MachineJournalState(1, scope, config, config, [], []);
        var access = new ClientConnectionProfile("access", "Accès", "server", "org-lab", "10.254.88.2", [], "Certificate", "kermaria");
        var exposed = ManagedLocalConnection.Profiles(state, [access, access with { Id = "unassigned" }]);
        Check(exposed.Length == 1 && exposed[0].Id == profile.Id.ToString("D") && exposed[0].Name == profile.Name);
        Check(ManagedLocalConnection.Target(config, exposed[0].Id, "kermaria") == new SessionTarget(adapter.Id, 2, profile.Id));
        Deny(() => ManagedLocalConnection.Target(config, "access", null));
        Deny(() => ManagedLocalConnection.Target(config, Guid.NewGuid().ToString("D"), null));
        Deny(() => ManagedLocalConnection.Target(config, exposed[0].Id, "wireguard"));
        Deny(() => ManagedLocalConnection.RequireConfiguration(state with { Desired = config with { Revision = 4 } }));
        Deny(() => ManagedLocalConnection.RequireConfiguration(state with { Applied = null }));
        Deny(() => ManagedLocalConnection.RequireConfiguration(state with { Desired = config with { Permissions = config.Permissions with { UseVpn = false } } }));
        Check(ManagedLocalConnection.Profiles(state, [access with { Organization = "other" }]).Length == 0);
        Check(ManagedLocalConnection.Profiles(state with { Applied = null }, [access]).Length == 0);
        Check(ManagedLocalConnection.State([]) == "Idle");
        var target = new SessionTarget(adapter.Id, adapter.Generation, profile.Id);
        var session = new ManagedSessionObservation(Guid.NewGuid(), target, ManagedSessionPhase.Connecting);
        Check(ManagedLocalConnection.State([session]) == "Connecting");
        Check(ManagedLocalConnection.State([session with { Phase = ManagedSessionPhase.Faulted }]) == "Faulted");
        Check(ManagedLocalConnection.State([session with { Phase = ManagedSessionPhase.Connected }]) == "Connected");
        Check(ManagedLocalConnection.State([session with { Phase = ManagedSessionPhase.Connected }, session with { Phase = ManagedSessionPhase.Stopping }]) == "Disconnecting");
        Console.WriteLine("PASS : profils attribués, permissions, révisions, isolation, protocole et états réels (tests de contrats).");
    }
}
