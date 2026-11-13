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
        var bundle = new ManagedEnrollmentBundle("kermaria-managed-enrollment-v1", "LAB_ONLY", scope,
            "wss://127.0.0.1:5089" + ManagementChannel.Path, new string('A', 64), new string('B', 64), DateTimeOffset.UtcNow.AddHours(1));
        bundle.Validate(DateTimeOffset.UtcNow);
        var wire = System.Text.Json.JsonSerializer.Serialize(new { Version = 1, Challenge = new string('C', 64), Operation = "EnrollManagedMachine", Enrollment = bundle });
        Check(L3ActiveControlPipe.Parse(wire, new string('C', 64)).Enrollment == bundle);
        foreach (var invalid in new[] { bundle with { Mode = "PRODUCTION" }, bundle with { Endpoint = "ws://localhost" + ManagementChannel.Path },
            bundle with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1) }, bundle with { Endpoint = "wss://localhost" + ManagementChannel.Path + "?secret=x" },
            bundle with { ClientCertificateSha256 = "incorrect" } })
        {
            try { invalid.Validate(DateTimeOffset.UtcNow); throw new Exception("Fichier invalide accepté."); } catch (InvalidDataException) { }
        }
        try { L3ActiveControlPipe.Parse(wire.Replace("EnrollManagedMachine", "Status"), new string('C', 64)); throw new Exception("Champ d’enrôlement sur Status accepté."); } catch (InvalidDataException) { }
        Check(ManagedWintunExecutor.IsRecoveryFailure(new OperationCanceledException(), CancellationToken.None));
        using var stopped = new CancellationTokenSource(); stopped.Cancel();
        Check(!ManagedWintunExecutor.IsRecoveryFailure(new OperationCanceledException(), stopped.Token));
        Check(!ActiveConnectionPolicy.Retryable(new System.Security.Authentication.AuthenticationException("fixture")));
        Check(ActiveConnectionPolicy.Retryable(new OperationCanceledException()));
        Console.WriteLine("PASS : profils attribués, permissions, révisions, isolation, protocole et états réels (tests de contrats).");
    }
}
