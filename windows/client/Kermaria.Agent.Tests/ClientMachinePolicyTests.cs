using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal static class ClientMachinePolicyTests
{
    internal static void Run()
    {
        static void Check(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
        }
        static ActiveConnectionPolicy Parse(string json) => ActiveConnectionPolicy.Parse(Encoding.UTF8.GetBytes(json));
        static L3ActiveControlRequest Request(string operation, string? profile = null) => new(1, "challenge", operation, ProfileId: profile);

        var defaults = Parse("{\"schema\":\"kermaria-service-runtime-v1\"}");
        var normal = defaults.ForCaller(false);
        Check(normal.AllowAdvanced && normal.AllowDisconnect && normal.AllowProfileChanges && normal.ForcedProfileId is null, "Valeurs par défaut incorrectes");
        var json = JsonSerializer.Serialize(normal);
        Check(json == "{\"AllowAdvanced\":true,\"ForcedProfileId\":null,\"AllowDisconnect\":true,\"AllowProfileChanges\":true}", "Contrat JSON incorrect");

        var policy = Parse("{\"schema\":\"kermaria-service-runtime-v1\",\"advancedRequiresAdministrator\":true,\"presentationPolicy\":{\"forcedProfileId\":\"profile-1\",\"allowDisconnect\":false,\"allowProfileChanges\":false}}");
        var effective = policy.ForCaller(false);
        Check(!effective.AllowAdvanced && policy.ForCaller(true).AllowAdvanced, "Protection administrateur incorrecte");
        Check(effective.Refusal(Request("Connect", "profile-1")) is null, "Profil imposé refusé");
        Check(effective.Refusal(Request("Connect", "profile-2")) == "policy_profile_required", "Autre profil accepté");
        Check(effective.Refusal(Request("ConnectDirectEthernet")) == "policy_profile_required", "Connexion directe acceptée");
        var assignment = new ManagedAssignmentInput(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1, true, Guid.NewGuid());
        Check(new ClientPresentationPolicy(AllowDisconnect: false).Refusal(Request("AssignManagedAdapter") with { Assignment = assignment }) == "policy_disconnect_denied", "Déconnexion par affectation acceptée");
        foreach (var operation in new[] { "Disconnect", "SuspendManagedConnection", "ConnectManagedOverrideProfile", "CancelManagedOverride" })
            Check(effective.Refusal(Request(operation)) == "policy_disconnect_denied", "Déconnexion acceptée : " + operation);
        const string lowerGuid = "7a7b1234-78ab-4cde-9f12-0123456789ab";
        string upperGuid = lowerGuid.ToUpperInvariant();
        var guidPolicy = new ClientPresentationPolicy(ForcedProfileId: upperGuid);
        Check(guidPolicy.Refusal(Request("Connect", lowerGuid)) is null, "Même GUID refusé à la connexion manuelle");
        Check(guidPolicy.Refusal(Request("Connect", Guid.NewGuid().ToString("D"))) == "policy_profile_required", "Autre GUID accepté");
        Check(new ClientPresentationPolicy(ForcedProfileId: "profile-1").Refusal(Request("Connect", "PROFILE-1")) == "policy_profile_required", "Identifiant non GUID insensible à la casse");
        var matchingStartup = Parse($"{{\"schema\":\"kermaria-service-runtime-v1\",\"startupProfileId\":\"{lowerGuid}\",\"presentationPolicy\":{{\"forcedProfileId\":\"{upperGuid}\"}}}}");
        Check(matchingStartup.StartupProfileId == lowerGuid, "Politique de démarrage équivalente refusée");
        Check(!L3ActiveControlPipe.AmbiguousGuidProfile(lowerGuid, [lowerGuid, "profile-1"]), "GUID unique jugé ambigu");
        Check(L3ActiveControlPipe.AmbiguousGuidProfile(lowerGuid, [lowerGuid, upperGuid]), "Deux profils GUID équivalents non refusés");
        Check(!L3ActiveControlPipe.AmbiguousGuidProfile("profile-1", ["profile-1", "PROFILE-1"]), "Identifiants ordinaires confondus");
        Check(guidPolicy.Refusal(Request("Connect", Guid.Parse(lowerGuid).ToString("N"))) is null, "Autre représentation du même GUID refusée");
        Check(guidPolicy.Refusal(Request("Connect")) == "policy_profile_required", "Profil absent accepté");
        L3ActiveControlPipe.RequireAutomaticProfile(lowerGuid, guidPolicy);
        try { L3ActiveControlPipe.RequireAutomaticProfile(Guid.NewGuid().ToString("D"), guidPolicy); throw new Exception("Autre GUID automatique accepté"); }
        catch (UnauthorizedAccessException) { }
        var idleController = new L3ControllerLab((_, _) => Task.CompletedTask, _ => { });
        Check(!L3ActiveControlPipe.StopAutomaticIfDisallowed(true, lowerGuid, guidPolicy, idleController), "Même GUID arrêté en automatique");
        Check(L3ActiveControlPipe.StopAutomaticIfDisallowed(true, Guid.NewGuid().ToString("D"), guidPolicy, idleController), "Autre GUID accepté en automatique");
        Check(L3ActiveControlPipe.StopAutomaticIfDisallowed(true, "PROFILE-1", new ClientPresentationPolicy(ForcedProfileId: "profile-1"), idleController), "Casse non GUID ignorée en automatique");
        var changes = new ClientPresentationPolicy(AllowProfileChanges: false);
        foreach (var operation in new[] { "ReviewCommercialProfile", "ImportCommercialProfile", "ReviewDirectEthernetServer", "ConnectDirectEthernet", "EnrollManagedMachine", "AssignManagedAdapter", "SelectManagedTrafficMode", "ConnectManagedOverrideProfile" })
            Check(changes.Refusal(Request(operation)) == "policy_profile_changes_denied", "Modification acceptée : " + operation);
        var protectedAdvanced = new ActiveConnectionPolicy("kermaria-service-runtime-v1", AdvancedRequiresAdministrator: true);
        Check(protectedAdvanced.ForCaller(false).Refusal(Request("ReviewDirectEthernetServer")) == "policy_advanced_denied", "Accès avancé accepté sans droits");
        Check(protectedAdvanced.ForCaller(true).Refusal(Request("ReviewDirectEthernetServer")) is null, "Accès avancé administrateur refusé");
        Check(effective.Refusal(Request("MaintenanceEnter")) is null, "Maintenance système bloquée");
        Check(effective.Refusal(Request("ClientInfo")) is null, "Consultation bloquée");
        foreach (var invalid in new[] {
            "{\"schema\":\"kermaria-service-runtime-v1\",\"presentationPolicy\":{\"forcedProfileId\":\"../invalid\"}}",
            "{\"schema\":\"kermaria-service-runtime-v1\",\"startupProfileId\":\"other\",\"presentationPolicy\":{\"forcedProfileId\":\"profile-1\"}}",
            "{\"schema\":\"kermaria-service-runtime-v1\",\"presentationPolicy\":{\"allowDisconnect\":false,\"allowDisconnect\":true}}"
        })
        {
            bool rejected = false;
            try { Parse(invalid); }
            catch (Exception error) when (error is InvalidDataException or JsonException) { rejected = true; }
            Check(rejected, "Politique invalide acceptée");
        }
        Console.WriteLine("PASS politique machine client, contrat JSON et refus locaux");
    }

    internal static async Task RunStateAsync()
    {
        var entered = new TaskCompletionSource<Action<bool>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new L3ControllerLab(async (ready, stop) =>
        {
            entered.SetResult(ready);
            await Task.Delay(Timeout.InfiniteTimeSpan, stop);
        }, _ => { });
        if (controller.Snapshot.ConnectedAt is not null) throw new Exception("Date présente hors connexion");
        controller.Execute("Connect", true);
        var report = await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (controller.Snapshot.ConnectedAt is not null) throw new Exception("Date présente pendant connexion");
        var before = DateTimeOffset.UtcNow;
        report(true);
        var snapshot = controller.Snapshot;
        if (snapshot.State != L3ControlState.Connected || snapshot.ConnectedAt < before || snapshot.ConnectedAt > DateTimeOffset.UtcNow)
            throw new Exception("Date de transition incorrecte");
        report(true);
        if (controller.Snapshot.ConnectedAt != snapshot.ConnectedAt) throw new Exception("Date modifiée sans transition");
        controller.Execute("Disconnect", true);
        if (controller.Snapshot.ConnectedAt is not null) throw new Exception("Date présente pendant déconnexion");
        await controller.StopAsync();
        Console.WriteLine("PASS horodatage de la transition effective du contrôleur");
    }
}
