using Kermaria.Agent;
using Kermaria.ManagedAdapters;

internal static class AlwaysOnNativeBindingTests
{
    internal static void Run()
    {
        var scope = new MachineScope("org-lab", "device", Guid.NewGuid());
        var adapter = new ManagedAdapter(Guid.NewGuid(), 1, "Carte test", AdapterKind.L3);
        var profile = new MachineProfile(Guid.NewGuid(), "Profil imposé", AdapterKind.L3, adapter.Id, "access",
            new(AddressMode.Assigned, ["10.254.88.2/30"], [], []), [TrafficMode.AllowedNetworks], TrafficMode.AllowedNetworks);
        var config = new DesiredConfiguration(1, scope, 1, [adapter], [profile], profile.Id,
            new(true, false, false, false, false), null);
        var policy = new AlwaysOnPolicy(1, 1, "machine", "device", profile.Id.ToString("D"),
            "https://example.test:8443/", DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
        var target = ManagedLocalConnection.Target(config, policy.ProfileId, null);
        AlwaysOnNativeBinding.RequireMachineAssignment(policy, config, target);
        AlwaysOnNativeBinding.RequireMachineAssignment(policy,
            config with { Permissions = config.Permissions with { ManageAlwaysOn = true } }, target);
        Refused(() => AlwaysOnNativeBinding.RequireMachineAssignment(policy, config with { AlwaysOnProfileId = null }, target));
        Refused(() => AlwaysOnNativeBinding.RequireMachineAssignment(policy, config with { AlwaysOnProfileId = Guid.NewGuid() }, target));
        Refused(() => AlwaysOnNativeBinding.RequireMachineAssignment(policy with { Mode = "user" }, config, target));
        AlwaysOnNativeBinding.RequireForcedProfile(null, target.ProfileId);
        AlwaysOnNativeBinding.RequireForcedProfile(target.ProfileId.ToString("D").ToUpperInvariant(), target.ProfileId);
        Refused(() => AlwaysOnNativeBinding.RequireForcedProfile(Guid.NewGuid().ToString("D"), target.ProfileId));
        Console.WriteLine("PASS: affectation machine centrale indépendante de la délégation locale; désaffectation et mode utilisateur refusés (contrats, aucun VPN).");
    }

    private static void Refused(Action action)
    {
        try { action(); }
        catch (UnauthorizedAccessException) { return; }
        throw new Exception("Affectation Always On non autorisée acceptée.");
    }
}
