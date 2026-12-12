using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed record ManagedNativeTemplate(string Id, string Protocol, L3ActiveProfile Base,
    ManagedOpenVpnClientPlan? OpenVpn = null);
internal static class ManagedNativeTemplates
{
    internal static ManagedNativeTemplate[] Load()
    {
        if (!L3ActiveProfiles.HasProfiles) return [];
        var profiles = L3ActiveProfiles.Load();
        var legacy = From(profiles);
#if KVP_OPENVPN_CANDIDATE
        var dedicated = new List<ManagedNativeTemplate>();
        foreach (var profile in profiles.Where(p => p.DeploymentScope == ManagedNativeContract.Mode &&
                     p.WindowsAuthenticationEndpoint is not null))
        {
            string planPath = Path.Combine(L3ActiveProfiles.DirectoryPath, "openvpn-provider-" + profile.Id + ".json");
            if (!File.Exists(planPath)) continue;
            var plan = NativeClientProfiles.ReadJson<ManagedOpenVpnClientPlan>(planPath);
            plan.Tap.Validate();
            dedicated.Add(new(ManagedNativeContract.ProfileId(profile.Id, "openvpn"), "openvpn", profile, plan));
        }
        return [.. legacy, .. dedicated];
#else
        return legacy;
#endif
    }
    internal static ManagedNativeTemplate[] From(IEnumerable<L3ActiveProfile> profiles) => profiles
        .Where(p => p.DeploymentScope == ManagedNativeContract.Mode && p.WindowsAuthenticationEndpoint is not null)
        .SelectMany(p => new[] { "ikev2", "l2tp_ipsec", "wireguard" }.Select(protocol =>
            new ManagedNativeTemplate(ManagedNativeContract.ProfileId(p.Id, protocol), protocol, p))).ToArray();
}
