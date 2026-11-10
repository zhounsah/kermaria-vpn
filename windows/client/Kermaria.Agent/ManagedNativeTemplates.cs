using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed record ManagedNativeTemplate(string Id, string Protocol, L3ActiveProfile Base);
internal static class ManagedNativeTemplates
{
    internal static ManagedNativeTemplate[] Load() => File.Exists(Path.Combine(L3ActiveProfiles.DirectoryPath, "profiles.json"))
        ? From(L3ActiveProfiles.Load()) : [];
    internal static ManagedNativeTemplate[] From(IEnumerable<L3ActiveProfile> profiles) => profiles
        .Where(p => p.DeploymentScope == ManagedNativeContract.Mode && p.WindowsAuthenticationEndpoint is not null)
        .SelectMany(p => new[] { "ikev2", "l2tp_ipsec", "wireguard" }.Select(protocol =>
            new ManagedNativeTemplate(ManagedNativeContract.ProfileId(p.Id, protocol), protocol, p))).ToArray();
}
