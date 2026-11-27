using System.Security.Principal;
using Kermaria.NetworkAccess;

// Server-side policy resolution only. This result is neither a signed grant nor
// proof that RRAS/WireGuard has installed an enforcing backend session.
// The caller must separately validate the machine certificate and its possession
// through mTLS; a claimed fingerprint from an HTTP body is not such proof.
internal sealed record NativeWindowsAccess(string Organization, string Hub, string ClientId,
    string ClientCertificateSha256, string SubjectSid, string Protocol, long PolicyRevision,
    string[] AllowedPrefixes);

internal static class NativeWindowsAuthorization
{
    internal static bool IsKerberos(bool authenticated, bool system, string? package) =>
        authenticated && !system && string.Equals(package, "Kerberos", StringComparison.OrdinalIgnoreCase);

    internal static NativeWindowsAccess Resolve(WindowsIdentity identity, string organization,
        NetworkBindings bindings, NetworkAccessStore access, string clientId, string certificateSha256,
        string protocol, DateTimeOffset now, Func<string, string, bool> computerGroupAuthorization)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Identite Kerberos Windows requise.");
        return ResolveCore(identity.IsAuthenticated, identity.IsSystem, identity.AuthenticationType,
            identity.User?.Value, organization, bindings, access, clientId, certificateSha256,
            protocol, now, computerGroupAuthorization);
    }

    internal static NativeWindowsAccess ResolveCore(bool authenticated, bool system, string? package,
        string? userSid, string organization, NetworkBindings bindings, NetworkAccessStore access,
        string clientId, string certificateSha256, string protocol, DateTimeOffset now,
        Func<string, string, bool> computerGroupAuthorization)
    {
        ArgumentNullException.ThrowIfNull(bindings);
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(computerGroupAuthorization);
        if (!IsKerberos(authenticated, system, package) || userSid is null ||
            !ManagedNativeContract.Id(organization) || !ManagedNativeContract.Id(clientId) ||
            protocol is not ("ikev2" or "l2tp_ipsec" or "wireguard") ||
            certificateSha256 is not { Length: 64 } || !certificateSha256.All(Uri.IsHexDigit) ||
            bindings.Schema != "kermaria-network-bindings-v1" || bindings.Organization != organization ||
            bindings.Peers is not { Length: > 0 and <= 256 } || bindings.Peers.Any(x => x is null) ||
            bindings.Peers.Select(x => x.ClientId).Distinct(StringComparer.Ordinal).Count() != bindings.Peers.Length)
            throw new MachineAuthorizationDeniedException();
        var binding = bindings.Peers.SingleOrDefault(x => x.ClientId == clientId)
            ?? throw new MachineAuthorizationDeniedException();
        if (!ManagedNativeContract.Id(binding.Hub) || binding.ClientCertificateSha256 is null ||
            !binding.ClientCertificateSha256.Equals(certificateSha256, StringComparison.OrdinalIgnoreCase) ||
            binding.AllowedWindowsUserSids is not { Length: > 0 })
            throw new MachineAuthorizationDeniedException();
        NetworkGrantAuthority.RequireWindowsUser(binding.AllowedWindowsUserSids, userSid, false);
        WindowsComputerGroupAuthorization.RequireAuthorization(bindings.AllowedComputerGroupSid,
            binding.ComputerSid, computerGroupAuthorization);
        var rights = access.Resolve(clientId, binding.ClientCertificateSha256, now);
        if (rights.Status == "denied" || rights.Revision <= 0 || rights.Prefixes.Length == 0)
            throw new MachineAuthorizationDeniedException();
        return new(organization, binding.Hub, clientId, binding.ClientCertificateSha256, userSid,
            protocol, rights.Revision, rights.Prefixes.ToArray());
    }
}
