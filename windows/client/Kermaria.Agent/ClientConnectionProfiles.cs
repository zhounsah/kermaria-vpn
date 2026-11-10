namespace Kermaria.Agent;

internal sealed record ClientConnectionProfile(string Id, string Name, string Server, string Organization,
    string ConfiguredAddress, string[] DnsServers, string Authentication, string Protocol);

internal static class ClientConnectionProfiles
{
    internal static ClientConnectionProfile[] Load()
    {
        var profiles = new List<ClientConnectionProfile>();
        if (File.Exists(Path.Combine(L3ActiveProfiles.DirectoryPath, "profiles.json")))
            profiles.AddRange(L3ActiveProfiles.Load().Select(p => new ClientConnectionProfile(p.Id, p.DisplayName, p.ServerName,
                p.Organization, p.LocalIp, p.DnsServers ?? [], p.WindowsAuthenticationEndpoint is null ? "Certificate" : "Kerberos", p.Protocol)));
        profiles.AddRange(NativeClientProfiles.Load().Select(p => new ClientConnectionProfile(p.Id, p.DisplayName, p.ServerName,
            p.Organization, p.LocalIp, [], p.Protocol == "wireguard" ? "WireGuardKey" : p.Protocol == "ikev2" ? "MachineCertificate" : "ProtectedCredentials", p.Protocol)));
        profiles.AddRange(ManagedNativeTemplates.Load().Select(p => new ClientConnectionProfile(p.Id,
            p.Base.DisplayName + " — " + Kermaria.ServiceProtocol.VpnProtocols.Label(p.Protocol), p.Base.ServerName,
            p.Base.Organization, "", p.Base.DnsServers ?? [], "Kerberos", p.Protocol)));
        if (profiles.Count > 128 || profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != profiles.Count)
            throw new InvalidDataException("Profils VPN ambigus ou trop nombreux");
        return profiles.ToArray();
    }
}
