using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

public sealed record AdminHttpsSettings(string Address, int Port, string CertificateSha256, string WebOrigin, string AllowedClientSubnet)
{
    internal void Validate(LabSettings parent)
    {
        bool AddressAllowed(IPAddress address) => Private(address) || (parent.DeploymentScope == "LAB_ONLY" && parent.ServerEdition &&
            address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes() is var bytes && bytes[0] == 198 && bytes[1] is 18 or 19);
        if (!(parent.DeploymentScope == "PREPRODUCTION_CANDIDATE" || (parent.DeploymentScope == "LAB_ONLY" && parent.ServerEdition)) || parent.AllowedWindowsAdminGroupSid is null ||
            !IPAddress.TryParse(Address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != Address || !AddressAllowed(ip) ||
            Port is < 1 or > 65535 || parent.Machine?.Port == Port || CertificateSha256 is not { Length: 64 } || !CertificateSha256.All(Uri.IsHexDigit) ||
            !Uri.TryCreate(WebOrigin, UriKind.Absolute, out var origin) || origin.Scheme != "https" || origin.Port != Port ||
            origin.UserInfo.Length != 0 || origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            WebOrigin != origin.GetLeftPart(UriPartial.Authority) || origin.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4) ||
            !IPNetwork.TryParse(AllowedClientSubnet, out var network) || network.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
            network.PrefixLength is < 8 or > 32 || !AddressAllowed(network.BaseAddress) || network.ToString() != AllowedClientSubnet)
            throw new InvalidDataException("Administration HTTPS : adresse privée, certificat, origine HTTPS, groupe Windows et réseau explicites requis.");
    }

    private static bool Private(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b.Length == 4 && (b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168);
    }

    internal bool IsListener(HttpContext context) => context.Connection.LocalPort == Port && context.Connection.LocalIpAddress?.Equals(IPAddress.Parse(Address)) == true;

    internal bool Allows(HttpContext context)
    {
        var remote = context.Connection.RemoteIpAddress;
        if (remote?.IsIPv4MappedToIPv6 == true) remote = remote.MapToIPv4();
        return context.Request.IsHttps && remote is not null && remote.AddressFamily == AddressFamily.InterNetwork &&
            IPNetwork.Parse(AllowedClientSubnet).Contains(remote) &&
            string.Equals(context.Request.Host.Value, new Uri(WebOrigin).Authority, StringComparison.OrdinalIgnoreCase);
    }

    internal X509Certificate2 LoadCertificate()
    {
        var certificate = MachineEndpoint.LoadCertificate(StoreName.My, CertificateSha256.ToLowerInvariant());
        if (!certificate.HasPrivateKey || certificate.NotBefore.ToUniversalTime() > DateTime.UtcNow || certificate.NotAfter.ToUniversalTime() <= DateTime.UtcNow ||
            !certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.1")) ||
            !certificate.MatchesHostname(new Uri(WebOrigin).Host))
        { certificate.Dispose(); throw new InvalidDataException("Certificat HTTPS administratif absent, expiré ou inadapté au nom publié."); }
        return certificate;
    }
}
