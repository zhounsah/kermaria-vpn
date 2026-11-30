using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record IpsecCertificateRegistration(string Identity, string DerHex, string Sha256);
internal sealed record IpsecPeerRegistration(Guid MachineId, string ClientCertificateSha256, IpsecCertificateRegistration IkeCertificate);
internal sealed record WindowsIpsecRegistration(
    string Schema, string ControllerExecutable, string ControllerSha256, string ViciSocket,
    string DaemonService, string DaemonExecutable, string DaemonSha256,
    IpsecCertificateRegistration ServerCertificate, IpsecPeerRegistration[] Peers,
    string WintunLibrary, string WintunSha256, string WintunName, Guid WintunInterfaceId,
    bool CreateWintunPerLease = false, bool Ikev2ManagedProvider = false)
{
    private const string ExpectedSchema = "kermaria-host-windows-ipsec-v1";

    internal static WindowsIpsecRegistration Read(NativeGatewayRuntimeConfig config)
    {
        if (!ManagedNativeContract.Hash(config.WindowsIpsecRegistrationSha256))
            throw new InvalidDataException("Native Windows IPsec registration is unavailable.");
        var path = Path.Combine(config.StateRoot, "windows-ipsec-registration.json");
        HostStateSecurity.PrivatePath(path, false);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 1 or > 131072) throw new InvalidDataException("IPsec registration size refused.");
        byte[] bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(config.WindowsIpsecRegistrationSha256!)))
            throw new UnauthorizedAccessException("Windows IPsec registration changed.");
        var registration = StrictJson.Read<WindowsIpsecRegistration>(bytes);
        registration.Validate(config);
        return registration;
    }

    private void Validate(NativeGatewayRuntimeConfig config)
    {
        if (Schema != ExpectedSchema || !ManagedNativeContract.Id(DaemonService) ||
            !ManagedNativeContract.Hash(ControllerSha256) || !ManagedNativeContract.Hash(DaemonSha256) ||
            !ManagedNativeContract.Hash(WintunSha256) || WintunInterfaceId == Guid.Empty ||
            string.IsNullOrWhiteSpace(WintunName) || WintunName.Length > 127 ||
            !(Peers is { Length: > 0 and <= 128 }) ||
            Peers.Any(p => p is null || p.MachineId == Guid.Empty || !ManagedNativeContract.Hash(p.ClientCertificateSha256)) ||
            Peers.Select(p => (p.MachineId, p.ClientCertificateSha256.ToUpperInvariant())).Distinct().Count() != Peers.Length)
            throw new InvalidDataException("Invalid Windows IPsec provider scope.");
        if (Ikev2ManagedProvider != HostConfiguration.AllowsProtocol(config, "ikev2") ||
            Ikev2ManagedProvider && CreateWintunPerLease)
            throw new InvalidDataException("IKEv2 requires the dedicated managed provider and its daemon-owned Wintun adapter.");
        foreach (string path in new[] { ControllerExecutable, ViciSocket, DaemonExecutable, WintunLibrary })
          if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
              throw new InvalidDataException("A local absolute Windows IPsec path is required.");

        var serverThumbprint = ValidateCertificate(ServerCertificate);
        if (!string.Equals(serverThumbprint, config.ServerCertificateThumbprint, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The IPsec server certificate differs from the Host pin.");
        if (!string.Equals(ServerCertificate.Identity, config.ServerName, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The IPsec server identity differs from the Host name.");
        foreach (var peer in Peers)
        {
            string peerThumbprint = ValidateCertificate(peer.IkeCertificate);
            if (string.Equals(peerThumbprint, serverThumbprint, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(peer.IkeCertificate.Identity, ServerCertificate.Identity, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("The gateway and peer IPsec identities must be distinct.");
        }
    }

    private static string ValidateCertificate(IpsecCertificateRegistration? registration)
    {
        if (registration is null || registration.Identity is not { Length: > 0 and <= 253 } ||
            registration.Identity.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '.' and not '-' and not '_' and not '@') ||
            !registration.Identity.Any(char.IsAsciiLetterOrDigit) ||
            registration.DerHex is not { Length: > 0 and <= 32768 } ||
            !ManagedNativeContract.Hash(registration.Sha256))
            throw new InvalidDataException("Invalid IPsec certificate registration.");
        var der = Convert.FromHexString(registration.DerHex);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), Convert.FromHexString(registration.Sha256)))
            throw new UnauthorizedAccessException("The IPsec certificate does not match its registered pin.");
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        var now = DateTimeOffset.UtcNow;
        if (certificate.NotBefore.ToUniversalTime() > now || certificate.NotAfter.ToUniversalTime() <= now)
            throw new UnauthorizedAccessException("The IPsec certificate is outside its validity period.");
        return certificate.Thumbprint;
    }

    internal WindowsIpsecProfile Resolve(NativeBackendContext context, NativeGatewayRuntimeConfig config)
    {
        var peer = Peers.SingleOrDefault(p => p.MachineId == context.MachineId &&
            string.Equals(p.ClientCertificateSha256, context.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase))
            ?? throw new UnauthorizedAccessException("This client has no registered IPsec peer certificate.");
        _ = ValidateCertificate(ServerCertificate);
        _ = ValidateCertificate(peer.IkeCertificate);
        if (!PrivateIpv4(config.PhysicalAddress) || !PrivateIpv4(context.TransportClientIp) ||
            config.PhysicalAddress == context.TransportClientIp || config.RasFirstClientIp == context.TransportClientIp ||
            config.RasFirstClientIp == config.PhysicalAddress)
            throw new UnauthorizedAccessException("Native IPsec is scoped to private IPv4 transport endpoints.");
        var selectors = context.Protocol == "ikev2"
            ? context.AllowedPrefixes.Append(config.RasGatewayIp + "/32").Distinct(StringComparer.Ordinal).ToArray()
            : context.AllowedPrefixes.ToArray();
        return new WindowsIpsecProfile(config.PhysicalAddress, context.TransportClientIp, config.RasFirstClientIp,
            ServerCertificate.Identity, peer.IkeCertificate.Identity, ServerCertificate.DerHex, peer.IkeCertificate.DerHex,
            ServerCertificate.Sha256, peer.IkeCertificate.Sha256, selectors);
    }

    internal static bool PrivateIpv4(string input) => IPAddress.TryParse(input, out var address) &&
        address.AddressFamily == AddressFamily.InterNetwork && address.ToString() == input &&
        address.GetAddressBytes() is [10, _, _, _] or [172, >= 16 and <= 31, _, _] or [192, 168, _, _];
}
