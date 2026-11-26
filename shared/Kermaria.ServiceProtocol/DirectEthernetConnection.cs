using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Kermaria.ServiceProtocol;

// Null selects the TAP matching the server's admission. A GUID is an
// explicit association for this connection and must match that admission.
public sealed record DirectEthernetConnection(string Server, ushort Port, string Hub, Guid? Adapter = null, string? CertificateSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? TransportInterface = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DirectEthernetEndpoint? Fallback = null)
{
    public void Validate(bool connecting)
    {
        new DirectEthernetEndpoint(Server, Port, CertificateSha256).Validate(connecting);
        Fallback?.Validate(connecting);
        if (Hub is not { Length: > 0 and <= 64 } ||
            !Hub.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') || Adapter == Guid.Empty ||
            TransportInterface == Guid.Empty || (Adapter is { } tap && tap == TransportInterface) ||
            (Fallback is { } fallback && Port == fallback.Port &&
                string.Equals(Server.TrimEnd('.'), fallback.Server.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Paramètres de connexion Ethernet invalide.");
    }
}

public sealed record DirectEthernetEndpoint(string Server, ushort Port, string? CertificateSha256 = null)
{
    public void Validate(bool connecting)
    {
        if (Server is not { Length: > 0 and <= 253 } || Server != Server.Trim() || Server.Any(char.IsControl) ||
            Uri.CheckHostName(Server) is not (UriHostNameType.Dns or UriHostNameType.IPv4) ||
            (IPAddress.TryParse(Server, out var address) &&
                (address.AddressFamily != AddressFamily.InterNetwork || address.ToString() != Server)) ||
            Port == 0 ||
            (connecting ? CertificateSha256 is not null && (CertificateSha256.Length != 64 || !CertificateSha256.All(Uri.IsHexDigit)) : CertificateSha256 is not null))
            throw new InvalidDataException("Cible de connexion Ethernet invalide.");
    }
}

public sealed record DirectServerIdentity(string Server, ushort Port, string Subject, string CertificateSha256,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DirectServerIdentityEndpoint? Fallback = null);

public sealed record DirectServerIdentityEndpoint(string Server, ushort Port, string Subject, string CertificateSha256);
