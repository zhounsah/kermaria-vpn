using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal sealed record RadSecEndpoint(string Host, int Port, string NasIdentifier)
{
    internal bool Valid => Host is { Length: >= 1 and <= 253 } &&
        Uri.CheckHostName(Host) is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6 &&
        Host.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '.' or ':') &&
        Port is >= 1 and <= 65535 && NasIdentifier is { Length: >= 1 and <= 253 } &&
        NasIdentifier.All(character => character is >= '!' and <= '~');
}

internal enum RadSecDecision { Accepted, Rejected, ChallengeRequired }

// RFC 9765 RADIUS/1.1. Each TLS connection carries at most one request.
// Returned attributes never supply VPN rights, addresses or VLAN membership.
internal sealed class CommercialRadSecClient(RadSecEndpoint endpoint, X509Certificate2 clientIdentity, X509Certificate2? trustedRoot = null)
{
    private static readonly SslApplicationProtocol RadiusProtocol = new("radius/1.1");
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private const int HeaderLength = 20;
    private const int MaxPacketLength = 4096;

    internal static bool ValidClientIdentity(X509Certificate2 certificate)
    {
        var now = DateTime.UtcNow;
        return certificate.HasPrivateKey && certificate.NotBefore.ToUniversalTime() <= now &&
            certificate.NotAfter.ToUniversalTime() > now &&
            certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(extension =>
                extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"));
    }

    internal async Task VerifyTransportAsync(CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient();
        using var tls = await ConnectAsync(tcp, deadline.Token);
    }

    internal async Task<RadSecDecision> AuthenticateAsync(string username, string password, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        byte[] request = AccessRequest(username, password, endpoint.NasIdentifier);
        using var tcp = new TcpClient();
        try
        {
            using var tls = await ConnectAsync(tcp, deadline.Token);
            await tls.WriteAsync(request, deadline.Token);
            return await AccessResponseAsync(tls, request.AsMemory(4, 4), deadline.Token);
        }
        finally { CryptographicOperations.ZeroMemory(request); }
    }

    private async Task<SslStream> ConnectAsync(TcpClient tcp, CancellationToken stop)
    {
        if (!endpoint.Valid || !ValidClientIdentity(clientIdentity))
            throw new InvalidDataException("Invalid RADIUS TLS endpoint or client certificate");
        await tcp.ConnectAsync(endpoint.Host, endpoint.Port, stop);
        var tls = new SslStream(tcp.GetStream());
        try
        {
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = endpoint.Host,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [RadiusProtocol],
                ClientCertificates = [clientIdentity],
                CertificateRevocationCheckMode = X509RevocationMode.Online,
                AllowTlsResume = false
            };
            if (trustedRoot is not null)
            {
                var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
                    RevocationFlag = X509RevocationFlag.ExcludeRoot };
                chain.CustomTrustStore.Add(trustedRoot);
                chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                options.CertificateChainPolicy = chain;
            }
            await tls.AuthenticateAsClientAsync(options, stop);
            if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != RadiusProtocol ||
                !tls.IsMutuallyAuthenticated || tls.LocalCertificate is not { } used ||
                !CryptographicOperations.FixedTimeEquals(used.GetCertHash(HashAlgorithmName.SHA256), clientIdentity.GetCertHash(HashAlgorithmName.SHA256)))
                throw new AuthenticationException("Authenticated RADIUS/1.1 TLS required");
            return tls;
        }
        catch
        {
            await tls.DisposeAsync();
            throw;
        }
    }

    private static byte[] AccessRequest(string username, string password, string nasIdentifier)
    {
        if (string.IsNullOrWhiteSpace(username) || username.Any(char.IsControl) ||
            string.IsNullOrEmpty(password) || password.Contains('\0') ||
            nasIdentifier is not { Length: >= 1 and <= 253 } ||
            nasIdentifier.Any(character => character is < '!' or > '~'))
            throw new InvalidDataException("Invalid RADIUS credentials or NAS identifier");
        int userLength = Utf8.GetByteCount(username), passwordLength = Utf8.GetByteCount(password);
        if (userLength is < 1 or > 253 || passwordLength is < 1 or > 128)
            throw new InvalidDataException("RADIUS credential exceeds its attribute size");

        byte[] packet = new byte[HeaderLength + 6 + userLength + passwordLength + nasIdentifier.Length];
        packet[0] = 1; // Access-Request
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), checked((ushort)packet.Length));
        RandomNumberGenerator.Fill(packet.AsSpan(4, 4));
        int offset = HeaderLength;
        void Add(byte attribute, string text, int length)
        {
            packet[offset++] = attribute;
            packet[offset++] = checked((byte)(length + 2));
            offset += Utf8.GetBytes(text.AsSpan(), packet.AsSpan(offset, length));
        }
        Add(1, username, userLength);
        Add(2, password, passwordLength);
        Add(32, nasIdentifier, nasIdentifier.Length);
        return packet;
    }

    private static async Task<RadSecDecision> AccessResponseAsync(SslStream tls, ReadOnlyMemory<byte> token, CancellationToken stop)
    {
        byte[] header = new byte[HeaderLength];
        await tls.ReadExactlyAsync(header, stop);
        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2, 2));
        if (length is < HeaderLength or > MaxPacketLength ||
            !CryptographicOperations.FixedTimeEquals(token.Span, header.AsSpan(4, 4)))
            throw new InvalidDataException("Unexpected RADIUS reply");
        byte[] attributes = new byte[length - HeaderLength];
        try
        {
            await tls.ReadExactlyAsync(attributes, stop);
            for (int offset = 0; offset < attributes.Length;)
            {
                if (attributes.Length - offset < 2 || attributes[offset] == 0 ||
                    attributes[offset + 1] < 2 || attributes[offset + 1] > attributes.Length - offset)
                    throw new InvalidDataException("Malformed RADIUS attribute");
                offset += attributes[offset + 1];
            }
            return header[0] switch
            {
                2 => RadSecDecision.Accepted,
                3 => RadSecDecision.Rejected,
                11 => RadSecDecision.ChallengeRequired,
                _ => throw new InvalidDataException("Unexpected RADIUS response type")
            };
        }
        finally { CryptographicOperations.ZeroMemory(attributes); }
    }
}
