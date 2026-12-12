using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

// For the installed engine's identity-checked directory pipe only. No HTTP entry point.
internal static class PasswordNetworkGrantPipe
{
    internal const uint Flag = 0x40000000;
    internal const uint LengthMask = 0x3fffffff;
    internal const int MaximumLength = 8192;

    private sealed record Request(string Token, string Organization, string Hub, byte[] SubjectHash,
        byte[] Generation, byte[] Nonce, ulong Revision, uint Port, ushort Vlan, string LocalIp, string GatewayIp,
        string LocalMac, string GatewayMac, long ExpiresAtUnixSeconds, string[] Routes, PasswordNetworkDns[] Dns);

    internal static byte[] Issue(ReadOnlySpan<byte> body, ConfigurationStore product, string root,
        Func<PasswordNetworkGrant, DateTimeOffset, SignedNetworkGrant>? sign, TimeProvider clock, out string decision)
    {
        decision = "request_invalid";
        if (body.Length is < 1 or > MaximumLength) return [];
        if (sign is null) { decision = "signer_unconfigured"; return []; }
        try
        {
            var request = ManagedNativeContract.Read<Request>(body);
            decision = "request_not_authorized";
            if (!CommercialDirectoryAuthenticationApi.VerifyToken(root, request.Token) ||
                !ProductConfiguration.Id(request.Organization) || !ProductConfiguration.Id(request.Hub) ||
                product.RequiresAuthority() ||
                !product.Read().Hubs.Any(hub => hub.OrganizationId == request.Organization && hub.Id == request.Hub))
                return [];
            DateTimeOffset now = clock.GetUtcNow();
            decision = "lifetime_invalid";
            DateTimeOffset expires = DateTimeOffset.FromUnixTimeSeconds(request.ExpiresAtUnixSeconds);
            if (expires <= now || expires > now.AddMinutes(10)) return [];

            var grant = new PasswordNetworkGrant(PasswordNetworkGrantVerifier.Schema, request.Organization, request.Hub,
                request.SubjectHash, request.Generation, request.Nonce, request.Revision, request.Port, request.Vlan,
                request.LocalIp, request.GatewayIp, request.LocalMac, request.GatewayMac, now.AddSeconds(-30),
                expires, request.Routes, request.Dns);
            decision = "signer_refused";
            var signed = sign(grant, now);
            byte[] response = JsonSerializer.SerializeToUtf8Bytes(signed, ManagedNativeContract.Json);
            if (response.Length > MaximumLength) { decision = "response_invalid"; return []; }
            decision = "issued";
            return response;
        }
        catch (Exception error) when (error is JsonException or InvalidDataException or IOException or
            UnauthorizedAccessException or CryptographicException or FormatException or ArgumentException or
            InvalidOperationException or MachineAuthorizationDeniedException)
        {
            return [];
        }
    }
}
