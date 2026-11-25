using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

/// <summary>Typed role evidence over the dedicated mTLS transport. The publisher has one pinned peer.</summary>
internal static class HaRolePeerExchange
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    internal static Task<HaRoleLease> AcquireAsync(HaRoleAuthority authority, HaExclusiveRole role,
        RemoteRoleEvidenceClient peer, CancellationToken stop) =>
        authority.AcquireAsync(role, async (request, cancellation) =>
        {
            try
            {
                var result = await peer.QueryAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json), cancellation);
                return result is null ? null : JsonSerializer.Deserialize<HaRoleExclusion>(result, Json);
            }
            catch (Exception error) when (error is IOException or SocketException or AuthenticationException or
                InvalidDataException or JsonException)
            {
                return null;
            }
        }, stop);

    internal static Func<byte[], CancellationToken, Task<byte[]?>> ForPublisher(HaRoleAuthority authority,
        Func<HaExclusiveRole, bool> verifyLocalExclusion)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(verifyLocalExclusion);
        return (body, stop) =>
        {
            stop.ThrowIfCancellationRequested();
            try
            {
                var request = JsonSerializer.Deserialize<HaRoleChallenge>(body, Json);
                if (request is null) return Task.FromResult<byte[]?>(null);
                var proof = authority.ProveExclusion(request, () => verifyLocalExclusion(request.Role));
                stop.ThrowIfCancellationRequested();
                return Task.FromResult<byte[]?>(JsonSerializer.SerializeToUtf8Bytes(proof, Json));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                InvalidDataException or InvalidOperationException or JsonException or ArgumentException)
            {
                return Task.FromResult<byte[]?>(null);
            }
        };
    }
}
