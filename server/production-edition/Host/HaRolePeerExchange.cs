using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

/// <summary>Typed role evidence over the dedicated mTLS transport. The publisher has one pinned peer.</summary>
internal static class HaRolePeerExchange
{
    private sealed record ConfigurationRequest(HaRoleChallenge Challenge, string HistorySha256);
    private sealed record ConfigurationEvidence(HaRoleExclusion Exclusion, string HistorySha256);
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

    internal static Task<HaRoleLease> AcquireConfigurationAsync(HaRoleAuthority authority,
        RemoteRoleEvidenceClient peer, string historySha256, CancellationToken stop, HaRoleState? expectedCurrent = null)
    {
        if (!Digest(historySha256)) throw new ArgumentException("Invalid configuration digest.", nameof(historySha256));
        return authority.AcquireAsync(HaExclusiveRole.Configuration,
            (challenge, cancellation) => QueryConfigurationAsync(peer, challenge, historySha256, cancellation), stop, expectedCurrent);
    }

    internal static async Task<bool> ConfirmConfigurationAsync(HaRoleState holder, RemoteRoleEvidenceClient peer,
        string historySha256, CancellationToken stop)
    {
        if (holder.Role != HaExclusiveRole.Configuration || holder.Phase != HaLocalRolePhase.Held ||
            holder.Holder != holder.LocalNode || !Digest(historySha256)) return false;
        var challenge = new HaRoleChallenge(holder.ClusterId, holder.Generation, holder.Role, holder.Epoch,
            holder.LocalNode, holder.PeerNode, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        var proof = await QueryConfigurationAsync(peer, challenge, historySha256, stop).ConfigureAwait(false);
        return proof?.Challenge == challenge && proof.Transfer == holder.Transfer;
    }

    private static async Task<HaRoleExclusion?> QueryConfigurationAsync(RemoteRoleEvidenceClient peer,
        HaRoleChallenge challenge, string historySha256, CancellationToken stop)
    {
        try
        {
            var request = new ConfigurationRequest(challenge, historySha256);
            var result = await peer.QueryAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json), stop)
                .ConfigureAwait(false);
            if (result is null) return null;
            var reply = JsonSerializer.Deserialize<ConfigurationEvidence>(result, Json);
            return reply is not null && SameDigest(reply.HistorySha256, historySha256) ? reply.Exclusion : null;
        }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or
            InvalidDataException or JsonException)
        {
            return null;
        }
    }

    internal static Func<byte[], CancellationToken, Task<byte[]?>> ForConfigurationPublisher(
        HaRoleAuthority authority, ConfigurationStore store, Func<bool> verifyLocalExclusion,
        Func<HaRoleLease?>? localLeader = null, bool allowLocalHubAccounts = false)
    {
        return (body, stop) =>
        {
            stop.ThrowIfCancellationRequested();
            try
            {
                if (localLeader is not null && HaConfigurationReplication.IsPull(body))
                    return Task.FromResult(HaConfigurationReplication.Export(body, authority, store, localLeader(), stop, allowLocalHubAccounts));
                var request = JsonSerializer.Deserialize<ConfigurationRequest>(body, Json);
                if (request?.Challenge is not { Role: HaExclusiveRole.Configuration } challenge ||
                    !Digest(request.HistorySha256)) return Task.FromResult<byte[]?>(null);
                var proof = authority.ProveExclusion(challenge, () =>
                    verifyLocalExclusion() && SameDigest(store.HistorySha256(), request.HistorySha256));
                stop.ThrowIfCancellationRequested();
                return Task.FromResult<byte[]?>(JsonSerializer.SerializeToUtf8Bytes(
                    new ConfigurationEvidence(proof, request.HistorySha256), Json));
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                InvalidDataException or InvalidOperationException or JsonException or ArgumentException)
            {
                return Task.FromResult<byte[]?>(null);
            }
        };
    }

    private static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static bool SameDigest(string? a, string b) => Digest(a) && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
