using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

/// <summary>Authenticated pull of a bounded, immutable product configuration history.</summary>
internal static class HaConfigurationReplication
{
    private const string Operation = "pull-history-v1";
    private const string ConditionalOperation = "pull-history-v2";
    private const int SnapshotLimit = 16 * 1024 * 1024;
    private const int HeaderLimit = 4096;
    internal const int MaxReplyBytes = sizeof(int) + HeaderLimit + SnapshotLimit;

    private sealed record PullRequest(string Operation, string ClusterId, ulong Generation, ulong Epoch,
        string Leader, string Follower, string Nonce,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? LocalSha256 = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool IncludeLocalHubAccounts = false);

    private sealed record PullHeader(PullRequest Request, ulong Revision, string Sha256,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Unchanged = false);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    internal static bool IsPull(byte[] body)
    {
        using var document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 4 });
        return document.RootElement.ValueKind == JsonValueKind.Object &&
            document.RootElement.TryGetProperty("operation", out var operation) &&
            operation.ValueKind == JsonValueKind.String && operation.GetString() is Operation or ConditionalOperation;
    }

    internal static byte[]? Export(byte[] body, HaRoleAuthority authority, ConfigurationStore store,
        HaRoleLease? leader, CancellationToken stop, bool allowLocalHubAccounts)
    {
        var request = JsonSerializer.Deserialize<PullRequest>(body, Json);
        var state = leader?.State ?? authority.Read(HaExclusiveRole.Configuration);
        if (request is null || state is not { Role: HaExclusiveRole.Configuration,
                Phase: HaLocalRolePhase.Held } || state.Holder != state.LocalNode ||
            request.Operation is not (Operation or ConditionalOperation) ||
            (request.Operation == Operation ? request.LocalSha256 is not null || request.IncludeLocalHubAccounts
                : !Digest(request.LocalSha256)) || (request.IncludeLocalHubAccounts && !allowLocalHubAccounts) ||
            request.ClusterId != state.ClusterId ||
            request.Generation != state.Generation || request.Epoch != state.Epoch ||
            request.Leader != state.LocalNode || request.Follower != state.PeerNode ||
            request.Nonce is not { Length: 64 } || !request.Nonce.All(Uri.IsHexDigit))
            return null;

        stop.ThrowIfCancellationRequested();
        var history = leader is null ? store.ExportRetainedHistory(authority, state) : store.ExportForReplication(leader);
        if (history.ContainsLocalHubAccounts && !request.IncludeLocalHubAccounts) return null;
        stop.ThrowIfCancellationRequested();
        bool unchanged = request.Operation == ConditionalOperation && request.LocalSha256 == history.Sha256;
        var header = JsonSerializer.SerializeToUtf8Bytes(new PullHeader(request, history.Revision, history.Sha256, unchanged), Json);
        if (header.Length is < 1 or > HeaderLimit || history.Payload.Length is < 1 or > SnapshotLimit)
            throw new InvalidDataException("Configuration snapshot exceeds its transport bound.");

        var frame = new byte[sizeof(int) + header.Length + (unchanged ? 0 : history.Payload.Length)];
        BinaryPrimitives.WriteInt32BigEndian(frame, header.Length);
        header.CopyTo(frame, sizeof(int));
        if (!unchanged) history.Payload.CopyTo(frame, sizeof(int) + header.Length);
        return frame;
    }

    internal static async Task<ConfigurationReplicaResult> CatchUpAsync(HaRoleAuthority authority,
        RemoteRoleEvidenceClient peer, ConfigurationStore store, CancellationToken stop, bool includeLocalHubAccounts = false)
    {
        var state = authority.Read(HaExclusiveRole.Configuration);
        if (state.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released) ||
            state.Holder != state.PeerNode)
            throw new InvalidOperationException("Catch-up requires a known configuration leader on the peer.");

        string expectedLocal = store.HistorySha256();
        var request = new PullRequest(ConditionalOperation, state.ClusterId, state.Generation, state.Epoch,
            state.PeerNode, state.LocalNode, NewNonce(), expectedLocal, includeLocalHubAccounts);
        var frame = await QueryAsync(peer, request, stop).ConfigureAwait(false);
        // A v1 peer refuses the v2 request. A malformed or mismatched reply is never retried as v1.
        if (frame is null && !includeLocalHubAccounts)
        {
            request = request with { Operation = Operation, Nonce = NewNonce(), LocalSha256 = null };
            frame = await QueryAsync(peer, request, stop).ConfigureAwait(false);
        }
        stop.ThrowIfCancellationRequested();
        return ApplyFrame(frame, request, authority, state, store, expectedLocal);
    }

    private static Task<byte[]?> QueryAsync(RemoteRoleEvidenceClient peer, PullRequest request, CancellationToken stop) =>
        peer.QueryAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json), MaxReplyBytes, stop);

    private static ConfigurationReplicaResult ApplyFrame(byte[]? frame, PullRequest request,
        HaRoleAuthority authority, HaRoleState state, ConfigurationStore store, string expectedLocal)
    {
        if (frame is not { Length: > sizeof(int) and <= MaxReplyBytes })
            throw new InvalidDataException("The expected peer did not return a bounded configuration reply.");
        int length = BinaryPrimitives.ReadInt32BigEndian(frame);
        if (length is < 1 or > HeaderLimit || frame.Length < sizeof(int) + length)
            throw new InvalidDataException("Invalid configuration replication frame.");
        int bodyLength = frame.Length - sizeof(int) - length;
        var header = JsonSerializer.Deserialize<PullHeader>(frame.AsSpan(sizeof(int), length), Json);
        if (header is null || header.Request != request || !Digest(header.Sha256))
            throw new InvalidDataException("Configuration replication scope is unverified.");
        if (header.Unchanged)
        {
            if (request.Operation != ConditionalOperation || header.Sha256 != expectedLocal || bodyLength != 0)
                throw new InvalidDataException("Invalid unchanged configuration reply.");
            return store.ConfirmReplica(authority, state, expectedLocal, header.Revision);
        }
        if (bodyLength is < 1 or > SnapshotLimit) throw new InvalidDataException("Invalid configuration image length.");
        return store.ApplyReplica(authority, state, expectedLocal,
            new ConfigurationHistoryImage(header.Revision, header.Sha256, frame[(sizeof(int) + length)..]),
            allowLocalHubAccounts: request.IncludeLocalHubAccounts);
    }

    private static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private static bool Digest(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigitLower);
}
