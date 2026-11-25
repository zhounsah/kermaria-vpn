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
    private const int SnapshotLimit = 16 * 1024 * 1024;
    private const int HeaderLimit = 4096;
    internal const int MaxReplyBytes = sizeof(int) + HeaderLimit + SnapshotLimit;

    private sealed record PullRequest(string Operation, string ClusterId, ulong Generation, ulong Epoch,
        string Leader, string Follower, string Nonce);

    private sealed record PullHeader(PullRequest Request, ulong Revision, string Sha256);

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
            operation.ValueKind == JsonValueKind.String && operation.GetString() == Operation;
    }

    internal static byte[]? Export(byte[] body, ConfigurationStore store, HaRoleLease? leader, CancellationToken stop)
    {
        var request = JsonSerializer.Deserialize<PullRequest>(body, Json);
        if (request is null || leader?.State is not { Role: HaExclusiveRole.Configuration,
                Phase: HaLocalRolePhase.Held } state || state.Holder != state.LocalNode ||
            request.Operation != Operation || request.ClusterId != state.ClusterId ||
            request.Generation != state.Generation || request.Epoch != state.Epoch ||
            request.Leader != state.LocalNode || request.Follower != state.PeerNode ||
            request.Nonce is not { Length: 64 } || !request.Nonce.All(Uri.IsHexDigit))
            return null;

        stop.ThrowIfCancellationRequested();
        var history = store.ExportForReplication(leader);
        stop.ThrowIfCancellationRequested();
        var header = JsonSerializer.SerializeToUtf8Bytes(new PullHeader(request, history.Revision, history.Sha256), Json);
        if (header.Length is < 1 or > HeaderLimit || history.Payload.Length is < 1 or > SnapshotLimit)
            throw new InvalidDataException("Configuration snapshot exceeds its transport bound.");

        var frame = new byte[sizeof(int) + header.Length + history.Payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, header.Length);
        header.CopyTo(frame, sizeof(int));
        history.Payload.CopyTo(frame, sizeof(int) + header.Length);
        return frame;
    }

    internal static async Task<ConfigurationReplicaResult> CatchUpAsync(HaRoleAuthority authority,
        RemoteRoleEvidenceClient peer, ConfigurationStore store, CancellationToken stop)
    {
        var state = authority.Read(HaExclusiveRole.Configuration);
        if (state.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released) ||
            state.Holder != state.PeerNode)
            throw new InvalidOperationException("Catch-up requires a known configuration leader on the peer.");

        string expectedLocal = store.HistorySha256();
        var request = new PullRequest(Operation, state.ClusterId, state.Generation, state.Epoch, state.PeerNode,
            state.LocalNode, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        var frame = await peer.QueryAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json), MaxReplyBytes, stop)
            .ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        return store.ApplyReplica(authority, state, expectedLocal, Decode(frame, request));
    }

    private static ConfigurationHistoryImage Decode(byte[]? frame, PullRequest request)
    {
        if (frame is not { Length: > sizeof(int) and <= MaxReplyBytes })
            throw new InvalidDataException("The active peer did not return a bounded configuration snapshot.");
        int length = BinaryPrimitives.ReadInt32BigEndian(frame);
        if (length is < 1 or > HeaderLimit || frame.Length <= sizeof(int) + length ||
            frame.Length - sizeof(int) - length > SnapshotLimit)
            throw new InvalidDataException("Invalid configuration replication frame.");
        var header = JsonSerializer.Deserialize<PullHeader>(frame.AsSpan(sizeof(int), length), Json);
        if (header is null || header.Request != request || header.Sha256 is not { Length: 64 } ||
            !header.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Configuration replication scope is unverified.");
        return new ConfigurationHistoryImage(header.Revision, header.Sha256, frame[(sizeof(int) + length)..]);
    }
}
