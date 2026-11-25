using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

internal static class HaConfigurationMutation
{
    internal const int MaxConfigurationBytes = 1024 * 1024;
    private const string Schema = "kermaria-ha-configuration-mutation-v1";
    private const string Committed = "committed";
    private const string Conflict = "conflict";
    private const string Invalid = "invalid";

    private sealed record Scope(string Schema, string ClusterId, ulong Generation, ulong Epoch, string Leader,
        string Follower, Guid OperationId, ulong ExpectedRevision, string Nonce);

    private sealed record Request(Scope Scope, string Actor, string Reason, byte[]? Configuration, ulong? RollbackRevision);
    private sealed record Reply(Scope Scope, string Status, ProductConfiguration? Configuration, bool Applied);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static async Task<ConfigurationMutationResult?> ForwardAsync(HaRoleState follower,
        RemoteRoleEvidenceClient peer, Guid operationId, ulong expected, string actor, string reason,
        byte[]? configuration, ulong? rollbackRevision, CancellationToken stop)
    {
        if (follower.Role != HaExclusiveRole.Configuration || follower.Holder != follower.PeerNode ||
            follower.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released))
            throw new ConfigurationAuthorityUnavailableException("A known remote configuration holder is required.");
        var scope = new Scope(Schema, follower.ClusterId, follower.Generation, follower.Epoch,
            follower.PeerNode, follower.LocalNode, operationId, expected,
            Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
        var request = new Request(scope, actor, reason, configuration, rollbackRevision);
        Validate(request);

        Reply? reply;
        try
        {
            byte[]? frame = await peer.QueryConfigurationMutationAsync(JsonSerializer.SerializeToUtf8Bytes(request, Json),
                stop).ConfigureAwait(false);
            reply = frame is null ? null : JsonSerializer.Deserialize<Reply>(frame, Json);
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { return null; }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or
            CryptographicException or InvalidDataException or JsonException) { return null; }

        if (reply?.Scope != scope) return null;
        if (reply is { Configuration: null, Applied: false })
        {
            if (reply.Status == Conflict) throw new InvalidOperationException("The leader refused the configuration revision or operation.");
            if (reply.Status == Invalid) throw new InvalidDataException("The leader refused the configuration mutation.");
        }
        if (reply is not { Status: Committed, Configuration: { } committed } ||
            expected == ulong.MaxValue || committed.Revision != expected + 1) return null;
        try { ProductConfiguration.Validate(committed); }
        catch (InvalidDataException) { return null; }
        return new ConfigurationMutationResult(committed, reply.Applied);
    }

    internal static byte[]? Apply(byte[] frame, ConfigurationStore store, HaRoleLease? leader, CancellationToken stop)
    {
        if (leader is not { IsLive: true, State: { Role: HaExclusiveRole.Configuration,
                Phase: HaLocalRolePhase.Held } state } || state.Holder != state.LocalNode) return null;
        Request? request;
        try { request = JsonSerializer.Deserialize<Request>(frame, Json); }
        catch (JsonException) { return null; }
        if (request?.Scope is not { } scope || scope.Schema != Schema || scope.ClusterId != state.ClusterId ||
            scope.Generation != state.Generation || scope.Epoch != state.Epoch || scope.Leader != state.LocalNode ||
            scope.Follower != state.PeerNode || scope.OperationId == Guid.Empty ||
            scope.Nonce is not { Length: 64 } || !scope.Nonce.All(char.IsAsciiHexDigitLower)) return null;

        Reply reply;
        try
        {
            Validate(request);
            var next = request.Configuration is null ? null : ConfigurationStore.Parse(request.Configuration);
            stop.ThrowIfCancellationRequested();
            var result = store.CommitHaMutation(leader, scope.OperationId, scope.ExpectedRevision, request.Actor,
                request.Reason, next, request.RollbackRevision);
            reply = new(scope, Committed, result.Configuration, result.Applied);
        }
        catch (Exception error) when (error is ConfigurationAuthorityUnavailableException or UnauthorizedAccessException or
            IOException or System.Security.SecurityException) { return null; }
        catch (InvalidOperationException) { reply = new(scope, Conflict, null, false); }
        catch (Exception error) when (error is InvalidDataException or JsonException or ArgumentException or OverflowException)
        { reply = new(scope, Invalid, null, false); }
        return JsonSerializer.SerializeToUtf8Bytes(reply, Json);
    }

    private static void Validate(Request request)
    {
        if (request.Scope.OperationId == Guid.Empty || request.Scope.ExpectedRevision == ulong.MaxValue ||
            (request.Configuration is null) == (request.RollbackRevision is null) ||
            request.Configuration is { Length: < 1 or > MaxConfigurationBytes } ||
            string.IsNullOrWhiteSpace(request.Actor) || request.Actor.Length > 256 || request.Actor.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > 1024 || request.Reason.Any(char.IsControl))
            throw new InvalidDataException("Invalid configuration mutation.");
    }
}
