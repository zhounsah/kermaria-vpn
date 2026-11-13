using System.Buffers;
using System.Net.WebSockets;
using System.Text.Json;

namespace Kermaria.ManagedAdapters;

public enum ManagementRequestKind { Configuration = 1, Operation, Ping, Observe, OverrideMaterial }
public enum ManagementReplyKind { ConfigurationReceipt = 1, OperationResult, Pong, Observation, OverrideReceipt }

public sealed record ManagementRequest(int Version, ManagementRequestKind Kind,
    DesiredConfiguration? Configuration, ManagedOperation? Operation, OverrideMaterial? Material = null);
public sealed record ConfigurationReceipt(MachineScope Scope, long Revision, RevisionDecision Decision);
public sealed record ManagementReply(int Version, ManagementReplyKind Kind,
    ConfigurationReceipt? Configuration, OperationResult? Result, ObservedState? Observation = null, OverrideMaterialReceipt? OverrideReceipt = null);

public static class ManagementChannel
{
    public const string Path = "/machine/v1/managed-adapters/channel";
    public const string Subprotocol = "kermaria-managed-adapters-v1";
    private const int MaxFrameBytes = ManagedJson.MaxDocumentBytes + 4096;

    public static async Task SendRequestAsync(WebSocket socket, ManagementRequest request, CancellationToken stop)
    {
        Validate(request);
        await SendAsync(socket, request, stop);
    }

    public static async Task<ManagementRequest?> ReceiveRequestAsync(WebSocket socket, CancellationToken stop)
    {
        var request = await ReceiveAsync<ManagementRequest>(socket, stop);
        if (request is not null)
            Validate(request);
        return request;
    }

    public static async Task SendReplyAsync(WebSocket socket, ManagementReply reply, CancellationToken stop)
    {
        Validate(reply);
        await SendAsync(socket, reply, stop);
    }

    public static async Task<ManagementReply?> ReceiveReplyAsync(WebSocket socket, CancellationToken stop)
    {
        var reply = await ReceiveAsync<ManagementReply>(socket, stop);
        if (reply is not null)
            Validate(reply);
        return reply;
    }

    private static void Validate(ManagementRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var valid = request.Kind switch
        {
            ManagementRequestKind.Configuration => request.Configuration is not null && request.Operation is null && request.Material is null,
            ManagementRequestKind.Operation => request.Configuration is null && request.Operation is not null && request.Material is null,
            ManagementRequestKind.Ping or ManagementRequestKind.Observe => request.Configuration is null && request.Operation is null && request.Material is null,
            ManagementRequestKind.OverrideMaterial => request.Configuration is null && request.Operation is null && request.Material is not null,
            _ => false
        };
        if (request.Version != ManagedValidation.Version || !valid)
            throw new InvalidDataException("Trame de commande administrée invalide.");
    }

    private static void Validate(ManagementReply reply)
    {
        ArgumentNullException.ThrowIfNull(reply);
        var valid = reply.Kind switch
        {
            ManagementReplyKind.ConfigurationReceipt => reply.Configuration is { Revision: > 0 } receipt &&
                Enum.IsDefined(receipt.Decision) && reply.Result is null && reply.Observation is null && reply.OverrideReceipt is null,
            ManagementReplyKind.OperationResult => reply.Configuration is null && reply.Result is not null && reply.Observation is null && reply.OverrideReceipt is null,
            ManagementReplyKind.Pong => reply.Configuration is null && reply.Result is null && reply.Observation is null && reply.OverrideReceipt is null,
            ManagementReplyKind.Observation => reply.Configuration is null && reply.Result is null && reply.Observation is not null && reply.OverrideReceipt is null,
            ManagementReplyKind.OverrideReceipt => reply.Configuration is null && reply.Result is null && reply.Observation is null && reply.OverrideReceipt is not null,
            _ => false
        };
        if (reply.Version != ManagedValidation.Version || !valid)
            throw new InvalidDataException("Trame de réponse administrée invalide.");
    }

    private static Task SendAsync<T>(WebSocket socket, T payload, CancellationToken stop)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(payload, ManagedJson.Options);
        if (data.Length > MaxFrameBytes)
            throw new InvalidDataException("Trame de gestion trop volumineuse.");
        return socket.SendAsync(new ArraySegment<byte>(data), WebSocketMessageType.Text, true, stop);
    }

    private static async Task<T?> ReceiveAsync<T>(WebSocket socket, CancellationToken stop) where T : class
    {
        var received = new ArrayBufferWriter<byte>();
        while (true)
        {
            int available = Math.Min(8192, MaxFrameBytes + 1 - received.WrittenCount);
            var result = await socket.ReceiveAsync(received.GetMemory(available)[..available], stop);
            if (result.MessageType == WebSocketMessageType.Close && received.WrittenCount == 0)
                return null;
            if (result.MessageType != WebSocketMessageType.Text || received.WrittenCount + result.Count > MaxFrameBytes)
                throw new InvalidDataException("Trame de gestion non textuelle, interrompue ou trop volumineuse.");
            received.Advance(result.Count);
            if (result.EndOfMessage)
                return JsonSerializer.Deserialize<T>(received.WrittenSpan, ManagedJson.Options)
                    ?? throw new InvalidDataException("Trame de gestion vide.");
        }
    }
}
