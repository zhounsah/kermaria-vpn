using System.Net.WebSockets;

namespace Kermaria.ManagedAdapters;

public interface IManagedOperationExecutor
{
    Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop);
    Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop);
}

// A service supplies an already authenticated socket and its native executor.
public sealed class ManagedChannelWorker(ManagedMachineJournal journal, IManagedOperationExecutor executor, TimeProvider clock)
{
    public Task RunAsync(WebSocket socket, CancellationToken stop) =>
        journal.RunChannelAsync(() => ProcessAsync(socket, stop));

    private async Task ProcessAsync(WebSocket socket, CancellationToken stop)
    {
        if (socket.State != WebSocketState.Open || socket.SubProtocol != ManagementChannel.Subprotocol)
            throw new InvalidOperationException("Canal de gestion indisponible.");

        while (await ManagementChannel.ReceiveRequestAsync(socket, stop) is { } request)
        {
            var reply = request.Kind switch
            {
                ManagementRequestKind.Configuration => ReceiveConfiguration(request.Configuration!),
                ManagementRequestKind.Operation => await ReceiveOperationAsync(request.Operation!, stop),
                ManagementRequestKind.Ping => new(ManagedValidation.Version, ManagementReplyKind.Pong, null, null),
                _ => throw new InvalidDataException("Type de commande administrée inconnu.")
            };
            await ManagementChannel.SendReplyAsync(socket, reply, stop);
        }

        if (socket.State == WebSocketState.CloseReceived)
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, string.Empty, stop);
    }

    private ManagementReply ReceiveConfiguration(DesiredConfiguration configuration)
    {
        var decision = journal.AcceptConfiguration(configuration);
        var receipt = new ConfigurationReceipt(configuration.Scope, configuration.Revision, decision);
        return new(ManagedValidation.Version, ManagementReplyKind.ConfigurationReceipt, receipt, null);
    }

    private async Task<ManagementReply> ReceiveOperationAsync(ManagedOperation operation, CancellationToken stop)
    {
        var reservation = journal.Begin(operation, clock.GetUtcNow(), recordExpired: true);
        var result = reservation.Result;
        if (result.Status == OperationStatus.Pending)
        {
            var entry = journal.Read().Operations.Single(item => item.Operation.Id == operation.Id);
            var completion = reservation.MayStart
                ? await executor.ExecuteAsync(entry, stop)
                : await executor.RecoverAsync(entry, stop);
            if (completion is not null)
            {
                ManagedValidation.Validate(completion, operation);
                result = journal.Complete(completion);
            }
        }

        return new(ManagedValidation.Version, ManagementReplyKind.OperationResult, null, result);
    }
}
