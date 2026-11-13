using System.Net.WebSockets;

namespace Kermaria.ManagedAdapters;

public interface IManagedOperationExecutor
{
    Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop);
    Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop);
}

// A service supplies an already authenticated socket and its native executor.
public sealed class ManagedChannelWorker(ManagedMachineJournal journal, IManagedOperationExecutor executor, TimeProvider clock,
    Func<MachineJournalState, CancellationToken, Task<ObservedState>>? observe = null, Action<OverrideMaterial>? storeOverrideMaterial = null, Action? onNewConfiguration = null)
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
                ManagementRequestKind.Observe => await ObserveAsync(stop),
                ManagementRequestKind.OverrideMaterial => ReceiveOverrideMaterial(request.Material!),
                ManagementRequestKind.Ping => new(ManagedValidation.Version, ManagementReplyKind.Pong, null, null),
                _ => throw new InvalidDataException("Type de commande administrée inconnu.")
            };
            await ManagementChannel.SendReplyAsync(socket, reply, stop);
        }

        if (socket.State == WebSocketState.CloseReceived)
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, string.Empty, stop);
    }

    private async Task<ManagementReply> ObserveAsync(CancellationToken stop)
    {
        var observation = await ReadObservationAsync(journal.Read(), stop);
        return new(ManagedValidation.Version, ManagementReplyKind.Observation, null, null, observation);
    }

    public async Task<ObservedState> ReadObservationAsync(MachineJournalState state, CancellationToken stop)
    {
        var desired = state.Desired ?? throw new InvalidOperationException("Configuration centrale manquante.");
        ObservedState observation;
        if (observe is null)
        {
            var result = state.Operations.LastOrDefault(entry => entry.Operation.Kind == OperationKind.ApplyConfiguration &&
                entry.Operation.ConfigurationRevision == desired.Revision)?.Result;
            var status = result?.Status == OperationStatus.Failed ? ApplicationStatus.Failed : ApplicationStatus.Pending;
            observation = new(ManagedValidation.Version, state.Scope, desired.Revision, state.Applied?.Revision,
                status, clock.GetUtcNow(),
                [.. desired.Adapters.Select(adapter => new AdapterObservation(adapter.Id, adapter.Generation,
                    AdapterStatus.Unavailable, null, null, []))], result?.ErrorCode);
        }
        else
        {
            observation = await observe(state, stop);
        }
        observation = observation with { SelectedTrafficModes = state.UserTrafficModes, SelectedAdapters = state.SelectedAdapters };
        ManagedValidation.Validate(observation, state.Scope);
        if (observation.DesiredRevision != desired.Revision)
            throw new InvalidDataException("Observation liée à une autre révision.");
        return observation;
    }

    private ManagementReply ReceiveOverrideMaterial(OverrideMaterial material)
    {
        var configuration = journal.Read().Desired ?? throw new InvalidDataException("Configuration centrale manquante.");
        ManagedValidation.Validate(material, configuration);
        if (storeOverrideMaterial is null)
            throw new InvalidOperationException("Stockage des vérificateurs indisponible.");
        storeOverrideMaterial(material);
        var receipt = new OverrideMaterialReceipt(material.Scope, material.ConfigurationRevision,
            material.Password.Revision, material.Recovery?.Revision);
        return new(ManagedValidation.Version, ManagementReplyKind.OverrideReceipt, null, null, OverrideReceipt: receipt);
    }

    private ManagementReply ReceiveConfiguration(DesiredConfiguration configuration)
    {
        var decision = journal.AcceptConfiguration(configuration);
        if (decision == RevisionDecision.NewRevision)
            onNewConfiguration?.Invoke();
        var receipt = new ConfigurationReceipt(configuration.Scope, configuration.Revision, decision);
        return new(ManagedValidation.Version, ManagementReplyKind.ConfigurationReceipt, receipt, null);
    }

    private async Task<ManagementReply> ReceiveOperationAsync(ManagedOperation operation, CancellationToken stop)
    {
        var reservation = journal.Begin(operation, clock.GetUtcNow(), recordExpired: true, acceptStaleAssignment: true);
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
