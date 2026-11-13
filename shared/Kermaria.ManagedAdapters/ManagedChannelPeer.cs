using System.Net.WebSockets;

namespace Kermaria.ManagedAdapters;

public sealed class ManagedChannelPeer
{
    private readonly WebSocket socket;
    private readonly MachineScope scope;
    private readonly SemaphoreSlim exchange = new(1, 1);

    public ManagedChannelPeer(WebSocket socket, MachineScope scope)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ManagedValidation.Validate(new Enrollment(ManagedValidation.Version, scope, 1, EnrollmentStatus.Enrolled), scope);
        if (socket.State != WebSocketState.Open || socket.SubProtocol != ManagementChannel.Subprotocol)
            throw new InvalidOperationException("Canal de gestion indisponible.");
        this.socket = socket;
        this.scope = scope;
    }

    public Task<ConfigurationReceipt> SendConfigurationAsync(DesiredConfiguration configuration, CancellationToken stop)
    {
        _ = ManagedJson.WriteConfiguration(configuration, scope);
        return ExchangeAsync(new(ManagedValidation.Version, ManagementRequestKind.Configuration, configuration, null), reply =>
        {
            if (reply.Configuration is not { } receipt || receipt.Scope != scope || receipt.Revision != configuration.Revision)
                throw new InvalidDataException("Réception de configuration liée à un autre poste ou à une autre révision.");
            return receipt;
        }, stop);
    }

    public Task<OperationResult> SendOperationAsync(ManagedOperation operation, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(operation);
        if (operation.Scope != scope || operation.Version != ManagedValidation.Version)
            throw new InvalidDataException("Périmètre de l’ordre invalide.");

        return ExchangeAsync(new(ManagedValidation.Version, ManagementRequestKind.Operation, null, operation), reply =>
        {
            var result = reply.Result ?? throw new InvalidDataException("Résultat d’ordre manquant.");
            ManagedValidation.Validate(result, operation);
            return result;
        }, stop);
    }

    public Task<OverrideMaterialReceipt> SendOverrideMaterialAsync(OverrideMaterial material,
        DesiredConfiguration desired, CancellationToken stop)
    {
        ManagedValidation.Validate(desired, scope);
        ManagedValidation.Validate(material, desired);
        return ExchangeAsync(new(ManagedValidation.Version, ManagementRequestKind.OverrideMaterial, null, null, material),
            reply =>
            {
                var receipt = reply.OverrideReceipt;
                if (receipt is null || receipt.Scope != scope || receipt.ConfigurationRevision != material.ConfigurationRevision ||
                    receipt.PasswordRevision != material.Password.Revision || receipt.RecoveryRevision != material.Recovery?.Revision)
                    throw new InvalidDataException("Réception de vérificateurs incohérente.");
                return receipt;
            }, stop);
    }

    public Task<ObservedState> ReadObservationAsync(CancellationToken stop) =>
        ExchangeAsync(new(ManagedValidation.Version, ManagementRequestKind.Observe, null, null), reply =>
        {
            var observation = reply.Observation ?? throw new InvalidDataException("Observation machine manquante.");
            ManagedValidation.Validate(observation, scope);
            return observation;
        }, stop);

    public Task PingAsync(CancellationToken stop) =>
        ExchangeAsync(new(ManagedValidation.Version, ManagementRequestKind.Ping, null, null),
            reply => reply.Kind == ManagementReplyKind.Pong
                ? true : throw new InvalidDataException("Réponse de maintien du canal invalide."), stop);

    private async Task<T> ExchangeAsync<T>(ManagementRequest request, Func<ManagementReply, T> validate, CancellationToken stop)
    {
        await exchange.WaitAsync(stop);
        try
        {
            await ManagementChannel.SendRequestAsync(socket, request, stop);
            var reply = await ManagementChannel.ReceiveReplyAsync(socket, stop)
                ?? throw new EndOfStreamException("Canal fermé avant la réponse.");
            return validate(reply);
        }
        catch
        {
            socket.Abort();
            throw;
        }
        finally
        {
            exchange.Release();
        }
    }
}
