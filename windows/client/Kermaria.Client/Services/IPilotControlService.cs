namespace Kermaria.Client.Services;

/// <summary>Accès au contrat IPC ; l'implémentation réelle conserve la vérification SCM.</summary>
public interface IPilotControlService
{
    Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null);
}

public sealed class PilotControlService : IPilotControlService
{
    public Task<PilotReply> SendAsync(string operation, string? profileId = null, Guid? commandId = null, Guid? sessionId = null) =>
        PilotControlClient.SendAsync(operation, profileId, commandId, sessionId);
}
