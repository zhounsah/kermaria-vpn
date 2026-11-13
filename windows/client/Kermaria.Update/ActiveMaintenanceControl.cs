using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace Kermaria.Update;

internal sealed record ActiveMaintenanceReply(int Version, string Mode, string State, string Result);
internal static class ActiveMaintenanceControl
{
    private const string PipeName = "KermariaVpnL3ActiveControlV1";
    internal static string BuildRequest(string challenge, string operation)
    {
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit) || operation is not ("MaintenanceEnter" or "MaintenanceStatus" or "MaintenanceExit")) throw new InvalidDataException("Requête de maintenance invalide");
        return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation });
    }
    private static ActiveMaintenanceReply ParseChecked(string json)
    {
        var r = JsonSerializer.Deserialize<ActiveMaintenanceReply>(json) ?? throw new InvalidDataException("Réponse absente");
        if (r.Version != 1 || r.Mode != "ACTIVE_CANDIDATE" || r.State is not ("Idle" or "Connecting" or "Connected" or "Disconnecting" or "Faulted")) throw new InvalidDataException("Maintenance non confirmée");
        return r;
    }
    internal static ActiveMaintenanceReply Parse(string json, bool expectedBlocked)
    {
        var r = ParseChecked(json);
        if (r.Result != (expectedBlocked ? "maintenance" : "accepted")) throw new InvalidDataException("Maintenance non confirmée");
        return r;
    }
    internal static ActiveMaintenanceReply ParseResumableStatus(string json)
    {
        var r = ParseChecked(json);
        if (r.Result is not ("maintenance" or "accepted")) throw new InvalidDataException("Maintenance non confirmée");
        return r;
    }
    internal static async Task<ActiveMaintenanceReply> SendAsync(string operation, CancellationToken stop, bool allowUnblockedStatus = false)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(5));
        await using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(deadline.Token).ConfigureAwait(false);
        // Verify the SCM-owned process identity before trusting or sending a privileged request.
        ActiveMaintenancePipeIdentity.RequireLocalSystem(pipe);
        var challenge = await ReadLine(pipe, deadline.Token).ConfigureAwait(false);
        byte[] request = Encoding.UTF8.GetBytes(BuildRequest(challenge, operation) + "\n");
        await pipe.WriteAsync(request, deadline.Token).ConfigureAwait(false);
        string response = await ReadLine(pipe, deadline.Token).ConfigureAwait(false);
        if (allowUnblockedStatus && operation == "MaintenanceStatus")
        {
            return ParseResumableStatus(response);
        }
        return Parse(response, operation != "MaintenanceExit");
    }
    internal static async Task DrainAsync(CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(30));
        var state = await SendAsync("MaintenanceEnter", deadline.Token).ConfigureAwait(false);
        while (state.State != "Idle")
        { if (state.State == "Faulted") throw new InvalidDataException("Fermeture de session non confirmée"); await Task.Delay(250, deadline.Token).ConfigureAwait(false); state = await SendAsync("MaintenanceStatus", deadline.Token).ConfigureAwait(false); }
    }
    private static async Task<string> ReadLine(Stream stream, CancellationToken stop)
    {
        byte[] bytes = new byte[2049];
        for (int i = 0; i < bytes.Length; i++) { if (await stream.ReadAsync(bytes.AsMemory(i, 1), stop).ConfigureAwait(false) != 1) throw new EndOfStreamException(); if (bytes[i] == 10) return new UTF8Encoding(false, true).GetString(bytes, 0, i); }
        throw new InvalidDataException("Réponse trop longue");
    }
}
