using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using Kermaria.Client;

public static class PilotUiTests
{
    public static async Task RunAsync()
    {
        await ProviderCatalogTests.RunAsync();
        await PilotViewModelTests.RunAsync();
        await ClientShellIntegrationTests.RunAsync();
        var id = Guid.NewGuid(); var session = Guid.NewGuid();
        string Reply(string state = "Disconnected", object? version = null, string? date = null, string? sessionValue = null, string? profile = null) => JsonSerializer.Serialize(new {
            version = version ?? 1, requestId = id, result = "accepted", state,
            observedAtUtc = date ?? DateTimeOffset.UtcNow.ToString("O"), sessionId = sessionValue, profileId = profile,
            profiles = new[] { new { id = "lab", displayName = "Lab", organization = "Test", hub = "h", port = 443, serverName = "host", mac = "00-11-22-33-44-55", readiness = "ready" } }
        });
        var valid = PilotControlClient.ParseResponse(Reply(), id, true);
        if (valid.Profiles.Length != 1 || valid.State != "Disconnected") throw new Exception("Valid service profile rejected");
        var connected = PilotControlClient.ParseResponse(Reply("Connected", sessionValue: session.ToString(), profile: "lab"), id, false);
        if (connected.SessionId != session || connected.ProfileId != "lab") throw new Exception("Session identity lost");
        void Reject(string json, Guid? request = null) { try { PilotControlClient.ParseResponse(json, request ?? id, true); } catch (Exception e) when (e is InvalidDataException or JsonException) { return; } throw new Exception("Invalid response accepted"); }
        Reject(Reply(), Guid.NewGuid());
        Reject(Reply(version: "1"));
        Reject(Reply(date: DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O")));
        Reject(Reply("Connected"));
        Reject(Reply("Connected", sessionValue: session.ToString()));
        Reject(Reply("Unavailable"));
        Reject(Reply().Replace("\"version\":1", "\"version\":1,\"version\":1"));
        Reject(new string('x', 8192));
        // A local, non-SYSTEM process can own this name but must never be trusted.
        using var fake = new NamedPipeServerStream("KermariaVpnLabPilotV1", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var accept = fake.WaitForConnectionAsync(deadline.Token);
        var send = PilotControlClient.SendAsync("status");
        await accept;
        try { await send; throw new Exception("Non-SYSTEM server accepted"); }
        catch (IOException) { }
    }
}
