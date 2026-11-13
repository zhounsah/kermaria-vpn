using System.IO;
using System.Text;
using System.Text.Json;

namespace Kermaria.Client;

// Entry point for a separate console host running as an authorized interactive user.
// The host supplies `return await PilotNonInteractive.RunAsync(args, Console.Out);`.
public static class PilotNonInteractive
{
    public static async Task<int> RunAsync(string[] args, TextWriter output)
    {
        if (args.Length == 0) return 2;
        var operation = args[0]; string? profile = null; Guid? command = null, session = null;
        if (operation is "list" or "status") { if (args.Length != 1) return 2; }
        else if (operation == "connect")
        {
            if (args.Length != 3 || !Guid.TryParse(args[2], out var c) || c == Guid.Empty) return 2;
            profile = args[1]; command = c;
        }
        else if (operation == "disconnect")
        {
            if (args.Length != 4 || !Guid.TryParse(args[2], out var s) || s == Guid.Empty || !Guid.TryParse(args[3], out var c) || c == Guid.Empty) return 2;
            profile = args[1]; session = s; command = c;
        }
        else return 2;
        try
        {
            var reply = await PilotControlClient.SendAsync(operation, profile, command, session);
            await output.WriteLineAsync(JsonSerializer.Serialize(reply, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
            return reply.Result == "accepted" ? 0 : 3;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or TimeoutException or OperationCanceledException or JsonException or FormatException or DecoderFallbackException or ArgumentException)
        {
            await output.WriteLineAsync("{\"state\":\"Unavailable\",\"result\":\"error\"}");
            return 4;
        }
    }
}
