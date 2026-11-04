using System.Security.Principal;
using System.Text.Json;
using Kermaria.Client;

// Interactive LAB_ONLY witness. It uses the exact WPF IPC client implementation.
if (args.Length is < 1 or > 3 || args[0] is not ("list" or "status" or "connect" or "disconnect") ||
    (args[0] is "list" or "status" && args.Length != 1) ||
    (args[0] == "connect" && args.Length != 2) || (args[0] == "disconnect" && args.Length != 3))
    throw new ArgumentException("Usage: list | status | connect <profile-id> | disconnect <profile-id> <session-id>");

using var identity = WindowsIdentity.GetCurrent();
var interactive = new WindowsPrincipal(identity).IsInRole(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null));
var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KermariaVPN", "MVP-20261104-1615");
Directory.CreateDirectory(folder);
var output = Path.Combine(folder, $"pilot-{args[0]}.json");
object witness;
int code;
try
{
    Guid? session = args[0] == "disconnect" ? Guid.Parse(args[2]) : null;
    var reply = await PilotControlClient.SendAsync(args[0], args.Length > 1 ? args[1] : null,
        args[0] is "connect" or "disconnect" ? Guid.NewGuid() : null, session);
    witness = new { utc = DateTimeOffset.UtcNow, computer = Environment.MachineName, user = identity.Name,
        sid = identity.User?.Value, interactive, operation = args[0], reply };
    code = reply.Result == "accepted" ? 0 : 1;
}
catch (Exception error)
{
    witness = new { utc = DateTimeOffset.UtcNow, computer = Environment.MachineName, user = identity.Name,
        sid = identity.User?.Value, interactive, operation = args[0], error = error.GetType().Name,
        message = error.Message };
    code = 2;
}
var json = JsonSerializer.Serialize(witness, new JsonSerializerOptions { WriteIndented = true });
File.WriteAllText(output, json);
Console.WriteLine(json);
return code;
