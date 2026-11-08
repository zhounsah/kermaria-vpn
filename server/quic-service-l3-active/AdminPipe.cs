using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kermaria.QuicActive;

internal static class AdminPipe
{
    internal static async Task RunAsync(Func<bool> running, Action stop, string auditPath, CancellationToken cancellation)
    {
        var seen = new HashSet<Guid>();
        int stopIssued = 0;
        while (!cancellation.IsCancellationRequested)
        {
            string actor = "unknown", command = "unknown", request = "", decision = "error";
            try
            {
                var security = new PipeSecurity();
                security.SetAccessRuleProtection(true, false);
                security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
                security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));
                await using var pipe = NamedPipeServerStreamAcl.Create("KermariaVpnQuicL3Active.Admin", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 256, 256, security);
                await pipe.WaitForConnectionAsync(cancellation);
                bool authorized = false;
                pipe.RunAsClient(() => { using var id = WindowsIdentity.GetCurrent(true); actor = id?.User?.Value ?? "unknown"; authorized = id is not null && new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator) && !new WindowsPrincipal(id).IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)); });
                if (!authorized) { decision = "denied"; Audit(auditPath, actor, command, request, decision); continue; }
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                await Send(pipe, nonce, timeout.Token);
                string line = await ReadBounded(pipe, timeout.Token);
                string[] parts = line.Split(' ');
                if (parts.Length == 3) { command = parts[0]; request = parts[2]; }
                if (parts.Length != 3 || parts[1] != nonce || !Guid.TryParseExact(request, "D", out var id)) decision = "invalid";
                else if (command == "STATUS") decision = running() ? "running" : "stopped";
                else if (command != "STOP") decision = "invalid";
                else if (seen.Contains(id)) decision = "duplicate";
                else if (seen.Count >= 1024) decision = "replay_capacity";
                else if (Interlocked.CompareExchange(ref stopIssued, 1, 0) != 0) decision = "already_stopping";
                else { seen.Add(id); decision = "stopping"; }
                Audit(auditPath, actor, command, request, decision);
                await Send(pipe, decision, timeout.Token);
                if (decision == "stopping") stop();
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException or InvalidDataException)
            { Audit(auditPath, actor, command, request, "error"); }
        }
    }
    private static readonly object AuditLock = new();
    internal static void Audit(string path, string actor, string command, string request, string decision)
    {
        Protection.File(path, true);
        byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow, actor, command, request, decision }) + "\n");
        lock (AuditLock)
        {
            using var file = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
            file.Write(bytes); file.Flush(true);
        }
    }
    private static async Task Send(Stream pipe, string value, CancellationToken token) { byte[] bytes = Encoding.ASCII.GetBytes(value + "\n"); await pipe.WriteAsync(bytes, token); await pipe.FlushAsync(token); }
    private static async Task<string> ReadBounded(Stream pipe, CancellationToken token)
    {
        byte[] one = new byte[1]; var buffer = new List<byte>();
        while (buffer.Count < 256) { if (await pipe.ReadAsync(one, token) != 1) throw new InvalidDataException(); if (one[0] == 10) return Encoding.ASCII.GetString(buffer.ToArray()); if (one[0] < 32 || one[0] > 126) throw new InvalidDataException(); buffer.Add(one[0]); }
        throw new InvalidDataException();
    }
}
