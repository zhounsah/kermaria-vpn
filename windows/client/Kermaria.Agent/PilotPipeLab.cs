using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kermaria.Agent;

internal static class PilotPipeLab
{
    private const string Name = "KermariaVpnLabPilotV1";
    private const int MaxLine = 8192;
    private const int MaxResponseLine = 32768;
    private const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    private static NamedPipeServerStream Create(IReadOnlyList<PilotProfile> profiles)
    {
        var security = new PipeSecurity(); security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        foreach (string sid in profiles.SelectMany(p => p.AuthorizedSids).Distinct(StringComparer.Ordinal))
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid), ClientRights, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, security);
    }
    private static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        var bytes = new byte[MaxLine + 1]; var count = 0;
        while (count <= MaxLine)
        {
            int n = await stream.ReadAsync(bytes.AsMemory(count, 1), token).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException();
            if (bytes[count] == 10) return Utf8.GetString(bytes, 0, count);
            count++;
        }
        throw new InvalidDataException("Ligne trop longue");
    }
    internal static async Task WriteLine(Stream stream, string text, CancellationToken token)
    {
        byte[] bytes = Utf8.GetBytes(text + "\n");
        if (bytes.Length - 1 >= MaxResponseLine) throw new InvalidDataException("Réponse trop longue");
        await stream.WriteAsync(bytes, token).ConfigureAwait(false);
    }
    internal static PilotRequest Parse(string line, string challenge)
    {
        using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 4 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        if (json.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Requête invalide");
        string[] fields = ["version", "challenge", "requestId", "operation", "profileId", "commandId", "sessionId"];
        if (json.RootElement.EnumerateObject().Count() != fields.Length || fields.Any(f => !json.RootElement.TryGetProperty(f, out _)))
            throw new InvalidDataException("Champs invalides");
        var r = json.Deserialize<PilotRequest>() ?? throw new InvalidDataException("Requête absente");
        if (r.version != 1 || r.challenge != challenge || r.requestId == Guid.Empty || r.operation is null ||
            (r.profileId is { Length: > 64 }) || r.commandId == Guid.Empty || r.sessionId == Guid.Empty ||
            !(r.operation switch {
                "list" or "status" => r.profileId is null && r.commandId is null && r.sessionId is null,
                "connect" => !string.IsNullOrEmpty(r.profileId) && r.commandId is not null && r.sessionId is null,
                "disconnect" => !string.IsNullOrEmpty(r.profileId) && r.commandId is not null && r.sessionId is not null,
                _ => false
            })) throw new InvalidDataException("Requête non conforme");
        return r;
    }
    internal static async Task RunAsync(IReadOnlyList<PilotProfile> profiles, PilotControllerLab controller, Action<string> audit, CancellationToken stop, Action? refresh = null)
    {
        while (!stop.IsCancellationRequested)
        {
            refresh?.Invoke();
            await using var pipe = Create(refresh is null ? profiles : controller.ProfilesSnapshot());
            using var poll = CancellationTokenSource.CreateLinkedTokenSource(stop);
            if (refresh is not null) poll.CancelAfter(TimeSpan.FromSeconds(1));
            try { await pipe.WaitForConnectionAsync(poll.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!stop.IsCancellationRequested) { continue; }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(5));
            string? sid = null;
            try
            {
                bool interactive = false;
                pipe.RunAsClient(() => {
                    using var identity = WindowsIdentity.GetCurrent(true);
                    if (identity?.User is null) return;
                    sid = identity.User.Value;
                    interactive = new WindowsPrincipal(identity).IsInRole(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null));
                });
                if (!interactive || sid is null) { audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, sid, operation = "handshake", decision = "denied", code = "identity" })); continue; }
                var challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                await WriteLine(pipe, challenge, deadline.Token).ConfigureAwait(false);
                var request = Parse(await ReadLine(pipe, deadline.Token).ConfigureAwait(false), challenge);
                var response = controller.Handle(sid, request);
                await WriteLine(pipe, JsonSerializer.Serialize(response), deadline.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or OperationCanceledException or JsonException or UnauthorizedAccessException or DecoderFallbackException or ArgumentException)
            { if (!stop.IsCancellationRequested) audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, sid, operation = "handshake", decision = "denied", code = "invalid_request" })); }
        }
    }
}
