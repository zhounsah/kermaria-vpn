using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kermaria.Agent;

internal enum L3ControlState { Idle, Connecting, Connected, Disconnecting, Faulted }
internal sealed class L3ControllerLab
{
    private readonly object gate = new();
    private readonly Func<Action<bool>, CancellationToken, Task> run;
    private readonly Action<string> audit;
    private CancellationTokenSource? cancellation;
    private Task? worker;
    private L3ControlState state = L3ControlState.Idle;
    private DateTimeOffset? connectedAt;
    internal (L3ControlState State, DateTimeOffset? ConnectedAt) Snapshot
    { get { lock (gate) return (state, state == L3ControlState.Connected ? connectedAt : null); } }
    private bool closing;
    internal L3ControllerLab(Func<Action<bool>, CancellationToken, Task> run, Action<string> audit) { this.run = run; this.audit = audit; }
    internal L3ControlState Status { get { lock (gate) return state; } }
    internal L3ControlState Execute(string operation, bool authorized)
    {
        if (!authorized) throw new UnauthorizedAccessException();
        lock (gate)
        {
            if (closing) throw new InvalidOperationException("Service en arrêt");
            switch (operation)
            {
                case "Status": break;
                case "Connect":
                    if (worker is not null) throw new InvalidOperationException("Session déjà active ou en drainage");
                    cancellation = new CancellationTokenSource();
                    var cts = cancellation;
                    state = L3ControlState.Connecting;
                    worker = Task.Run(async () => {
                        bool failed = false;
                        try { await run(ready => UpdateReady(cts, ready), cts.Token).ConfigureAwait(false); failed = !cts.IsCancellationRequested; }
                        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
                        catch (Exception error)
                        {
                            failed = true;
                            string detail = error is System.ComponentModel.Win32Exception win32
                                ? $"{error.GetType().Name}:win32={win32.NativeErrorCode}"
                                : $"{error.GetType().Name}:hresult=0x{error.HResult:X8}";
                            // Le message est consigné quel que soit le type : sans lui, un
                            // échec de transport ne nomme pas sa cause et la session se
                            // présente seulement comme « Faulted ».
                            detail += ":" + new string(error.Message.Where(c => !char.IsControl(c)).Take(160).ToArray());
                            audit("session_error:" + detail);
                        }
                        finally
                        {
                            lock (gate)
                            {
                                if (ReferenceEquals(cancellation, cts))
                                {
                                    state = failed ? L3ControlState.Faulted : L3ControlState.Idle;
                                    cancellation = null; worker = null;
                                }
                            }
                            cts.Dispose();
                            audit(failed ? "session_failed" : "session_stopped");
                        }
                    });
                    break;
                case "Disconnect":
                    if (worker is not null) { state = L3ControlState.Disconnecting; cancellation!.Cancel(); }
                    else state = L3ControlState.Idle;
                    break;
                default: throw new InvalidDataException("Commande inconnue");
            }
            return state;
        }
    }
    private void UpdateReady(CancellationTokenSource cts, bool ready)
    {
        lock (gate)
        {
            if (!ReferenceEquals(cancellation, cts)) return;
            if (!ready) { if (state == L3ControlState.Connected) { state = L3ControlState.Disconnecting; connectedAt = null; } }
            else if (!cts.IsCancellationRequested && state == L3ControlState.Connecting) { connectedAt = DateTimeOffset.UtcNow; state = L3ControlState.Connected; }
        }
    }
    internal async Task StopAsync()
    {
        Task? pending;
        lock (gate) { closing = true; pending = worker; if (pending is not null) { state = L3ControlState.Disconnecting; cancellation!.Cancel(); } }
        if (pending is not null) await pending.ConfigureAwait(false);
    }
}

internal sealed record L3ControlRequest(int Version, string Challenge, string Operation);
internal sealed record L3ControlResponse(int Version, string Mode, string State, string Result);

internal static class L3ControlPipeLab
{
    internal const string Name = "KermariaVpnL3LabControlV1";
    private const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal static bool Authorized(bool isSystem, bool isAdmin, bool isNetwork) => !isNetwork && (isSystem || isAdmin);
    private static NamedPipeServerStream Create()
    {
        var acl = new PipeSecurity(); acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), ClientRights, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, acl);
    }
    internal static L3ControlRequest Parse(string line, string challenge)
    {
        using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 3 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        if (json.RootElement.ValueKind != JsonValueKind.Object || json.RootElement.EnumerateObject().Count() != 3 ||
            !json.RootElement.TryGetProperty("Version", out _) || !json.RootElement.TryGetProperty("Challenge", out _) || !json.RootElement.TryGetProperty("Operation", out _))
            throw new InvalidDataException("Requête invalide");
        var request = json.Deserialize<L3ControlRequest>() ?? throw new InvalidDataException("Requête absente");
        if (request.Version != 1 || request.Challenge != challenge || request.Operation is not ("Connect" or "Disconnect" or "Status"))
            throw new InvalidDataException("Requête refusée");
        return request;
    }
    private static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        byte[] bytes = new byte[1025];
        for (int i = 0; i < bytes.Length; i++)
        {
            if (await stream.ReadAsync(bytes.AsMemory(i, 1), token).ConfigureAwait(false) != 1) throw new EndOfStreamException();
            if (bytes[i] == 10) return Utf8.GetString(bytes, 0, i);
        }
        throw new InvalidDataException("Requête trop longue");
    }
    private static Task WriteLine(Stream stream, string text, CancellationToken token) => stream.WriteAsync(Utf8.GetBytes(text + "\n"), token).AsTask();
    internal static async Task RunAsync(Action<string> writeAudit, CancellationToken stop)
    {
        void Audit(string operation, string decision, string? sid = null) => writeAudit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "l3_control", operation, decision, sid }));
        var controller = new L3ControllerLab((ready, token) => L3ServiceLab.RunAsync(L3ServiceLab.Load(), token, ready), result => Audit("session", result));
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await using var pipe = Create();
                await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(5));
                string? sid = null; string operation = "handshake";
                try
                {
                    bool allowed = false;
                    pipe.RunAsClient(() => {
                        using var id = WindowsIdentity.GetCurrent(true);
                        if (id?.User is null) return;
                        sid = id.User.Value;
                        var principal = new WindowsPrincipal(id);
                        allowed = Authorized(id.User.IsWellKnown(WellKnownSidType.LocalSystemSid), principal.IsInRole(WindowsBuiltInRole.Administrator),
                            principal.IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
                    });
                    if (!allowed) { Audit(operation, "denied", sid); continue; }
                    string challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    await WriteLine(pipe, challenge, deadline.Token).ConfigureAwait(false);
                    var request = Parse(await ReadLine(pipe, deadline.Token).ConfigureAwait(false), challenge); operation = request.Operation;
                    L3ControlState state;
                    try { state = controller.Execute(operation, true); }
                    catch (InvalidOperationException) { Audit(operation, "conflict", sid); await WriteLine(pipe, JsonSerializer.Serialize(new L3ControlResponse(1, "LAB_ONLY", controller.Status.ToString(), "conflict")), deadline.Token).ConfigureAwait(false); continue; }
                    Audit(operation, "accepted", sid);
                    await WriteLine(pipe, JsonSerializer.Serialize(new L3ControlResponse(1, "LAB_ONLY", state.ToString(), "accepted")), deadline.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or JsonException or UnauthorizedAccessException or DecoderFallbackException or ArgumentException)
                { if (!stop.IsCancellationRequested) Audit(operation, "denied", sid); }
            }
        }
        finally { await controller.StopAsync().ConfigureAwait(false); }
    }
}
