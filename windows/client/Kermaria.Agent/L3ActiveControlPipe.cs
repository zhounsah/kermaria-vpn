using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kermaria.Agent;

internal sealed record L3ActiveControlRequest(int Version, string Challenge, string Operation, string? ProfileId = null);
internal sealed record L3ActiveControlResponse(int Version, string Mode, string State, string Result, object? Profiles = null,object? Info=null);

internal static class L3ActiveControlPipe
{
    internal const string Name = "KermariaVpnL3ActiveControlV1";
    private const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal static bool Authorized(bool isSystem, bool isAdmin, bool isNetwork) => !isNetwork && (isSystem || isAdmin);
    private static NamedPipeServerStream Create(string[] allowedUsers)
    {
        var acl = new PipeSecurity(); acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), ClientRights, AccessControlType.Allow));
        foreach(var sid in allowedUsers)acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid),ClientRights,AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, acl);
    }
    internal static L3ActiveControlRequest Parse(string line, string challenge)
    {
        using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 3 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        if (json.RootElement.ValueKind != JsonValueKind.Object || json.RootElement.EnumerateObject().Count() is < 3 or > 4 ||
            !json.RootElement.TryGetProperty("Version", out _) || !json.RootElement.TryGetProperty("Challenge", out _) || !json.RootElement.TryGetProperty("Operation", out _))
            throw new InvalidDataException("Requête invalide");
        var request = json.Deserialize<L3ActiveControlRequest>() ?? throw new InvalidDataException("Requête absente");
        if (request.Version != 1 || request.Challenge != challenge || request.Operation is not ("ListProfiles" or "ClientInfo" or "Connect" or "Disconnect" or "Status" or "MaintenanceEnter" or "MaintenanceStatus" or "MaintenanceExit") || (request.Operation == "Connect" ? !L3ActiveProfiles.ValidId(request.ProfileId) || json.RootElement.EnumerateObject().Count() != 4 : request.ProfileId is not null || json.RootElement.EnumerateObject().Count() != 3))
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
        void Audit(string operation, string decision, string? sid = null) => writeAudit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "ACTIVE_CANDIDATE", event_name = "l3_control", operation, decision, sid }));
        string? selected = null;
        WindowsIdentity? selectedIdentity=null;
        var controller = new L3ControllerLab(async (ready, token) => {
            using var identity=selectedIdentity;selectedIdentity=null;
            await L3ActiveSession.RunAsync(selected ?? throw new InvalidDataException("Profil absent"),ready,token,identity);
        }, result => Audit("session", result));
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var allowedUsers=ClientControlAccess.Load();
                await using var pipe = Create(allowedUsers);
                await pipe.WaitForConnectionAsync(stop).ConfigureAwait(false);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(5));
                string? sid = null; string operation = "handshake";
                try
                {
                    bool allowed = false, system = false;
                    pipe.RunAsClient(() => {
                        using var id = WindowsIdentity.GetCurrent(true);
                        if (id?.User is null) return;
                        sid = id.User.Value;
                        system = id.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
                        var principal = new WindowsPrincipal(id);
                        bool network=principal.IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid,null));
                        allowed = ClientControlAccess.Allows(system,principal.IsInRole(WindowsBuiltInRole.Administrator),network,id.IsAuthenticated,sid,allowedUsers);
                    });
                    if (!allowed) { Audit(operation, "denied", sid); continue; }
                    string challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    await WriteLine(pipe, challenge, deadline.Token).ConfigureAwait(false);
                    var request = Parse(await ReadLine(pipe, deadline.Token).ConfigureAwait(false), challenge); operation = request.Operation;
                    L3ControlState state;
                    if (operation.StartsWith("Maintenance", StringComparison.Ordinal))
                    {
                        if (!system) throw new UnauthorizedAccessException("Maintenance réservée à SYSTEM");
                        if (operation == "MaintenanceEnter") { L3ActiveMaintenance.Enter(); if (controller.Status == L3ControlState.Faulted) throw new InvalidDataException("Fermeture précédente incertaine"); controller.Execute("Disconnect", true); }
                        if (operation == "MaintenanceExit")
                        {
                            if (controller.Status != L3ControlState.Idle) throw new InvalidDataException("Session encore active");
                            L3ActiveMaintenance.Exit();
                        }
                        bool blocked = L3ActiveMaintenance.IsBlocked();
                        Audit(operation, "accepted", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), blocked ? "maintenance" : "accepted")), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if ((operation == "Connect" || (operation == "Disconnect" && controller.Status == L3ControlState.Faulted)) && L3ActiveMaintenance.IsBlocked())
                    {
                        Audit(operation, "maintenance", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "conflict")), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if(operation=="ClientInfo"){
                        Audit(operation,"accepted",sid);
                        await WriteLine(pipe,JsonSerializer.Serialize(new L3ActiveControlResponse(1,"ACTIVE_CANDIDATE",controller.Status.ToString(),"accepted",Info:ClientInformation.Read())),deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "ListProfiles")
                    {
                        var profiles = L3ActiveProfiles.Load().Select(p => new { p.Id, p.DisplayName }).ToArray();
                        Audit(operation, "accepted", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "accepted", profiles)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "Connect" && controller.Status is L3ControlState.Idle or L3ControlState.Faulted) {
                        selected = request.ProfileId;
                        selectedIdentity?.Dispose();selectedIdentity=null;
                        if(L3ActiveProfiles.Load().Single(p=>p.Id==selected).WindowsAuthenticationEndpoint is not null)
                            pipe.RunAsClient(()=>selectedIdentity=WindowsIdentity.GetCurrent(true)??throw new UnauthorizedAccessException());
                    }
                    try { state = controller.Execute(operation, true); }
                    catch (InvalidOperationException) { Audit(operation, "conflict", sid); await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "conflict")), deadline.Token).ConfigureAwait(false); continue; }
                    Audit(operation, "accepted", sid);
                    await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", state.ToString(), "accepted")), deadline.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or JsonException or UnauthorizedAccessException or DecoderFallbackException or ArgumentException)
                { if (!stop.IsCancellationRequested) Audit(operation, "denied", sid); }
            }
        }
        finally { await controller.StopAsync().ConfigureAwait(false);selectedIdentity?.Dispose(); }
    }
}
