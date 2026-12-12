using System.IO.Pipes;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal sealed record DirectoryCredentialInput(string Username, byte[] ProtectedPassword);
internal sealed record L3ActiveControlRequest(int Version, string Challenge, string Operation, [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]string? ProfileId = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]string? Protocol = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.ManagedOverrideInput? Override = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.ManagedAssignmentInput? Assignment = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.ManagedTrafficModeInput? Traffic = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ManagedAdapters.ManagedEnrollmentBundle? Enrollment = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] int? Layer = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] DirectoryCredentialInput? Credentials = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Guid? EthernetAdapter = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] string? ExpectedProfileHash = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.CommercialProfileImportInput? ProfileImport = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] DirectEthernetConnection? Direct = null);
internal sealed record L3ActiveControlResponse(int Version, string Mode, string State, string Result, object? Profiles = null,object? Info=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] string? Transport=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.ManagedAdapterInventory? ManagedAdapters=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.ManagedOverrideReply? Override=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] object? EthernetAdapters=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] Kermaria.ServiceProtocol.CommercialProfileImportReview? ImportReview=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] string? ImportError=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] DirectServerIdentity? DirectServer=null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ConnectedAt=null);

internal static class L3ActiveControlPipe
{
    // Legacy profile stores allow distinct strings that parse to the same GUID.
    // Never use GUID equivalence to pick between more than one such profile.
    internal static bool AmbiguousGuidProfile(string? selected, IEnumerable<string> ids) =>
        selected is not null && Guid.TryParse(selected, out _) &&
        ids.Count(id => ActiveConnectionPolicy.ProfileIdEquals(id, selected)) > 1;

    internal static void RequireAutomaticProfile(string selected, ClientPresentationPolicy policy)
    {
        if (policy.ForcedProfileId is not null && !ActiveConnectionPolicy.ProfileIdEquals(policy.ForcedProfileId, selected))
            throw new UnauthorizedAccessException("Profil automatique interdit par la politique");
    }
    internal static bool StopAutomaticIfDisallowed(bool automatic, string? selected, ClientPresentationPolicy? policy, L3ControllerLab controller)
    {
        if (!automatic || policy is not null && (policy.ForcedProfileId is null || ActiveConnectionPolicy.ProfileIdEquals(policy.ForcedProfileId, selected))) return false;
        if (controller.Status is L3ControlState.Connecting or L3ControlState.Connected)
            controller.Execute("Disconnect", true);
        return true;
    }
    internal static async Task RunDirectWithStatusAsync(string hub, string? subject,
        Action<ActiveSessionStatus> publish, Func<ActiveSessionStatus, Task> run, CancellationToken stop)
    {
        var status = new ActiveSessionStatus("direct-ethernet", VpnProtocols.Kermaria, "", hub, subject);
        publish(status);
        Exception? failure = null;
        try
        {
            await run(status);
        }
        catch (Exception error) { failure = error; throw; }
        finally { status.End(failure, stop.IsCancellationRequested); }
    }
    internal const string Name = "KermariaVpnL3ActiveControlV1";
    internal static string PipeName => L3ActiveProfiles.CanonicalService ? Kermaria.ServiceProtocol.ServiceNames.TunnelPipe : Name;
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
        return NamedPipeServerStreamAcl.Create(PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, acl);
    }
    internal static L3ActiveControlRequest Parse(string line, string challenge)
    {
        using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 3 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        if (json.RootElement.ValueKind != JsonValueKind.Object || json.RootElement.EnumerateObject().Count() is < 3 or > 9 ||
            !json.RootElement.TryGetProperty("Version", out _) || !json.RootElement.TryGetProperty("Challenge", out _) || !json.RootElement.TryGetProperty("Operation", out _))
            throw new InvalidDataException("Requête invalide");
        var request = json.Deserialize<L3ActiveControlRequest>(new JsonSerializerOptions { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow }) ?? throw new InvalidDataException("Requête absente");
        if (request.Version != 1 || request.Challenge != challenge ||
            request.Operation is not ("ReviewDirectEthernetServer" or "ConnectDirectEthernet" or "ReviewCommercialProfile" or "ImportCommercialProfile" or "EnrollManagedMachine" or "ListProfiles" or "ClientInfo" or "ManagedAdapters" or "EthernetAdapters" or "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride" or "AssignManagedAdapter" or "SelectManagedTrafficMode" or "Connect" or "Disconnect" or "Status" or "SessionStatus" or "ProtocolStatus" or "MaintenanceEnter" or "MaintenanceStatus" or "MaintenanceExit"))
            throw new InvalidDataException("Requête refusée");
        int fields = json.RootElement.EnumerateObject().Count();
        if (request.Operation is "ReviewDirectEthernetServer" or "ConnectDirectEthernet")
        {
            bool connecting = request.Operation == "ConnectDirectEthernet";
            if (request.Direct is null || fields != (connecting ? 5 : 4) ||
                (connecting ? request.Credentials is not { } input || !ValidCredential(input) : request.Credentials is not null))
                throw new InvalidDataException("Demande de connexion directe invalide.");
            request.Direct.Validate(connecting);
            return request;
        }
        if (request.Direct is not null) throw new InvalidDataException("Connexion directe inattendue.");
        if (request.Operation != "Connect" && (request.Layer is not null || request.Credentials is not null || request.EthernetAdapter is not null || request.ExpectedProfileHash is not null))
            throw new InvalidDataException("Identifiants réservés à la connexion");
        if (request.Operation is "ReviewCommercialProfile" or "ImportCommercialProfile")
        {
            if (fields != 4 || request.ProfileImport is null || request.ProfileId is not null || request.Protocol is not null ||
                request.Override is not null || request.Assignment is not null || request.Traffic is not null || request.Enrollment is not null)
                throw new InvalidDataException("Demande d’import invalide.");
            request.ProfileImport.Validate(request.Operation);
            return request;
        }
        if (request.ProfileImport is not null) throw new InvalidDataException("Import inattendu.");
        if (request.Operation == "EnrollManagedMachine")
        {
            if (fields != 4 || request.Enrollment is null || request.ProfileId is not null || request.Protocol is not null ||
                request.Override is not null || request.Assignment is not null || request.Traffic is not null)
                throw new InvalidDataException("Demande d’enrôlement invalide.");
            request.Enrollment.Validate(DateTimeOffset.UtcNow);
        }
        else if (request.Enrollment is not null) throw new InvalidDataException("Enrôlement inattendu.");
        else if (request.Operation == "SelectManagedTrafficMode")
        {
            if (fields != 4 || request.ProfileId is not null || request.Protocol is not null ||
                request.Override is not null || request.Assignment is not null ||
                request.Traffic is not { Revision: > 0, Mode: "AllowedNetworks" or "FullTunnel" } input ||
                input.ProfileId == Guid.Empty)
                throw new InvalidDataException("Choix de trafic invalide.");
        }
        else if (request.Traffic is not null)
            throw new InvalidDataException("Choix de trafic inattendu.");
        else if (request.Operation == "AssignManagedAdapter")
        {
            if (fields != 4 || request.ProfileId is not null || request.Protocol is not null || request.Override is not null ||
                request.Assignment is not { Revision: > 0 } input || input.ProfileId == Guid.Empty ||
                input.ExpectedAdapterId == Guid.Empty || input.AdapterId == Guid.Empty ||
                input.ExpectedSessionId == Guid.Empty || input.DisconnectBeforeApply != (input.ExpectedSessionId is not null) ||
                !json.RootElement.GetProperty("Assignment").TryGetProperty("DisconnectBeforeApply", out _))
                throw new InvalidDataException("Demande locale d’affectation invalide.");
        }
        else if (request.Assignment is not null)
            throw new InvalidDataException("Affectation inattendue.");
        else if (request.Operation is "SuspendManagedConnection" or "ConnectManagedOverrideProfile")
        {
            if (fields != 4 || request.ProfileId is not null || request.Protocol is not null ||
                request.Override is not { Secret.Length: >= 12 and <= 128, Reason.Length: > 0 and <= 256 } input ||
                !input.Secret.All(char.IsAsciiLetterOrDigit) || input.Reason.Contains(input.Secret, StringComparison.Ordinal) ||
                (request.Operation == "ConnectManagedOverrideProfile"
                    ? input.ProfileId is null || input.ProfileId == Guid.Empty || input.Revision is not > 0 || input.AdapterId == Guid.Empty ||
                        !ValidOverrideList(input.Routes, 128) || !ValidOverrideList(input.DnsServers, 16) || input.Mode is not (null or "AllowedNetworks" or "FullTunnel")
                    : input.ProfileId is not null || input.Revision is not null || input.AdapterId is not null || input.Routes is not null || input.DnsServers is not null || input.Mode is not null))
                throw new InvalidDataException("Demande locale de dérogation invalide.");
        }
        else if (request.Override is not null)
            throw new InvalidDataException("Paramètres de dérogation inattendus.");
        else if (request.Operation == "Connect")
        {
            if (!L3ActiveProfiles.ValidId(request.ProfileId) || fields != 4 + (request.Protocol is null ? 0 : 1) + (request.Layer is null ? 0 : 1) + (request.Credentials is null ? 0 : 1) + (request.EthernetAdapter is null ? 0 : 1) + (request.ExpectedProfileHash is null ? 0 : 1) ||
                request.ExpectedProfileHash is not null && !InstalledPolicy.MatchesSnapshot(request.ExpectedProfileHash, request.ExpectedProfileHash) ||
                (request.Protocol is not null && !Kermaria.ServiceProtocol.VpnProtocols.Known(request.Protocol)) ||
                request.Layer is not (null or 2 or 3) || (request.Layer == 2) != (request.EthernetAdapter is not null) || request.EthernetAdapter == Guid.Empty || request.Credentials is { } auth &&
                !ValidCredential(auth))
                throw new InvalidDataException("Protocole ou profil de connexion invalide");
        }
        else if (request.ProfileId is not null || request.Protocol is not null || fields != 3)
            throw new InvalidDataException("Paramètre de connexion interdit pour cette opération");
        return request;
    }
    private static bool ValidCredential(DirectoryCredentialInput input) => !string.IsNullOrWhiteSpace(input.Username) &&
        Encoding.UTF8.GetByteCount(input.Username) <= 512 && !input.Username.Any(char.IsControl) &&
        input.ProtectedPassword is { Length: > 0 and <= 2048 };
    private static bool ValidOverrideList(string[]? values, int maximum) =>
        values is null || values.Length <= maximum && values.All(value => value is { Length: > 0 and <= 64 });

    private static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        byte[] bytes = new byte[4097];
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
        using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(stop);stop=lifetime.Token;
        var profileImporter = new CommercialProfileImport(new WindowsCommercialProfileImportStore(L3ActiveProfiles.DirectoryPath));
        void Audit(string operation, string decision, string? sid = null, string? protocol = null) => writeAudit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "ACTIVE_CANDIDATE", event_name = "l3_control", operation, decision, sid, protocol }));
        string? selected = null;
        int selectedLayer = 3;
        Guid? selectedEthernetAdapter = null;
        string? selectedExpectedProfileHash = null;
        DirectoryCredentialInput? selectedCredentials = null;
        PasswordReconnectIntent? passwordReconnect = null;
        bool passwordIntent = false;
        bool automaticAttempt = false;
        DirectEthernetConnection? selectedDirect = null;
        string selectedProtocol = Kermaria.ServiceProtocol.VpnProtocols.Kermaria;
        string? selectedSubject = null;
        string? actualTransport = null;
        ActiveSessionStatus? sessionStatus = null;
        WindowsIdentity? selectedIdentity=null;
        var intentGate=new object();bool desired=false,retryable=false;int retries=0;DateTimeOffset retryAt=DateTimeOffset.MinValue;
        void ClearPasswordIntent()
        {
            passwordReconnect?.Dispose(); passwordReconnect = null;
        }
        void ClearPendingCredential()
        {
            if (selectedCredentials is not null) CryptographicOperations.ZeroMemory(selectedCredentials.ProtectedPassword);
            selectedCredentials = null;
        }
        ActiveConnectionPolicy? runtime = L3ActiveSession.RequirePolicyService ? null : new ActiveConnectionPolicy("kermaria-service-runtime-v1", Reconnect:false);
        var controller = new L3ControllerLab(async (ready, token) => {
            WindowsIdentity? caller;string profile, protocol; int layer; Guid? ethernetAdapter; DirectoryCredentialInput? input; string? expectedProfileHash;
            DirectEthernetConnection? direct;
            string? subject; bool passwordAttempt, isAutomaticAttempt;
            lock (intentGate)
            {
                direct = selectedDirect; subject = selectedSubject;
                caller = direct is null && selectedIdentity is not null ? new WindowsIdentity(selectedIdentity.AccessToken.DangerousGetHandle()) : null;
                profile = selected ?? ""; protocol = selectedProtocol; layer = selectedLayer;
                ethernetAdapter = selectedEthernetAdapter; expectedProfileHash = selectedExpectedProfileHash;
                input = selectedCredentials; selectedCredentials = null;
                passwordAttempt = passwordIntent;
                isAutomaticAttempt = automaticAttempt;
                retryable = false;
            }
            using var identity=caller;
            try
            {
            DirectoryCredential? credentialValue = null;
            if (input is not null)
            {
                try { token.ThrowIfCancellationRequested(); credentialValue = new DirectoryCredential(Encoding.UTF8.GetBytes(input.Username), ProtectedData.Unprotect(input.ProtectedPassword, null, DataProtectionScope.LocalMachine)); }
                finally { CryptographicOperations.ZeroMemory(input.ProtectedPassword); }
            }
            else if (passwordAttempt)
            {
                lock (intentGate)
                    credentialValue = (passwordReconnect ?? throw new InvalidDataException("Identifiants de reconnexion indisponibles"))
                        .OpenAttempt(token);
            }
            using var credential = credentialValue;
            token.ThrowIfCancellationRequested();
            if (direct is not null)
            {
                try
                {
                    await RunDirectWithStatusAsync(direct.Hub, subject, value => Volatile.Write(ref sessionStatus, value),
                        directStatus => DirectEthernetSession.RunAsync(direct, credential ?? throw new InvalidDataException("Compte VPN requis."),
                            ready, value => Volatile.Write(ref actualTransport, value), directStatus, token), token);
                }
                finally { Volatile.Write(ref actualTransport, null); }
                return;
            }
            var configured=ClientConnectionProfiles.Load().Single(p=>p.Id==profile);
            var status=new ActiveSessionStatus(configured.Id,protocol,configured.Organization,configured.Hub,selectedSubject);
            Volatile.Write(ref sessionStatus,status);
            Exception? failure=null;
            void AuthorizeAutomatic()
            {
                token.ThrowIfCancellationRequested();
                if (isAutomaticAttempt && L3ActiveSession.RequirePolicyService)
                {
                    var policy = ActiveConnectionPolicy.Load().EffectivePresentationPolicy;
                    RequireAutomaticProfile(profile, policy);
                    if (policy.ForcedProfileId is not null && !string.Equals(profile, policy.ForcedProfileId, StringComparison.Ordinal) &&
                        AmbiguousGuidProfile(profile, ClientConnectionProfiles.Load().Select(item => item.Id)))
                        throw new UnauthorizedAccessException("Identifiant de profil imposé ambigu.");
                }
            }
            void GuardedReady(bool value) { if (value) AuthorizeAutomatic(); ready(value); }
            try{ActiveProtocolSelection.RequireSelected(configured.Protocol,protocol);await L3ActiveSession.RunAsync(profile,GuardedReady,token,identity, value => { Volatile.Write(ref actualTransport,value); if(value is not null) Audit("transport",value); },observe: status.Observe,selectedProtocol:protocol,directoryCredential:credential,layer:(byte)layer,ethernetAdapter:ethernetAdapter,expectedProfileHash:expectedProfileHash,reconnectAuthorization:AuthorizeAutomatic,isAutomaticReconnect:isAutomaticAttempt,
                reportGrantStage: stage => Audit("password_l3_setup", stage));}
            catch(Exception e){failure=e;throw;}
            finally {status.End(failure,token.IsCancellationRequested);Volatile.Write(ref actualTransport,null);}
            }
            catch (Exception error)
            {
                lock (intentGate)
                {
                    retryable = !token.IsCancellationRequested && desired &&
                        (passwordAttempt ? PasswordReconnectIntent.IsTransient(error) : ActiveConnectionPolicy.Retryable(error));
                    retryAt = DateTimeOffset.UtcNow + ActiveConnectionPolicy.RetryDelay(retries);
                    if (passwordAttempt && !retryable) { desired = false; ClearPasswordIntent(); }
                }
                throw;
            }
        }, result => Audit("session", result));
        async Task Reconnect() {
            await Task.Delay(TimeSpan.FromSeconds(3),stop);
            while (runtime is null)
            {
                try { runtime = ActiveConnectionPolicy.Load(); }
                catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
                { Audit("policy", "policy_unavailable"); await Task.Delay(TimeSpan.FromSeconds(1), stop); }
            }
            lock(intentGate)if(selected is null && controller.Status == L3ControlState.Idle && runtime.StartupProfileId is not null && !ManagedAdapterService.NativeLifecycleEnabled) {
                var p=L3ActiveProfiles.Load().SingleOrDefault(p=>ActiveConnectionPolicy.ProfileIdEquals(p.Id, runtime.StartupProfileId))??throw new InvalidDataException("Profil automatique absent");
                if(p.WindowsAuthenticationEndpoint is not null)throw new InvalidDataException("Le démarrage avant session exige une identité machine autonome");
                selected=p.Id;selectedProtocol=p.Protocol;selectedExpectedProfileHash=InstalledPolicy.Hash(p);desired=true;retryable=true;
            }
            while(!stop.IsCancellationRequested) {
                ClientPresentationPolicy currentPolicy;
                ActiveConnectionPolicy currentRuntime;
                try { currentRuntime = L3ActiveSession.RequirePolicyService ? ActiveConnectionPolicy.Load() : new ActiveConnectionPolicy("kermaria-service-runtime-v1", Reconnect: false); currentPolicy = currentRuntime.EffectivePresentationPolicy; }
                catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
                { lock (intentGate) { if (StopAutomaticIfDisallowed(automaticAttempt, selected, null, controller) || passwordIntent) { desired = false; ClearPasswordIntent(); } } Audit("policy", "policy_unavailable"); await Task.Delay(TimeSpan.FromSeconds(1), stop); continue; }
                lock(intentGate) {
                    runtime = currentRuntime;
                    bool ambiguousForcedProfile = currentPolicy.ForcedProfileId is not null && selected is not null &&
                        !string.Equals(selected, currentPolicy.ForcedProfileId, StringComparison.Ordinal) &&
                        ActiveConnectionPolicy.ProfileIdEquals(selected, currentPolicy.ForcedProfileId) &&
                        AmbiguousGuidProfile(selected, ClientConnectionProfiles.Load().Select(item => item.Id));
                    if (ambiguousForcedProfile && automaticAttempt && (controller.Status is L3ControlState.Connecting or L3ControlState.Connected))
                        controller.Execute("Disconnect", true);
                    if (ambiguousForcedProfile) { desired = false; ClearPasswordIntent(); }
                    if (StopAutomaticIfDisallowed(automaticAttempt, selected, currentPolicy, controller))
                    { desired = false; ClearPasswordIntent(); }
                    if (passwordIntent && (!PasswordReconnectIntent.RetentionAllowed(L3ActiveSession.RequirePolicyService, runtime) ||
                        currentPolicy.ForcedProfileId is not null && !ActiveConnectionPolicy.ProfileIdEquals(selected, currentPolicy.ForcedProfileId) || L3ActiveMaintenance.IsBlocked()))
                    { desired = false; ClearPasswordIntent(); }
                    if(controller.Status==L3ControlState.Connected)retries=0;
                    if(desired&&controller.Status is L3ControlState.Idle or L3ControlState.Faulted) {
                        if((currentPolicy.ForcedProfileId is not null && !ActiveConnectionPolicy.ProfileIdEquals(selected, currentPolicy.ForcedProfileId)) ||
                            (controller.Status==L3ControlState.Faulted&&(!runtime.Reconnect||!retryable||retries>=runtime.MaximumRetries))||L3ActiveMaintenance.IsBlocked()){desired=false;ClearPasswordIntent();Audit("reconnect","suspended");}
                        else if(DateTimeOffset.UtcNow>=retryAt){try{automaticAttempt=true;controller.Execute("Connect",true);retries++;Audit("reconnect","attempt");}catch(InvalidOperationException){ automaticAttempt=false; }}
                    }
                }
                await Task.Delay(TimeSpan.FromSeconds(1),stop);
            }
        }
        async Task ReconnectChecked(){try{await Reconnect();}catch(OperationCanceledException)when(stop.IsCancellationRequested){}catch{Audit("reconnect","configuration_or_worker_failure");lifetime.Cancel();throw;}}
        var reconnect=ReconnectChecked();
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
                    bool allowed = false, system = false, administrator = false;
                    pipe.RunAsClient(() => {
                        using var id = WindowsIdentity.GetCurrent(true);
                        if (id?.User is null) return;
                        sid = id.User.Value;
                        system = id.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
                        var principal = new WindowsPrincipal(id);
                        administrator = principal.IsInRole(WindowsBuiltInRole.Administrator);
                        bool network=principal.IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid,null));
                        allowed = ClientControlAccess.Allows(system,principal.IsInRole(WindowsBuiltInRole.Administrator),network,id.IsAuthenticated,sid,allowedUsers);
                    });
                    if (!allowed) { Audit(operation, "denied", sid); continue; }
                    if(L3ActiveSession.RequirePolicyService&&!system&&!Kermaria.ServiceProtocol.LocalServicePipe.ClientIsService(pipe,Kermaria.ServiceProtocol.ServiceNames.Supervisor)) {Audit(operation,"supervisor_required",sid);continue;}
                    string challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    await WriteLine(pipe, challenge, deadline.Token).ConfigureAwait(false);
                    var request = Parse(await ReadLine(pipe, deadline.Token).ConfigureAwait(false), challenge); operation = request.Operation;
                    L3ControlState state = controller.Status;
                    bool connectStarted = false;
                    ClientPresentationPolicy presentationPolicy;
                    ActiveConnectionPolicy requestRuntime;
                    try { requestRuntime = L3ActiveSession.RequirePolicyService ? ActiveConnectionPolicy.Load() : new ActiveConnectionPolicy("kermaria-service-runtime-v1", Reconnect: false); presentationPolicy = requestRuntime.ForCaller(system || administrator); }
                    catch (Exception error) when (ActiveConnectionPolicy.IsUnavailable(error))
                    {
                        if (request.Credentials is not null) CryptographicOperations.ZeroMemory(request.Credentials.ProtectedPassword);
                        Audit(operation, "policy_unavailable", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "policy_unavailable")), deadline.Token);
                        continue;
                    }
                    string? policyRefusal = presentationPolicy.Refusal(request);
                    if (policyRefusal is not null)
                    {
                        if (request.Credentials is not null) CryptographicOperations.ZeroMemory(request.Credentials.ProtectedPassword);
                        Audit(operation, policyRefusal, sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            controller.Status.ToString(), policyRefusal)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation is "ReviewDirectEthernetServer" or "ConnectDirectEthernet")
                    {
                        string decision = "conflict";
                        DirectServerIdentity? server = null;
                        bool ownsCredential = false;
                        try
                        {
                            bool permitted = L3ActiveProfiles.CanonicalService && !ManagedAdapterService.IsConfigured &&
                                !L3ActiveMaintenance.IsBlocked();
                            if (permitted && operation == "ReviewDirectEthernetServer" && controller.Status is L3ControlState.Idle or L3ControlState.Faulted)
                            {
                                deadline.CancelAfter(TimeSpan.FromSeconds(request.Direct!.Fallback is null ? 15 : 20));
                                try
                                {
                                    server = await DirectEthernetSession.ReviewAsync(request.Direct!, deadline.Token);
                                    decision = "accepted";
                                }
                                catch (Exception error) when (!deadline.IsCancellationRequested &&
                                    (error is IOException or InvalidDataException or SocketException or AuthenticationException or OperationCanceledException
                                    or CryptographicException or System.Management.ManagementException or System.ComponentModel.Win32Exception))
                                {
                                    decision = error is AuthenticationException ? "direct_server_untrusted" : "direct_server_unavailable";
                                }
                            }
                            else if (permitted && operation == "ConnectDirectEthernet")
                            {
                                lock (intentGate)
                                {
                                    if (controller.Status is L3ControlState.Idle or L3ControlState.Faulted)
                                    {
                                        // Queue the worker under the same lock it uses to capture its intent.
                                        controller.Execute("Connect", true);
                                        desired = false; retryable = false;
                                        ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false;
                                        automaticAttempt = false;
                                        selectedDirect = request.Direct; selectedSubject = sid;
                                        selectedIdentity?.Dispose(); selectedIdentity = null;
                                        selectedCredentials = request.Credentials;
                                        Volatile.Write(ref sessionStatus, null);
                                        ownsCredential = true;
                                        decision = "accepted";
                                    }
                                }
                            }
                        }
                        catch (InvalidOperationException) when (!ownsCredential) { decision = "conflict"; }
                        finally
                        {
                            if (!ownsCredential && request.Credentials is { } unused) CryptographicOperations.ZeroMemory(unused.ProtectedPassword);
                        }
                        Audit(operation, decision, sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            controller.Status.ToString(), decision, DirectServer: server)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation is "ReviewCommercialProfile" or "ImportCommercialProfile")
                    {
                        if (!system && !administrator) throw new UnauthorizedAccessException("Administrateur local élevé requis pour l’import.");
                        Kermaria.ServiceProtocol.CommercialProfileImportReview? review = null;
                        string result, errorCode = "";
                        try
                        {
                            lock (intentGate)
                            {
                            if (controller.Status != L3ControlState.Idle || ManagedAdapterService.IsConfigured || L3ActiveMaintenance.IsBlocked())
                                throw new CommercialProfileImportException("import_unavailable");
                            if (operation == "ReviewCommercialProfile")
                            {
                                review = profileImporter.Review(WindowsCommercialProfileImportStore.ReadSource(request.ProfileImport!.FilePath!),
                                    request.ProfileImport.CrlUrl, sid!, request.ProfileImport.SupportsEndpointPins, request.ProfileImport.SupportsEndpointPinSets,
                                    request.ProfileImport.SupportsHttpProxyReview, request.ProfileImport.HttpProxy, request.ProfileImport.SupportsWssReview,
                                    request.ProfileImport.SupportsPasswordGrantReview);
                                result = "import_reviewed";
                            }
                            else
                            {
                                profileImporter.Confirm(request.ProfileImport!.ReviewToken!, sid!, request.ProfileImport.ConfirmPasswordGrantKeySha256);
                                result = "profile_imported";
                            }
                            }
                        }
                        catch (Exception error) when (error is IOException or InvalidDataException or JsonException or ArgumentException or CryptographicException or UnauthorizedAccessException)
                        { result = "import_refused"; errorCode = error is CommercialProfileImportException controlled ? controlled.Code : "invalid_profile"; }
                        if (result != "profile_imported") Audit(operation, result, sid); // Import approval is durably audited before publication.
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), result,
                            ImportReview: review, ImportError: errorCode == "" ? null : errorCode)), deadline.Token);
                        continue;
                    }
                    if (operation is "SessionStatus" or "ProtocolStatus")
                    {
                        var snapshot=Volatile.Read(ref sessionStatus)?.Read(controller.Status.ToString());
                        // A permitted local caller is not entitled to another user's session facts.
                        if(snapshot is not null && !system && snapshot.SubjectSid != sid)
                            throw new UnauthorizedAccessException("Observation réservée au propriétaire de la session");
                        var availability=operation=="ProtocolStatus" ? ProtocolAvailability.Read(ClientConnectionProfiles.Load(),snapshot) : null;
                        await WriteLine(pipe,JsonSerializer.Serialize(new {Version=1,Mode="ACTIVE_CANDIDATE",State=controller.Status.ToString(),Result="accepted",Session=snapshot,Availability=availability}),deadline.Token).ConfigureAwait(false);
                        Audit(operation,"accepted",sid);continue;
                    }
                    if (operation.StartsWith("Maintenance", StringComparison.Ordinal))
                    {
                        if (!system) throw new UnauthorizedAccessException("Maintenance réservée à SYSTEM");
                        if (operation == "MaintenanceEnter")
                    {
                        lock (intentGate) { desired = false; ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false; }
                        L3ActiveMaintenance.Enter();
                        if (controller.Status == L3ControlState.Faulted ||
                            !await ManagedAdapterService.DrainForMaintenanceAsync(deadline.Token))
                            throw new InvalidDataException("Fermeture précédente incertaine");
                        controller.Execute("Disconnect", true);
                    }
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
                    if (operation == "EnrollManagedMachine")
                    {
                        if (!system && !administrator) throw new UnauthorizedAccessException("Administrateur local élevé requis pour l’enrôlement.");
                        deadline.CancelAfter(TimeSpan.FromSeconds(30));
                        string result = await ManagedAdapterService.EnrollAsync(request.Enrollment!, value => Audit(operation, value, sid), deadline.Token);
                        Audit(operation, result, sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", "Idle", result)), deadline.Token);
                        continue;
                    }
                    if (operation == "SelectManagedTrafficMode")
                    {
                        var input = request.Traffic!;
                        var result = await ManagedAdapterService.SelectTrafficModeLocallyAsync(input, deadline.Token);
                        Audit(operation, $"{result}:{input.ProfileId:D}:{input.Mode}", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            controller.Status.ToString(), result)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "AssignManagedAdapter")
                    {
                        var input = request.Assignment!;
                        var result = await ManagedAdapterService.AssignLocallyAsync(input, deadline.Token);
                        Audit(operation, $"{result}:{input.ProfileId:D}:{input.ExpectedAdapterId:D}:{input.AdapterId:D}", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            controller.Status.ToString(), result)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "ConnectManagedOverrideProfile")
                        deadline.CancelAfter(TimeSpan.FromSeconds(55));
                    if (operation is "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride")
                    {
                        var result = operation switch
                        {
                            "SuspendManagedConnection" => await ManagedAdapterService.SuspendLocallyAsync(request.Override!, sid!, deadline.Token),
                            "ConnectManagedOverrideProfile" => await ManagedAdapterService.ConnectProfileLocallyAsync(request.Override!, sid!, deadline.Token),
                            _ => await ManagedAdapterService.CancelLocallyAsync(deadline.Token)
                        };
                        Audit(operation, result.State, sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            controller.Status.ToString(), "accepted", Override: result)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "ManagedAdapters")
                    {
                        var inventory = await ManagedAdapterService.LocalInventoryAsync(deadline.Token);
                        var reply = new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "accepted",
                            ManagedAdapters: inventory);
                        var options = new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
                        Audit(operation, inventory.State, sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(reply, options), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "EthernetAdapters")
                    {
                        var adapters = TapWindows6NativeDevice.Discover().Select(p => new { p.InterfaceGuid, p.InterfaceIndex, p.PnpId, Kind = "tap" })
                            .Concat(PilotMiniports.Discover().Select(p => new { p.InterfaceGuid, p.InterfaceIndex, p.PnpId, Kind = "kermaria" }))
                            .GroupBy(p => p.InterfaceGuid).Where(group => group.Count() == 1).Select(group => group.Single()).ToArray();
                        Audit(operation, "accepted", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "accepted", EthernetAdapters: adapters)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if(operation=="ClientInfo"){
                        Audit(operation,"accepted",sid);
                        var managed = ManagedAdapterService.IsConfigured ? await ManagedAdapterService.LocalViewAsync(deadline.Token) : null;
                        var snapshot = controller.Snapshot;
                        var infoState = managed?.State ?? snapshot.State.ToString();
                        string? detail = null;
                        lock (intentGate)
                        {
                            if (managed is null && snapshot.State == L3ControlState.Faulted && desired && retryable &&
                                runtime is not null && runtime.Reconnect && retries < runtime.MaximumRetries &&
                                !L3ActiveMaintenance.IsBlocked() && (presentationPolicy.ForcedProfileId is null || ActiveConnectionPolicy.ProfileIdEquals(selected, presentationPolicy.ForcedProfileId)))
                                detail = "Reconnecting";
                        }
                        var info = ClientInformation.Read(managed?.Profiles, presentationPolicy, detail);
                        var inventory = managed is null ? null : await ManagedAdapterService.LocalInventoryAsync(deadline.Token);
                        await WriteLine(pipe,JsonSerializer.Serialize(new L3ActiveControlResponse(1,"ACTIVE_CANDIDATE",infoState,"accepted",Info:info,Transport:infoState == "Connected" ? managed?.Transport ?? Volatile.Read(ref actualTransport) : null, ManagedAdapters:inventory, ConnectedAt:infoState == "Connected" ? managed is null ? snapshot.ConnectedAt : managed.ConnectedAt : null)),deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "ListProfiles")
                    {
                        var managed = ManagedAdapterService.IsConfigured ? await ManagedAdapterService.LocalViewAsync(deadline.Token) : null;
                        var profiles = (managed?.Profiles ?? ClientConnectionProfiles.Load()).Select(p => new { p.Id, DisplayName = p.Name, p.Protocol }).ToArray();
                        Audit(operation, "accepted", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", managed?.State ?? controller.Status.ToString(), "accepted", profiles)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (ManagedAdapterService.IsConfigured && operation is "Connect" or "Disconnect" or "Status")
                    {
                        if (operation == "Connect" && (request.Credentials is not null || request.Layer is not null || request.ExpectedProfileHash is not null)) throw new InvalidDataException("Chemin administré incompatible avec ce choix de connexion");
                        deadline.CancelAfter(TimeSpan.FromSeconds(65));
                        string result = operation == "Status" ? "accepted" : await ManagedAdapterService.LocalCommandAsync(operation, request.ProfileId, request.Protocol, deadline.Token);
                        var managed = await ManagedAdapterService.LocalViewAsync(deadline.Token);
                        Audit(operation, result, sid, request.Protocol);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE",
                            managed.State, result, Transport: managed.State == "Connected" ? managed.Transport : null,
                            ConnectedAt: operation == "Status" && managed.State == "Connected" ? managed.ConnectedAt : null)), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if (operation == "Connect")
                    {
                        var profiles = ClientConnectionProfiles.Load();
                        var profile = profiles.SingleOrDefault(p => p.Id == request.ProfileId);
                        string decision = presentationPolicy.ForcedProfileId is not null &&
                            !string.Equals(request.ProfileId, presentationPolicy.ForcedProfileId, StringComparison.Ordinal) &&
                            AmbiguousGuidProfile(request.ProfileId, profiles.Select(item => item.Id))
                            ? "policy_profile_required" : ActiveProtocolSelection.Decide(profile?.Protocol, request.Protocol);
                        if (decision == "accepted" && !InstalledPolicy.ConnectionSnapshotMatches(profile, request.ExpectedProfileHash))
                            decision = "profile_changed";
                        if (decision != "accepted")
                        {
                            if (request.Credentials is not null) CryptographicOperations.ZeroMemory(request.Credentials.ProtectedPassword);
                            Audit(operation, decision, sid, request.Protocol);
                            await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), decision)), deadline.Token).ConfigureAwait(false);
                            continue;
                        }
                    }
                    if (operation == "Connect" && controller.Status is L3ControlState.Idle or L3ControlState.Faulted) {
                        lock(intentGate) {
                            if (controller.Status is L3ControlState.Idle or L3ControlState.Faulted)
                            {
                            try
                            {
                            ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false;
                            automaticAttempt = false;
                            selected = request.ProfileId;
                            selectedDirect = null;
                            selectedLayer = request.Layer ?? 3;
                            selectedEthernetAdapter = request.EthernetAdapter;
                            selectedExpectedProfileHash = request.ExpectedProfileHash;
                            selectedCredentials = request.Credentials;
                            selectedProtocol = request.Protocol ?? Kermaria.ServiceProtocol.VpnProtocols.Kermaria;
                            selectedSubject = sid;
                            selectedIdentity?.Dispose();selectedIdentity=null;
                            if(ManagedNativeTemplates.Load().Any(p=>p.Id==selected) || NativeClientProfiles.Load().Any(p=>p.Id==selected) || L3ActiveProfiles.Load().Single(p=>p.Id==selected).WindowsAuthenticationEndpoint is not null)
                                pipe.RunAsClient(()=>selectedIdentity=WindowsIdentity.GetCurrent(true)??throw new UnauthorizedAccessException());
                            passwordIntent = request.Credentials is not null;
                            if (passwordIntent && PasswordReconnectIntent.RetentionAllowed(L3ActiveSession.RequirePolicyService, requestRuntime))
                                passwordReconnect = new PasswordReconnectIntent(request.Credentials!);
                            runtime = requestRuntime;
                            desired=L3ActiveSession.RequirePolicyService && (!passwordIntent || passwordReconnect is not null);retries=0;retryable=false;retryAt=DateTimeOffset.UtcNow.AddSeconds(5);
                            try { state = controller.Execute("Connect", true); connectStarted = true; }
                            catch (InvalidOperationException) { desired = false; ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false; }
                            }
                            catch
                            {
                                desired = false; ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false;
                                if (request.Credentials is not null) CryptographicOperations.ZeroMemory(request.Credentials.ProtectedPassword);
                                throw;
                            }
                            }
                        }
                    }
                    if (operation == "Connect" && !connectStarted)
                    {
                        if (request.Credentials is not null) CryptographicOperations.ZeroMemory(request.Credentials.ProtectedPassword);
                        Audit(operation, "conflict", sid);
                        await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "conflict")), deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    if(operation=="Disconnect"||operation=="MaintenanceEnter")lock(intentGate){desired=false;selectedIdentity?.Dispose();selectedIdentity=null;ClearPasswordIntent();ClearPendingCredential();passwordIntent=false;}
                    try { if (!connectStarted) state = controller.Execute(operation, true); }
                    catch (InvalidOperationException) { Audit(operation, "conflict", sid); await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", controller.Status.ToString(), "conflict")), deadline.Token).ConfigureAwait(false); continue; }
                    Audit(operation, "accepted", sid, operation == "Connect" ? request.Protocol ?? Kermaria.ServiceProtocol.VpnProtocols.Kermaria : null);
                    var stateSnapshot = controller.Snapshot;
                    if (operation == "Status") state = stateSnapshot.State;
                    await WriteLine(pipe, JsonSerializer.Serialize(new L3ActiveControlResponse(1, "ACTIVE_CANDIDATE", state.ToString(), "accepted", Transport: operation == "Status" && state == L3ControlState.Connected ? Volatile.Read(ref actualTransport) : null,
                        ConnectedAt: operation == "Status" && state == L3ControlState.Connected ? stateSnapshot.ConnectedAt : null)), deadline.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or OperationCanceledException or JsonException or UnauthorizedAccessException or DecoderFallbackException or ArgumentException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
                { if (!stop.IsCancellationRequested) Audit(operation, "denied", sid); }
            }
        }
        finally { lifetime.Cancel(); lock (intentGate) { desired = false; ClearPasswordIntent(); ClearPendingCredential(); passwordIntent = false; } await controller.StopAsync().ConfigureAwait(false);selectedIdentity?.Dispose();try{await reconnect;}catch(OperationCanceledException)when(stop.IsCancellationRequested){} }
    }
}
