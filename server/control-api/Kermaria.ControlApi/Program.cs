using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;

if (args.Length > 0 && args[0] is "--service-candidate" or "--initialize-update-store-candidate")
{
    if (args.Length != 3 || args[1] != "--config") throw new InvalidOperationException("Usage : --service-candidate|--initialize-update-store-candidate --config <fichier absolu>.");
    bool service = args[0] == "--service-candidate";
    if (service && !WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("Mode candidat réservé au SCM.");
    if (service) ControlApiServiceConfig.RequireLocalSystem();
    var config = ControlApiServiceConfig.LoadCandidate(args[2]);
    string auditPath = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(args[2]))!, "audit", "api-audit.jsonl");
    void CheckAudit(string path) => ControlApiServiceConfig.CheckCandidateAudit(path, auditPath);
    if (!service) {
        ControlApiServiceConfig.PrepareCandidateAudit(auditPath, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile);
        using var initializationAudit = new LabState(auditPath, CheckAudit, deploymentScope: "PREPRODUCTION_CANDIDATE");
        string correlation = Guid.NewGuid().ToString("N");
        if (!initializationAudit.Audit(null, "candidate.storage.initialize", "", "intent", correlation)) throw new InvalidDataException("Audit d'initialisation indisponible.");
        using var initialization = UpdateStoreBootstrap.Open(config.UpdateRoot!, config.Organization, true, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile, expectedMode: "PREPRODUCTION_CANDIDATE");
        if (initialization.Inventory is null || !initializationAudit.Audit(null, "candidate.storage.initialize", "", "accepted", correlation)) throw new InvalidDataException("Initialisation incomplète.");
        Console.WriteLine("Stockage, inventaire et journaux candidat initialisés ; aucun service démarré."); return;
    }
    CheckAudit(auditPath);
    using var update = UpdateStoreBootstrap.Open(config.UpdateRoot!, config.Organization, false, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile, expectedMode: "PREPRODUCTION_CANDIDATE");
    await ControlApi.Build([], config.Settings(auditPath), updateStore: update.Store, machineJournal: update.MachineJournal, inventory: update.Inventory,
        machineUpdateDelivery: update.CreateDelivery(), renewal: update.CreateRenewal(), windowsService: true, auditGuard: CheckAudit,
        windowsServiceName: "KermariaVpnControlApiCandidate", networkAuthorityFactory: (store,root) => new NetworkGrantAuthority(root,store,config.Organization,update.CreateNetworkSigner())).RunAsync();
    return;
}

if (args.Contains("--service-prod-standby", StringComparer.Ordinal))
{
    if (!args.SequenceEqual(["--service-prod-standby"]) || !WindowsServiceHelpers.IsWindowsService())
        throw new InvalidOperationException("Mode PROD_STANDBY réservé au SCM.");
    try
    {
        ControlApiServiceConfig.RequireLocalSystem();
        var config = ProdStandbyConfig.Load();
        if (!ProdStandbyAudit.TryWrite("service.launch", "accepted", "SYSTEM", Guid.NewGuid().ToString("N")))
            throw new InvalidDataException("Audit de démarrage PROD_STANDBY indisponible.");
        await ProdStandbyServer.Build(config, windowsService: true).RunAsync();
    }
    catch (Exception exception)
    {
        ProdStandbyAudit.TryRecordStartupFailure(exception);
        Environment.ExitCode = 1;
    }
    return;
}

// Instance de qualification V2-12 : chemins et entrée SCM distincts de l'API LAB existante.
if (args.SequenceEqual(["--initialize-update-store-v212"]))
{
    var config = ControlApiServiceConfig.LoadV212();
    if (!config.EnableUpdateStore || config.Machine is null) throw new InvalidDataException("Configuration V2-12 incomplète.");
    using var initialization = UpdateStoreBootstrap.OpenV212(config.Organization, initialize: true);
    Console.WriteLine("Stockage V2-12 LAB_ONLY initialisé.");
    return;
}
if (args.Contains("--service-lab-v212", StringComparer.Ordinal))
{
    if (!args.SequenceEqual(["--service-lab-v212"]) || !WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("Mode V2-12 réservé au SCM.");
    try
    {
        ControlApiServiceConfig.RequireLocalSystem();
        var config = ControlApiServiceConfig.LoadV212();
        if (!config.EnableUpdateStore || config.Machine is null) throw new InvalidDataException("Configuration V2-12 incomplète.");
        ControlApiServiceConfig.CheckV212Audit(ControlApiServiceConfig.V212AuditPath);
        var serviceSettings = config.Settings(ControlApiServiceConfig.V212AuditPath);
        using var update = UpdateStoreBootstrap.OpenV212(config.Organization);
        await ControlApi.Build([], serviceSettings, updateStore: update.Store, machineJournal: update.MachineJournal, inventory: update.Inventory,
            machineUpdateDelivery: update.CreateDelivery(), renewal: update.CreateRenewal(), windowsService: true, auditGuard: ControlApiServiceConfig.CheckV212Audit,
            windowsServiceName: "KermariaVpnControlApiV212").RunAsync();
    }
    catch (Exception) { Environment.ExitCode = 1; }
    return;
}

// Diagnostic local explicite : vérifie le même contrôle que l'approbation serveur.
if (args.Contains("--inspect-lab-signature", StringComparer.Ordinal))
{
    if (args.Length != 3 || args[0] != "--inspect-lab-signature" || Environment.GetEnvironmentVariable("KVPN_LAB_SIGNATURE_CHECK") != "LAB_ONLY" || !Path.IsPathFullyQualified(args[1]))
        throw new InvalidOperationException("Diagnostic de signature LAB_ONLY invalide.");
    try {
        using var package = new FileStream(args[1], FileMode.Open, FileAccess.Read, FileShare.Read);
        UpdatePackageAuthenticode.Verify(args[1], package, args[2]);
        Console.WriteLine("Signature et pin LAB_ONLY valides.");
    } catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException) {
        Console.Error.WriteLine("Signature ou pin LAB_ONLY refusé."); Environment.ExitCode = 1;
    }
    return;
}
if (args.Contains("--service-lab", StringComparer.Ordinal))
{
    if (!args.SequenceEqual(new[] { "--service-lab" }) || !WindowsServiceHelpers.IsWindowsService())
        throw new InvalidOperationException("Mode service LAB_ONLY réservé au SCM.");
    try
    {
        ControlApiServiceConfig.RequireLocalSystem();
        var config = ControlApiServiceConfig.Load();
        ControlApiServiceConfig.CheckAudit(ControlApiServiceConfig.AuditPath);
        var serviceSettings = config.Settings(ControlApiServiceConfig.AuditPath);
        using var serviceUpdate = UpdateStoreBootstrap.FromMode(serviceSettings, config.EnableUpdateStore ? "LAB_ONLY" : null);
        await ControlApi.Build([], serviceSettings, updateStore: serviceUpdate?.Store, machineJournal: serviceUpdate?.MachineJournal, inventory: serviceUpdate?.Inventory,
            machineUpdateDelivery: config.Machine is null ? null : serviceUpdate?.CreateDelivery(), renewal: serviceUpdate?.CreateRenewal(),
            windowsService: true, auditGuard: ControlApiServiceConfig.CheckAudit).RunAsync();
    }
    catch (Exception) { Environment.ExitCode = 1; }
    return;
}
var settings = LabSettings.FromEnvironment();
settings.Validate();
if (args.Contains("--initialize-update-store", StringComparer.Ordinal))
{
    if (!args.SequenceEqual(new[] { "--initialize-update-store" })) throw new InvalidDataException("Initialisation seule requise.");
    using var initialization = UpdateStoreBootstrap.FromEnvironment(settings, initialize: true);
    Console.WriteLine("Stockage de mise à jour LAB_ONLY initialisé ; aucun serveur démarré.");
    return;
}
if (args.Contains("--initialize-machine-inventory", StringComparer.Ordinal))
{
    if (!args.SequenceEqual(new[] { "--initialize-machine-inventory" })) throw new InvalidDataException("Initialisation seule requise.");
    UpdateStoreBootstrap.InitializeInventory(settings);
    Console.WriteLine("Inventaire machine LAB_ONLY initialisé ; aucun serveur démarré.");
    return;
}
using var updateBootstrap = UpdateStoreBootstrap.FromEnvironment(settings);
await ControlApi.Build(args, settings, updateStore: updateBootstrap?.Store, machineJournal: updateBootstrap?.MachineJournal, inventory: updateBootstrap?.Inventory,
    machineUpdateDelivery: settings.Machine is null ? null : updateBootstrap?.CreateDelivery(), renewal: updateBootstrap?.CreateRenewal()).RunAsync();

public sealed record LabSettings(string AdminToken, string AuditorToken, string Organization, string AuditPath, int Port, int? EnginePort = null, string EngineToken = "", string ControlToken = "", string WebOrigin = "", MachineEndpointSettings? Machine = null, string UpdateEnrollmentRootSha256 = "", string DeploymentScope = "LAB_ONLY", string? AllowedWindowsAdminGroupSid = null, AdminHttpsSettings? AdminHttps = null, string? NetworkAccessRoot = null,string? EngineMode=null, ManagedNativeApiSettings? NativeGateway=null)
{
    public static LabSettings FromEnvironment() => new(
        Environment.GetEnvironmentVariable("KVPN_LAB_ADMIN_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_AUDITOR_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_ORGANIZATION") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_AUDIT_PATH") ?? "",
        int.TryParse(Environment.GetEnvironmentVariable("KVPN_LAB_PORT"), out var port) ? port : 5088,
        int.TryParse(Environment.GetEnvironmentVariable("KVPN_LAB_ENGINE_PORT"), out var enginePort) ? enginePort : null,
        Environment.GetEnvironmentVariable("KVPN_LAB_ENGINE_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_CONTROL_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_WEB_ORIGIN") ?? "",
        MachineEndpointSettings.FromEnvironment(),
        Environment.GetEnvironmentVariable("KVPN_LAB_UPDATE_ENROLLMENT_CA_SHA256") ?? "");

    public void Validate()
    {
        if(EngineMode is not (null or "LAB_ONLY" or "ACTIVE_CANDIDATE")||(EngineMode=="ACTIVE_CANDIDATE"&&(DeploymentScope!="PREPRODUCTION_CANDIDATE"||EnginePort is null||ControlToken.Length<32)))throw new InvalidOperationException("Mode du moteur actif explicitement configuré requis");
        if (DeploymentScope is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE") || !ValidIdentityToken(AdminToken) || !ValidIdentityToken(AuditorToken) || AdminToken == AuditorToken ||
            !ValidId(Organization) || string.IsNullOrWhiteSpace(AuditPath) || Port is < 0 or > 65535 ||
            (EnginePort is not null && (EnginePort is < 1 or > 65535 || EngineToken.Length < 32 || EngineToken == AdminToken || EngineToken == AuditorToken)) ||
            (EnginePort is null && EngineToken.Length != 0) ||
            (ControlToken.Length != 0 && (EnginePort is null || ControlToken.Length < 32 || ControlToken == EngineToken || ControlToken == AdminToken || ControlToken == AuditorToken)) ||
            (WebOrigin.Length != 0 && !ValidWebOrigin(WebOrigin)) ||
            UpdateEnrollmentRootSha256 is null ||
            (UpdateEnrollmentRootSha256.Length != 0 && !EngineStatusClient.ValidThumbprint(UpdateEnrollmentRootSha256)) ||
            (Machine is not null && UpdateEnrollmentRootSha256.Length != 0 && Machine.RootCertificateSha256 != UpdateEnrollmentRootSha256) ||
            (AllowedWindowsAdminGroupSid is not null && (DeploymentScope != "PREPRODUCTION_CANDIDATE" || !WindowsAdminLogin.ValidDomainAdminSid(AllowedWindowsAdminGroupSid))))
            throw new InvalidOperationException("LAB_ONLY : définissez deux jetons distincts de 32 caractères minimum, une organisation valide et le chemin d'audit.");
        Machine?.Validate(this);
        AdminHttps?.Validate(this);
        if (NativeGateway is not null)
        {
            if (DeploymentScope != "PREPRODUCTION_CANDIDATE" || AllowedWindowsAdminGroupSid is null || NetworkAccessRoot is null)
                throw new InvalidDataException("API native reservee au candidat Kerberos configure");
            NativeGateway.Validate();
        }
        if(NetworkAccessRoot is not null && (!Path.IsPathFullyQualified(NetworkAccessRoot)||NetworkAccessRoot.StartsWith(@"\\",StringComparison.Ordinal))) throw new InvalidDataException("Racine réseau locale explicite requise");
    }

    private static bool ValidIdentityToken(string token)
    {
        try {
            var bytes = Convert.FromBase64String(token);
            return bytes.Length == 32 && Convert.ToBase64String(bytes) == token && bytes.Distinct().Count() >= 16;
        } catch (FormatException) { return false; }
    }

    public static bool ValidWebOrigin(string origin) => Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
        (uri.Scheme == "http" || uri.Scheme == "https") && uri.Host == "127.0.0.1" && uri.UserInfo.Length == 0 &&
        uri.AbsolutePath == "/" && uri.Query.Length == 0 && uri.Fragment.Length == 0 && origin == uri.GetLeftPart(UriPartial.Authority);

    internal string ExpectedWebOrigin(HttpContext context) => AdminHttps?.IsListener(context) == true ? AdminHttps.WebOrigin : WebOrigin;

    public static bool ValidId(string value) => value.Length is > 0 and <= 64 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

public sealed record Principal(string Name, string Role, string Organization);

// Autorisation fermée par défaut ; l’organisation vient toujours du principal côté serveur.
public static class LabAuthorization
{
    public static IReadOnlyList<string> Permissions { get; } = Array.AsReadOnly<string>(["observe", "simulate.hub.create", "engine.hub.create", "engine.hub.delete", "engine.session.disconnect", "engine.enrollment.create", "engine.port.change", "engine.provider.plan", "engine.provider.connect", "engine.provider.runtime.read", "engine.listeners.read", "engine.listeners.write", "managed.adapter.observe", "managed.adapter.configuration", "managed.adapter.operation", "managed.adapter.enrollment", "managed.adapter.override"]);
    public static bool Allows(Principal principal, string permission) => (principal.Role, permission) switch
    {
        ("admin" or "auditor", "observe" or "managed.adapter.observe") => true,
        ("admin", "managed.adapter.configuration" or "managed.adapter.operation" or "managed.adapter.enrollment" or "managed.adapter.override") => true,
        ("admin", "simulate.hub.create") => true,
        ("admin", "engine.hub.create") => true,
        ("admin", "engine.hub.delete") => true,
        ("admin", "engine.session.disconnect") => true,
        ("admin", "engine.enrollment.create") => true,
        ("admin", "engine.port.change") => true,
        ("admin", "engine.provider.plan" or "engine.provider.connect") => true,
        ("admin", "engine.provider.runtime.read" or "engine.listeners.read" or "engine.listeners.write") => true,
        _ => false
    };
}
public sealed record HubInput(string Id, string Name);
public sealed record PublicCaInput(string CertificateDerBase64);
public sealed record EnrollmentRule(uint FromPort, uint ToPort);
public sealed record EnrollmentInput(string HubId, uint PortId, ushort VlanId, string ClientId, string Mac, string CertificateThumbprint, string CertificateDerBase64, EnrollmentRule[] Acl);
public sealed record EnrollmentResult(string Mode, string Organization, string ClientId, string State, [property: JsonRequired] ulong Revision);
public sealed record EnrollmentEntry(string ClientId, string HubId, uint PortId, string State, ulong Revision, DateTimeOffset UpdatedAt, string? CertificateThumbprint = null);
public sealed record DisconnectInput(string HubId, uint PortId, string Generation,string? Reason=null);
public sealed record ProviderPlanInput(string ProviderId, string Protocol, string Layer, string[] Routes, string[] DnsSuffixes, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SessionTarget? Target = null);
public sealed record Hub(string Id, string Name, string Organization, string State);
public sealed record AuditEvent(DateTimeOffset At, string Actor, string Organization, string Action, string Target, string Result, string CorrelationId,
    Guid? Key = null, string? Fingerprint = null, Hub? Hub = null, EnrollmentEntry? Enrollment = null);
public sealed record MutationRecord(string Actor, string Organization, string Fingerprint, Hub Result);

public sealed class LabState : IDisposable
{
    public UpdateEnrollmentStore UpdateEnrollments { get; }
    private readonly object sync = new();
    private readonly Dictionary<string, Hub> hubs = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, MutationRecord> mutations = new();
    private readonly Dictionary<Guid, (string Actor, string Organization, string Fingerprint)> enrollmentIntents = new();
    private readonly Dictionary<Guid, (string Actor, string Organization, string Fingerprint, string Action)> providerPlanIntents = new();
    private readonly Dictionary<Guid, (string Organization, EnrollmentEntry Entry)> enrollments = new();
    private readonly FileStream journal;
    private readonly string journalPath;
    private readonly Action<string>? auditGuard;
    private bool poisoned;
    public LabState(string auditPath, Action<string>? auditGuard = null, Func<X509Certificate2, bool>? validateUpdateClientCertificate = null, string deploymentScope = "LAB_ONLY",EnrollmentCertificateIdentityPolicy? enrollmentIdentityPolicy=null)
    {
        journalPath = auditPath; this.auditGuard = auditGuard;
        auditGuard?.Invoke(auditPath);
        journal = new FileStream(auditPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            auditGuard?.Invoke(auditPath);
            using var reader = new StreamReader(journal, Encoding.UTF8, true, leaveOpen: true);
            while (reader.ReadLine() is { } line)
            {
                var item = JsonSerializer.Deserialize<AuditEvent>(line) ?? throw new InvalidDataException("Journal invalide.");
                if ((item.Action is "engine.provider.plan" or "engine.provider.connect" or "engine.listeners.write" or "engine.port.change") && item.Result == "intent")
                {
                    if (item.Key is not { } planKey || item.Fingerprint is null || providerPlanIntents.Count >= 10000 ||
                        !providerPlanIntents.TryAdd(planKey, (item.Actor, item.Organization, item.Fingerprint, item.Action)))
                        throw new InvalidDataException("Intention de planification invalide.");
                }
                if (item.Action == "engine.enrollment.create" && item.Result == "intent")
                {
                    if (item.Key is not { } enrollmentKey || item.Fingerprint is null ||
                        !enrollmentIntents.TryAdd(enrollmentKey, (item.Actor, item.Organization, item.Fingerprint)))
                        throw new InvalidDataException("Intention d'enrôlement invalide.");
                    if (item.Enrollment is not null) enrollments.Add(enrollmentKey, (item.Organization, item.Enrollment));
                }
                if (item.Action == "engine.enrollment.observed" && item.Key is { } observedKey && item.Enrollment is not null && enrollments.TryGetValue(observedKey, out var prior) && prior.Organization == item.Organization)
                    enrollments[observedKey] = (item.Organization, item.Enrollment);
                if (item.Action == "engine.enrollment.index" && item.Key is { } indexedKey && item.Enrollment is not null && enrollmentIntents.TryGetValue(indexedKey, out var intent) && intent.Organization == item.Organization)
                    enrollments.Add(indexedKey, (item.Organization, item.Enrollment));
                if (item.Action == "engine.enrollment.identity" && item.Key is { } identityKey && item.Enrollment is not null && enrollments.TryGetValue(identityKey, out var identityPrior) && identityPrior.Organization == item.Organization)
                    enrollments[identityKey] = (item.Organization, item.Enrollment);
                if (item.Action != "hub.create" || item.Result != "accepted") continue;
                if (item.Key is not { } key || item.Fingerprint is null || item.Hub is null ||
                    item.Hub.Organization != item.Organization || mutations.Count >= 10000 || hubs.Count >= 1024)
                    throw new InvalidDataException("Entrée de journal invalide.");
                hubs.Add(item.Organization + "/" + item.Hub.Id, item.Hub);
                mutations.Add(key, new(item.Actor, item.Organization, item.Fingerprint, item.Hub));
            }
            journal.Seek(0, SeekOrigin.End);
            UpdateEnrollments = new UpdateEnrollmentStore(auditPath + ".update-enrollments.jsonl", validateUpdateClientCertificate, auditGuard, deploymentScope,enrollmentIdentityPolicy);
        }
        catch { journal.Dispose(); throw; }
    }
    public void Dispose() { UpdateEnrollments.Dispose(); journal.Dispose(); }

    public Hub[] Hubs(string organization)
    {
        lock (sync) return hubs.Values.Where(x => x.Organization == organization).ToArray();
    }

    public bool Audit(Principal? actor, string action, string target, string result, string correlationId)
    {
        lock (sync) return Append(new(DateTimeOffset.UtcNow, actor?.Name ?? "anonymous", actor?.Organization ?? "", action, target, result, correlationId));
    }

    public int BeginEnrollment(Principal actor, Guid key, string fingerprint, string target, string correlationId, string? hubId = null, uint portId = 0, string? certificateThumbprint = null)
    {
        lock (sync)
        {
            if (providerPlanIntents.ContainsKey(key)) return 409;
            if (enrollmentIntents.TryGetValue(key, out var previous))
            {
                if (previous != (actor.Name, actor.Organization, fingerprint)) return 409;
                if (!IndexEnrollment(actor, key, target, hubId, portId, correlationId, certificateThumbprint)) return 503;
                return Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.create", target, "retry", correlationId)) ? 200 : 503;
            }
            if (enrollmentIntents.Count >= 10000) return 429;
            var entry = hubId is null ? null : new EnrollmentEntry(target, hubId, portId, "requested", 0, DateTimeOffset.UtcNow, certificateThumbprint);
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.create", target, "intent", correlationId, key, fingerprint, Enrollment: entry))) return 503;
            enrollmentIntents.Add(key, (actor.Name, actor.Organization, fingerprint));
            if (entry is not null) enrollments.Add(key, (actor.Organization, entry));
            return 200;
        }
    }

    public int BeginProviderPlan(Principal actor, Guid key, string fingerprint, string target, string correlationId, string action) =>
        BeginProviderPlan(actor, key, fingerprint, target, correlationId, action, out _);

    public int CheckPortChange(Principal actor, Guid key, string fingerprint, string target, string correlationId)
    {
        lock (sync) {
            if (!providerPlanIntents.TryGetValue(key, out var prior) || prior != (actor.Name, actor.Organization, fingerprint, "engine.port.change")) return 409;
            return Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.port.change", target, "confirm_intent", correlationId)) ? 200 : 503;
        }
    }

    public int BeginProviderPlan(Principal actor, Guid key, string fingerprint, string target, string correlationId, string action, out bool retry)
    {
        lock (sync)
        {
            retry = false;
            if (mutations.ContainsKey(key) || enrollmentIntents.ContainsKey(key)) return 409;
            if (providerPlanIntents.TryGetValue(key, out var prior))
            {
                var result = prior == (actor.Name, actor.Organization, fingerprint, action) ? "retry" : "replay_conflict";
                if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, action, target, result, correlationId))) return 503;
                retry = result == "retry";
                return retry ? 200 : 409;
            }
            if (providerPlanIntents.Count >= 10000) return 429;
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, action, target, "intent", correlationId, key, fingerprint))) return 503;
            providerPlanIntents.Add(key, (actor.Name, actor.Organization, fingerprint, action));
            return 200;
        }
    }

    public bool ObserveEnrollment(Principal actor, Guid key, EnrollmentResult result, string correlationId)
    {
        lock (sync)
        {
            if (!enrollments.TryGetValue(key, out var prior) || prior.Organization != actor.Organization) return true;
            // A request is not evidence of application. A replay of the request
            // must not overwrite an already confirmed state or its revision.
            if (result.State == "requested" && prior.Entry.State == "applied") return true;
            if (result.State == "requested" && prior.Entry.Revision != 0 && result.Revision != prior.Entry.Revision) return false;
            if (result.State == "applied" && prior.Entry.Revision != 0 &&
                (prior.Entry.State == "applied" ? result.Revision < prior.Entry.Revision : result.Revision <= prior.Entry.Revision)) return false;
            var entry = prior.Entry with { State = result.State, Revision = result.Revision, UpdatedAt = DateTimeOffset.UtcNow };
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.observed", entry.ClientId, result.State, correlationId, key, Enrollment: entry))) return false;
            enrollments[key] = (actor.Organization, entry);
            return true;
        }
    }

    public EnrollmentEntry[] Enrollments(string organization)
    {
        lock (sync) return enrollments.Values.Where(x => x.Organization == organization).Select(x => x.Entry).ToArray();
    }

    internal T WithEnrollments<T>(string organization, Func<EnrollmentEntry[], T> operation)
    {
        lock (sync)
        {
            if (poisoned) throw new IOException("Audit indisponible.");
            return operation(enrollments.Values.Where(x => x.Organization == organization).Select(x => x.Entry).ToArray());
        }
    }

    private bool IndexEnrollment(Principal actor, Guid key, string target, string? hubId, uint portId, string correlationId, string? certificateThumbprint)
    {
        if (enrollments.TryGetValue(key, out var existing)) {
            if (existing.Entry.CertificateThumbprint is not null || certificateThumbprint is null) return true;
            var indexed = existing.Entry with { CertificateThumbprint = certificateThumbprint };
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.identity", target, "indexed", correlationId, key, Enrollment: indexed))) return false;
            enrollments[key] = (actor.Organization, indexed); return true;
        }
        if (hubId is null) return true;
        var entry = new EnrollmentEntry(target, hubId, portId, "requested", 0, DateTimeOffset.UtcNow, certificateThumbprint);
        if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.index", target, "intent", correlationId, key, Enrollment: entry))) return false;
        enrollments.Add(key, (actor.Organization, entry));
        return true;
    }

    public int CheckEnrollment(Principal actor, Guid key, string fingerprint, string target, string correlationId, string? hubId = null, uint portId = 0, string? certificateThumbprint = null)
    {
        lock (sync)
        {
            if (!enrollmentIntents.TryGetValue(key, out var previous) || previous != (actor.Name, actor.Organization, fingerprint)) return 409;
            if (!IndexEnrollment(actor, key, target, hubId, portId, correlationId, certificateThumbprint)) return 503;
            return Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "engine.enrollment.confirm", target, "intent", correlationId)) ? 200 : 503;
        }
    }

    private bool Append(AuditEvent entry)
    {
        try
        {
            if (poisoned) return false;
            auditGuard?.Invoke(journalPath);
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + "\n");
            journal.Write(bytes);
            journal.Flush(flushToDisk: true);
            return true;
        }
        catch (IOException) { poisoned = true; return false; }
        catch (UnauthorizedAccessException) { poisoned = true; return false; }
        catch (InvalidDataException) { poisoned = true; return false; }
        catch (System.Security.SecurityException) { poisoned = true; return false; }
    }

    public (int Status, Hub? Result) Create(Principal actor, Guid key, string reason, HubInput input, string correlationId)
    {
        lock (sync)
        {
            if (providerPlanIntents.ContainsKey(key)) return (409, null);
            var requestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { input.Id, input.Name, reason }));
            var fingerprint = Convert.ToHexString(SHA256.HashData(requestBytes));
            if (mutations.TryGetValue(key, out var prior))
            {
                if (prior.Actor != actor.Name || prior.Organization != actor.Organization || prior.Fingerprint != fingerprint)
                {
                    Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "replay_conflict", correlationId));
                    return (409, null);
                }
                if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "idempotent_replay", correlationId)))
                    return (503, null);
                return (200, prior.Result);
            }
            var scopedId = actor.Organization + "/" + input.Id;
            if (hubs.ContainsKey(scopedId))
            {
                Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "conflict", correlationId));
                return (409, null);
            }
            if (hubs.Count >= 1024 || mutations.Count >= 10000)
            {
                Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "quota", correlationId));
                return (429, null);
            }
            var hub = new Hub(input.Id, input.Name, actor.Organization, "simulated");
            // The audit write happens before state mutation; an unavailable audit fails closed.
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "accepted", correlationId, key, fingerprint, hub)))
                return (503, null);
            hubs.Add(scopedId, hub);
            mutations.Add(key, new(actor.Name, actor.Organization, fingerprint, hub));
            return (201, hub);
        }
    }

    public string[] ReadAudit(string organization)
    {
        lock (sync)
        {
            journal.Seek(0, SeekOrigin.Begin);
            using var reader = new StreamReader(journal, Encoding.UTF8, true, leaveOpen: true);
            var lines = new Queue<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Enqueue(line);
                if (lines.Count > 500) lines.Dequeue();
            }
            journal.Seek(0, SeekOrigin.End);
            return lines.Where(line =>
            {
                try { return JsonSerializer.Deserialize<AuditEvent>(line)?.Organization == organization; }
                catch (JsonException) { return false; }
            }).ToArray();
        }
    }
}

public static class ControlApi
{
    private static bool SameToken(string candidate, string expected)
    {
        var left = Encoding.UTF8.GetBytes(candidate);
        var right = Encoding.UTF8.GetBytes(expected);
        return left.Length == right.Length && CryptographicOperations.FixedTimeEquals(left, right);
    }

    public static WebApplication Build(string[] args, LabSettings settings, TimeProvider? clock = null, UpdateStore? updateStore = null, UpdateMachineJournal? machineJournal = null, string? webRoot = null, bool windowsService = false, Action<string>? auditGuard = null, MachineUpdateDelivery? machineUpdateDelivery = null, MachineInventoryStore? inventory = null, string windowsServiceName = "KermariaVpnControlApiLab", UpdateRenewalService? renewal = null, Func<NetworkAccessStore,string,NetworkGrantAuthority>? networkAuthorityFactory = null)
    {
        settings.Validate();
        var machine = settings.Machine is null ? null : MachineEndpoint.Load(settings.Machine);
        var rootHash = settings.UpdateEnrollmentRootSha256.Length != 0 ? settings.UpdateEnrollmentRootSha256 : settings.Machine?.RootCertificateSha256;
        var enrollmentRoot = rootHash is null ? null : MachineEndpoint.LoadTrustedRoot(rootHash);
        var builder = windowsService
            ? WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory })
            : WebApplication.CreateBuilder(args);
        if (windowsService) builder.Services.AddWindowsService(options => options.ServiceName = windowsServiceName);
        if (settings.AllowedWindowsAdminGroupSid is not null)
            builder.Services.AddAuthentication().AddNegotiate();
        var adminCertificate = settings.AdminHttps?.LoadCertificate();
        var nativeCertificate = settings.NativeGateway?.Certificate(StoreName.My, settings.NativeGateway.ServerCertificateSha256, true);
        var nativeClientRoot = settings.NativeGateway?.Certificate(StoreName.Root, settings.NativeGateway.ClientRootSha256, false);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, settings.Port);
            if (settings.AdminHttps is { } admin)
                options.Listen(IPAddress.Parse(admin.Address), admin.Port, listener => {
                    listener.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1;
                    listener.UseHttps(adminCertificate!);
                });
            machine?.Configure(options);
            if (settings.NativeGateway is { } native) native.Configure(options, nativeCertificate!, nativeClientRoot!);
            options.Limits.MaxRequestBodySize = 8192;
        });
        builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow);
        var app = builder.Build();
        if (machine?.ManagedAdapters is not null) app.UseWebSockets();
        if (adminCertificate is not null) app.Lifetime.ApplicationStopped.Register(adminCertificate.Dispose);
        if (nativeCertificate is not null) app.Lifetime.ApplicationStopped.Register(nativeCertificate.Dispose);
        if (nativeClientRoot is not null) app.Lifetime.ApplicationStopped.Register(nativeClientRoot.Dispose);
        if (settings.AdminHttps is { } networkAdmin) app.Use(async (context, next) => {
            if (networkAdmin.IsListener(context) && !networkAdmin.Allows(context)) { context.Response.StatusCode = 403; return; }
            await next();
        });
        var staticRoot = webRoot ?? Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (Directory.Exists(staticRoot)) {
            var files = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(Path.GetFullPath(staticRoot));
            app.Lifetime.ApplicationStopped.Register(files.Dispose);
            // La console est servie uniquement sur le listener local d'administration.
            app.UseWhen(context => (machine is null || !machine.IsListener(context)) && !context.Request.Path.StartsWithSegments("/api") && !context.Request.Path.StartsWithSegments("/machine"), local => {
                local.UseDefaultFiles(new DefaultFilesOptions { FileProvider = files });
                local.UseStaticFiles(new StaticFileOptions { FileProvider = files, OnPrepareResponse = response => {
                    response.Context.Response.Headers.CacheControl = "no-store";
                    response.Context.Response.Headers.XContentTypeOptions = "nosniff";
                } });
            });
        }
        if (machine is not null) app.Lifetime.ApplicationStopped.Register(machine.Dispose);
        var engine = new EngineStatusClient(settings, clock);
        app.Lifetime.ApplicationStopped.Register(engine.Dispose);
        var state = new LabState(settings.AuditPath, auditGuard, enrollmentRoot is null ? null :
            certificate => MachineEndpoint.ValidateChain(certificate, enrollmentRoot, null, "1.3.6.1.5.5.7.3.2"), settings.DeploymentScope,settings.Machine?.AdcsEnrollment?.CreatePolicy());
        var sessions = new AdminSessions(clock ?? TimeProvider.System);
        NetworkGrantAuthority? networkAuthority=null;
        ManagedNativeApi? managedNative = null;
        if (settings.NativeGateway is { } nativeSettings)
        {
            managedNative = new ManagedNativeApi(nativeSettings, settings.Organization);
            app.Lifetime.ApplicationStopped.Register(managedNative.Dispose);
            app.Use(async (context, next) =>
            {
                if (!nativeSettings.IsListener(context)) { await next(context); return; }
                context.Response.Headers.CacheControl = "no-store";
                await managedNative.HandleMachine(context, networkAuthority, state, Guid.NewGuid().ToString("N"), clock ?? TimeProvider.System);
            });
        }
        app.Lifetime.ApplicationStopped.Register(state.Dispose);
        if (enrollmentRoot is not null) app.Lifetime.ApplicationStopped.Register(enrollmentRoot.Dispose);
        // Le listener mTLS machine est traité avant le middleware d'authentification Windows.
        if (machine is not null) app.Use(async (context, next) => {
            if (!machine.IsListener(context)) { await next(context); return; }
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            var correlation = Guid.NewGuid().ToString("N");
            context.Items["correlation"] = correlation;
            context.Items["deploymentScope"] = settings.DeploymentScope;
            await machine.Handle(context, settings.Organization, engine, state, correlation, machineJournal, updateStore, machineUpdateDelivery, inventory, clock ?? TimeProvider.System, renewal, networkAuthority);
        });
        if (settings.AllowedWindowsAdminGroupSid is not null) app.UseAuthentication();
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            var correlation = Guid.NewGuid().ToString("N");
            context.Items["correlation"] = correlation;
            context.Items["deploymentScope"] = settings.DeploymentScope;
            if (context.Request.Path.StartsWithSegments("/machine")) { context.Response.StatusCode = 404; return; }
            if (context.Request.Path == ManagedNativeApi.CapabilitiesPath || context.Request.Path == ManagedNativeApi.UserPath)
            {
                if (managedNative is null || settings.AdminHttps?.IsListener(context) != true) { context.Response.StatusCode = 404; return; }
                await managedNative.HandleUser(context, networkAuthority, state, correlation, clock ?? TimeProvider.System); return;
            }
            if(context.Request.Path==WindowsNetworkLogin.Path) {
                if(settings.AllowedWindowsAdminGroupSid is null){context.Response.StatusCode=404;return;}
                await WindowsNetworkLogin.Handle(context,networkAuthority,state,settings.Organization,correlation,clock??TimeProvider.System);return;
            }
            if (context.Request.Path == "/deployment.json") {
                if (!HttpMethods.IsGet(context.Request.Method)) { context.Response.StatusCode = 405; return; }
                await context.Response.WriteAsJsonAsync(new { schema = 1, mode = settings.DeploymentScope, windowsAuthentication = settings.AllowedWindowsAdminGroupSid is not null });
                return;
            }
            var auth = context.Request.Headers.Authorization.ToString();
            var candidate = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : "";
            Principal? bearer = SameToken(candidate, settings.AdminToken) ? new("lab-admin", "admin", settings.Organization) :
                SameToken(candidate, settings.AuditorToken) ? new("lab-auditor", "auditor", settings.Organization) : null;
            string expectedOrigin = settings.ExpectedWebOrigin(context);
            bool originOk = expectedOrigin.Length != 0 && context.Request.Headers.Origin.Count == 1 &&
                context.Request.Headers.Origin.ToString() == expectedOrigin &&
                (expectedOrigin.StartsWith("https://", StringComparison.Ordinal) == context.Request.IsHttps);
            const string cookieName = "kvpn_admin_session";
            var cookie = context.Request.Cookies[cookieName];
            bool windowsLogin = context.Request.Path == "/api/v1/admin-session/windows-login";
            if (context.Request.Path == "/api/v1/admin-session/login" || windowsLogin) {
                if (windowsLogin && settings.AllowedWindowsAdminGroupSid is null) { context.Response.StatusCode = 404; return; }
                if (!HttpMethods.IsPost(context.Request.Method) || !originOk || context.Request.Headers["X-KVPN-Login"] != "1") {
                    state.Audit(null, "admin.session.login", "", "forbidden", correlation); context.Response.StatusCode = 403; return;
                }
                if (windowsLogin) {
                    var result = await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
                    if (!result.Succeeded || result.Principal?.Identity?.IsAuthenticated != true) {
                        state.Audit(null, "admin.session.windows-login", "", "unauthorized", correlation);
                        await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme); return;
                    }
                    bearer = WindowsAdminLogin.Authorize(result.Principal, settings.AllowedWindowsAdminGroupSid!, settings.Organization);
                    if (bearer is null) {
                        state.Audit(null, "admin.session.windows-login", "", "forbidden", correlation); context.Response.StatusCode = 403; return;
                    }
                }
                if (bearer is null) { state.Audit(null, "admin.session.login", "", "unauthorized", correlation); context.Response.StatusCode = 401; return; }
                if (!state.Audit(bearer, windowsLogin ? "admin.session.windows-login" : "admin.session.login", "", "accepted", correlation)) { context.Response.StatusCode = 503; return; }
                var created = sessions.Create(bearer);
                if (created is null) { context.Response.StatusCode = 503; return; }
                sessions.Revoke(cookie);
                context.Response.Cookies.Append(cookieName, created.Value.Cookie, new CookieOptions { HttpOnly = true, Secure = context.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/", Expires = created.Value.Value.Expires, IsEssential = true });
                await context.Response.WriteAsJsonAsync(new { mode = settings.DeploymentScope, csrf = created.Value.Value.Csrf, expiresAt = created.Value.Value.Expires }); return;
            }
            var session = sessions.Find(cookie);
            // L'accès Bearer historique reste réservé aux clients non navigateur, sans Origin ni cookie.
            Principal? principal = session?.Principal ?? (cookie is null && !context.Request.Headers.ContainsKey("Origin") ? bearer : null);
            if (principal is null)
            {
                state.Audit(null, "access", context.Request.Path, "unauthorized", correlation);
                context.Response.StatusCode = 401;
                return;
            }
            context.Items["principal"] = principal;
            if (session is not null && !HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method) &&
                (!originOk || !AdminSessions.Same(context.Request.Headers["X-KVPN-CSRF"].ToString(), session.Csrf))) {
                state.Audit(principal, "admin.session.csrf", context.Request.Path, "forbidden", correlation); context.Response.StatusCode = 403; return;
            }
            if (HttpMethods.IsGet(context.Request.Method) && !LabAuthorization.Allows(principal, "observe"))
            {
                state.Audit(principal, "access", context.Request.Path, "forbidden", correlation);
                context.Response.StatusCode = 403;
                return;
            }
            if (!state.Audit(principal, "api.request.start", context.Request.Path, "accepted", correlation))
            {
                context.Response.StatusCode = 503;
                return;
            }
            if (context.Request.Path == "/api/v1/admin-session" && HttpMethods.IsGet(context.Request.Method)) {
                if (session is null) { context.Response.StatusCode = 401; return; }
                await context.Response.WriteAsJsonAsync(new { mode = settings.DeploymentScope, csrf = session.Csrf, expiresAt = session.Expires }); return;
            }
            if (context.Request.Path == "/api/v1/admin-session/logout" && HttpMethods.IsPost(context.Request.Method)) {
                if (session is null) { context.Response.StatusCode = 401; return; }
                if (!state.Audit(principal, "admin.session.logout", "", "revoked", correlation)) { context.Response.StatusCode = 503; return; }
                sessions.Revoke(cookie);
                context.Response.Cookies.Delete(cookieName, new CookieOptions { HttpOnly = true, Secure = context.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/" });
                context.Response.StatusCode = 204; return;
            }
            await next(context);
            state.Audit(principal, "api.request", context.Request.Path, context.Response.StatusCode.ToString(), correlation);
        });

        ListenerEndpoints.Map(app, state, engine);
        UpdateAdminEndpoints.Map(app, updateStore, state, clock ?? TimeProvider.System, machineJournal, inventory);
        if (machine?.ManagedAdapters is { } managedAdapters)
            ManagedAdapterAdminEndpoints.Map(app, managedAdapters, state, clock ?? TimeProvider.System, settings.Machine);
        app.MapGet("/api/v1/native/status", async (HttpContext c) =>
        {
            if (!LabAuthorization.Allows((Principal)c.Items["principal"]!, "observe")) return Results.StatusCode(403);
            if (managedNative is null) return Results.Json(new { ready = false, state = "unconfigured" }, statusCode: 503);
            try { return Results.Ok(await managedNative.AdminStatus(c.RequestAborted)); }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or InvalidDataException)
            { return Results.Json(new { ready = false, state = "unavailable" }, statusCode: 503); }
        });
        var networkStore=NetworkAccessEndpoints.Map(app, state, settings.Organization, clock ?? TimeProvider.System, settings.NetworkAccessRoot);
        if(networkStore is not null && settings.NetworkAccessRoot is not null && networkAuthorityFactory is not null) {
            try { networkAuthority=networkAuthorityFactory(networkStore,settings.NetworkAccessRoot); app.Lifetime.ApplicationStopped.Register(networkAuthority.Dispose); }
            catch(Exception error) when(error is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException or ArgumentException) { app.Logger.LogError("Network grant authority unavailable: {Type}",error.GetType().Name); }
        }
        UpdateEnrollmentEndpoints.Map(app, state, clock ?? TimeProvider.System,
            machine is { FreshCrlEnabled: true } ? machine.VerifyFreshEnrollmentCrlAsync : null);
        app.MapGet("/api/v1/health", async (HttpContext c) => { var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted); return Results.Ok(new { mode = settings.DeploymentScope, engineState = snapshot is null ? "unavailable" : "available", apiState = "available" }); });
        // Des droits calculés côté serveur, sans les confondre avec la disponibilité réelle du moteur.
        app.MapGet("/api/v1/capabilities", (HttpContext c) =>
        {
            var p = (Principal)c.Items["principal"]!;
            return Results.Ok(new { mode = settings.DeploymentScope, organization = p.Organization, role = p.Role,
                permissions = LabAuthorization.Permissions.Where(permission => LabAuthorization.Allows(p, permission) && (permission.StartsWith("managed.adapter.", StringComparison.Ordinal)
                    ? machine?.ManagedAdapters is not null
                    : settings.EngineMode != "ACTIVE_CANDIDATE" || permission is "observe" or "engine.session.disconnect" or "engine.listeners.read" or "engine.listeners.write")),
                engineReadConfigured = settings.EnginePort is not null,
                engineControlConfigured = settings.EnginePort is not null && settings.ControlToken.Length != 0 });
        });
        app.MapGet("/api/v1/engine/status", async (HttpContext c) => { var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted); return snapshot is null ? Results.StatusCode(503) : Results.Ok(snapshot); });
        app.MapGet("/api/v1/engine/providers", async (HttpContext c) => { var inventory = await engine.ReadProviders(((Principal)c.Items["principal"]!).Organization, c.RequestAborted); return inventory is null ? Results.StatusCode(503) : Results.Ok(inventory); });
        app.MapGet("/api/v1/engine/provider-authority", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            const string action = "engine.provider.authority.read";
            if (!LabAuthorization.Allows(principal, "engine.provider.plan"))
                return state.Audit(principal, action, "", "forbidden", correlation) ? Results.StatusCode(403) : Results.StatusCode(503);
            if (c.Request.Query.Count != 0) return Results.BadRequest();
            if (!state.Audit(principal, action, "", "intent", correlation)) return Results.StatusCode(503);
            var evidence = await engine.ReadProviderAuthority(principal.Organization, c.RequestAborted);
            var current = evidence is not null && evidence.IsCurrent((clock ?? TimeProvider.System).GetUtcNow());
            if (!state.Audit(principal, action, "", current ? "observed" : "unavailable", correlation)) return Results.StatusCode(503);
            c.Response.Headers.CacheControl = "no-store";
            return current ? Results.Ok(evidence) : Results.StatusCode(503);
        });
        app.MapGet("/api/v1/engine/provider-runtime", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            const string action = "engine.provider.runtime.read";
            c.Response.Headers["X-Correlation-ID"] = correlation;
            if (!LabAuthorization.Allows(principal, action))
                return state.Audit(principal, action, "", "forbidden", correlation) ? Results.StatusCode(403) : Results.StatusCode(503);
            if (c.Request.Query.Count != 0)
                return state.Audit(principal, action, "", "invalid_request", correlation) ? Results.BadRequest() : Results.StatusCode(503);
            if (!state.Audit(principal, action, "", "intent", correlation)) return Results.StatusCode(503);
            var evidence = await engine.ReadProviderRuntime(principal.Organization, c.RequestAborted);
            var current = evidence is not null && evidence.IsCurrent((clock ?? TimeProvider.System).GetUtcNow());
            if (!state.Audit(principal, action, "", current ? "observed" : "unavailable", correlation)) return Results.StatusCode(503);
            c.Response.Headers.CacheControl = "no-store";
            return current ? Results.Ok(evidence) : Results.Json(new { mode = "LAB_ONLY", organization = principal.Organization,
                result = "unavailable", reason = "provider_runtime_unavailable", fallback = false }, statusCode: 503);
        });
        app.MapGet("/api/v1/engine/provider-planning-evidence", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            const string action = "engine.provider.plan.evidence";
            if (!LabAuthorization.Allows(principal, "engine.provider.plan"))
                return state.Audit(principal, action, "", "forbidden", correlation) ? Results.StatusCode(403) : Results.StatusCode(503);
            if (c.Request.Query.Count != 0) return Results.BadRequest();
            if (!state.Audit(principal, action, "", "intent", correlation)) return Results.StatusCode(503);
            var evidence = await engine.ReadProviderPlanningEvidence(principal.Organization, c.RequestAborted);
            if (!state.Audit(principal, action, "", evidence is null ? "unavailable" : "observed", correlation)) return Results.StatusCode(503);
            return evidence is null || !evidence.IsCurrent((clock ?? TimeProvider.System).GetUtcNow()) ? Results.StatusCode(503) : Results.Ok(evidence);
        });
        app.MapGet("/api/v1/engine/effective-l3", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            if (principal.Role != "admin") { state.Audit(principal, "engine.l3.read", "", "forbidden", correlation); return Results.StatusCode(403); }
            var hub = c.Request.Query["hubId"].ToString();
            var portText = c.Request.Query["portId"].ToString();
            var certificate = c.Request.Query["certificateSha256"].ToString();
            var revision = c.Request.Query["revision"].ToString();
            var generation = c.Request.Query["generation"].ToString();
            if (!LabSettings.ValidId(hub) || !uint.TryParse(portText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var port) || port == 0 ||
                port.ToString(System.Globalization.CultureInfo.InvariantCulture) != portText ||
                !EngineStatusClient.ValidThumbprint(certificate) || !EngineStatusClient.ValidGeneration(generation) ||
                !ulong.TryParse(revision, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var revisionValue) ||
                revisionValue == 0 || revisionValue.ToString(System.Globalization.CultureInfo.InvariantCulture) != revision)
                return Results.BadRequest();
            var result = await engine.ReadEffectiveL3(principal.Organization, hub, port, certificate, revision, generation, c.RequestAborted);
            state.Audit(principal, "engine.l3.read", hub + "/" + portText, result.Status == 200 ? "observed" : "unavailable", correlation);
            return result.Status == 200 ? Results.Ok(result.Result) : Results.StatusCode(result.Status);
        });
        app.MapGet("/api/v1/engine/effective-sessions", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            if (principal.Role != "admin")
            {
                state.Audit(principal, "engine.l3.sessions.read", "", "forbidden", correlation);
                return Results.StatusCode(403);
            }
            var sessions = await engine.ReadEffectiveSessions(principal.Organization, c.RequestAborted);
            state.Audit(principal, "engine.l3.sessions.read", "", sessions is null ? "unavailable" : "observed", correlation);
            c.Response.Headers.CacheControl = "no-store";
            return sessions is null ? Results.StatusCode(503) : Results.Ok(sessions);
        });
        app.MapGet("/api/v1/engine/hubs", async (HttpContext c) =>
        {
            var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted);
            return snapshot is null ? Results.StatusCode(503) : Results.Ok(new { mode = "LAB_ONLY", source = "engine", organization = snapshot.Organization, hubs = snapshot.Hubs });
        });
        app.MapGet("/api/v1/engine/hub-protocols", async (HttpContext c) =>
        {
            var principal = (Principal)c.Items["principal"]!;
            if (principal.Role != "admin") return Results.StatusCode(403);
            var evidence = await engine.ReadHubProtocols(principal.Organization, c.RequestAborted);
            c.Response.Headers.CacheControl = "no-store";
            return evidence is null ? Results.StatusCode(503) : Results.Ok(evidence);
        });        app.MapGet("/api/v1/engine/ports", async (HttpContext c) =>
        {
            var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted);
            return snapshot is null ? Results.StatusCode(503) : Results.Ok(new { mode = "LAB_ONLY", source = "engine", organization = snapshot.Organization, ports = snapshot.Hubs.SelectMany(h => h.Ports.Select(p => new { hubId = h.Id, p.Id, p.State })) });
        });
        app.MapGet("/api/v1/engine/statistics", async (HttpContext c) =>
        {
            var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted);
            return snapshot is null ? Results.StatusCode(503) : Results.Ok(new { mode = "LAB_ONLY", source = "engine_snapshot", organization = snapshot.Organization, hubs = snapshot.Hubs.Length, ports = snapshot.Hubs.Sum(h => h.Ports.Length), connectedPorts = snapshot.Hubs.Sum(h => h.Ports.Count(p => p.State == "connected")), sessions = snapshot.Sessions.Length });
        });
        app.MapGet("/api/v1/cluster", () => Results.Ok(new { mode = "LAB_ONLY", state = "unknown", nodes = Array.Empty<object>() }));
        app.MapGet("/api/v1/sessions", async (HttpContext c) => { var snapshot = await engine.Read(((Principal)c.Items["principal"]!).Organization, c.RequestAborted); return snapshot is null ? Results.StatusCode(503) : Results.Ok(new { mode = "LAB_ONLY", source = "engine", organization = snapshot.Organization, engineState = "available", sessions = snapshot.Sessions }); });
        app.MapGet("/api/v1/hubs", (HttpContext c) =>
        {
            var p = (Principal)c.Items["principal"]!;
            return Results.Ok(new { mode = "LAB_ONLY", organization = p.Organization, hubs = state.Hubs(p.Organization) });
        });
        app.MapGet("/api/v1/hubs/{id}", (HttpContext c, string id) =>
        {
            var p = (Principal)c.Items["principal"]!;
            var hub = state.Hubs(p.Organization).FirstOrDefault(h => h.Id == id);
            return hub is null ? Results.NotFound() : Results.Ok(hub);
        });
        app.MapGet("/api/v1/enrollments", async (HttpContext c) => {
            var p = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(p, "observe")) return Results.StatusCode(403);
            c.Response.Headers.CacheControl = "no-store";
            var snapshot = await engine.Read(p.Organization, c.RequestAborted);
            var effective = snapshot is null ? null : await engine.ReadEffectiveSessions(p.Organization, c.RequestAborted);
            var targets = effective is null ? null : await engine.ReadTargets(p.Organization, c.RequestAborted);
            var entries = state.Enrollments(p.Organization);
            var items = entries.Select(e => new {
                e.ClientId, e.HubId, e.PortId, lastConfirmedState = e.State, e.Revision, e.UpdatedAt,
                portSession = snapshot is null ? "unavailable" : snapshot.Sessions.Any(s => s.HubId == e.HubId && s.PortId == e.PortId) ? "connected" : "not_observed",
                clientSession = ClientSession(e, entries, snapshot, effective, targets)
            });
            return Results.Ok(new { mode = "LAB_ONLY", organization = p.Organization, engineState = snapshot is null ? "unavailable" : "available", enrollments = items });
        });
        app.MapGet("/api/v1/audit", (HttpContext c) =>
        {
            var p = (Principal)c.Items["principal"]!;
            try { return Results.Ok(new { mode = "LAB_ONLY", entries = state.ReadAudit(p.Organization) }); }
            catch (IOException) { return Results.StatusCode(503); }
            catch (UnauthorizedAccessException) { return Results.StatusCode(503); }
        });
        app.MapGet("/api/v1/engine/session-targets", async (HttpContext c) => {
            var p = (Principal)c.Items["principal"]!;
            var correlation = (string)c.Items["correlation"]!;
            if (!LabAuthorization.Allows(p, "engine.session.disconnect")) { state.Audit(p, "engine.session.targets", "", "forbidden", correlation); return Results.StatusCode(403); }
            if (!state.Audit(p, "engine.session.targets", "", "intent", correlation)) return Results.StatusCode(503);
            var targets = await engine.ReadTargets(p.Organization, c.RequestAborted);
            state.Audit(p, "engine.session.targets", "", targets is null ? "unavailable" : "ok", correlation);
            return targets is null ? Results.StatusCode(503) : Results.Ok(targets);
        });
        app.MapPost("/api/v1/enrollments/validate-ca", (Func<HttpContext, Task<IResult>>)(c => ValidateCa(c, state)));
        app.MapPost("/api/v1/enrollments", (Func<HttpContext, Task<IResult>>)(c => Enroll(c, state, engine, false)));
        app.MapPost("/api/v1/enrollments/confirm", (Func<HttpContext, Task<IResult>>)(c => Enroll(c, state, engine, true)));
        PortChangeEndpoints.Map(app, state, engine);
        app.MapPost("/api/v1/engine/sessions/disconnect", (Func<HttpContext, Task<IResult>>)(c => DisconnectEngineSession(c, state, engine)));
        app.MapPost("/api/v1/engine/providers/plan", (Func<HttpContext, Task<IResult>>)(c => PlanProvider(c, state, engine, false)));
        app.MapPost("/api/v1/engine/providers/connect", (Func<HttpContext, Task<IResult>>)(c => PlanProvider(c, state, engine, true)));
        app.MapPost("/api/v1/engine/hubs", (Func<HttpContext, Task<IResult>>)(c => ChangeEngineHub(c, state, engine, false)));
        app.MapPost("/api/v1/engine/hubs/delete", (Func<HttpContext, Task<IResult>>)(c => ChangeEngineHub(c, state, engine, true)));
        app.MapPost("/api/v1/hubs", (Func<HttpContext, Task<IResult>>)(c => CreateHub(c, state)));
        return app;
    }

    private static string ClientSession(EnrollmentEntry entry, EnrollmentEntry[] entries, EngineSnapshot? snapshot, EffectiveSessions? effective, SessionTargets? targets)
    {
        if (snapshot is null || effective is null || targets is null || entry.CertificateThumbprint is null) return "unavailable";
        var port = snapshot.Sessions.FirstOrDefault(s => s.HubId == entry.HubId && s.PortId == entry.PortId);
        var session = effective.Sessions.FirstOrDefault(s => s.HubId == entry.HubId && s.PortId == entry.PortId);
        var target = targets.Sessions.FirstOrDefault(s => s.HubId == entry.HubId && s.PortId == entry.PortId);
        if (port is null && session is null && target is null) return "not_observed";
        if (port is null || session is null || target is null || session.CertificateThumbprint is null || session.Generation != target.Generation) return "unavailable";
        if (session.CertificateThumbprint != entry.CertificateThumbprint) return "not_observed";
        if (entries.Where(e => e.HubId == entry.HubId && e.PortId == entry.PortId && e.CertificateThumbprint == entry.CertificateThumbprint).Select(e => e.ClientId).Distinct(StringComparer.Ordinal).Count() != 1) return "unavailable";
        return "connected";
    }

    public static async Task<IResult> ValidateCa(HttpContext c, LabState state)
    {
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        const string action = "enrollment.ca.validate";
        IResult Finish(string result, IResult response) =>
            state.Audit(p, action, "", result, correlation) ? response : Results.StatusCode(503);
        if (!state.Audit(p, action, "", "attempt", correlation)) return Results.StatusCode(503);
        if (!LabAuthorization.Allows(p, "engine.enrollment.create")) return Finish("forbidden", Results.StatusCode(403));
        if (!c.Request.HasJsonContentType()) return Finish("invalid_content_type", Results.StatusCode(415));
        PublicCaInput? input;
        try { input = await JsonSerializer.DeserializeAsync<PublicCaInput>(c.Request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }, c.RequestAborted); }
        catch (JsonException) { return Finish("invalid_json", Results.BadRequest()); }
        try
        {
            if (input?.CertificateDerBase64 is not { Length: > 0 and <= 6000 } encoded || encoded.Any(char.IsWhiteSpace)) return Finish("invalid_certificate", Results.BadRequest());
            var der = Convert.FromBase64String(encoded);
            using var ca = X509CertificateLoader.LoadCertificate(der);
            if (Convert.ToBase64String(der) != encoded || !ca.RawData.AsSpan().SequenceEqual(der) || ca.HasPrivateKey ||
                !ca.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) ||
                DateTime.UtcNow < ca.NotBefore.ToUniversalTime() || DateTime.UtcNow >= ca.NotAfter.ToUniversalTime()) return Finish("invalid_certificate", Results.BadRequest());
            return Finish("valid", Results.Ok(new { mode = "LAB_ONLY", sha256 = Convert.ToHexString(SHA256.HashData(der)) }));
        }
        catch (Exception e) when (e is FormatException or CryptographicException) { return Finish("invalid_certificate", Results.BadRequest()); }
    }

    private static async Task<IResult> Enroll(HttpContext c, LabState state, EngineStatusClient engine, bool confirm)
    {
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        const string action = "engine.enrollment.create";
        if (!LabAuthorization.Allows(p, action)) { state.Audit(p, action, "", "forbidden", correlation); return Results.StatusCode(403); }
        if (!c.Request.HasJsonContentType()) return Results.StatusCode(415);
        EnrollmentInput? input;
        try { input = await JsonSerializer.DeserializeAsync<EnrollmentInput>(c.Request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 }, c.RequestAborted); }
        catch (JsonException) { return Results.BadRequest(); }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (input is null || !Guid.TryParse(c.Request.Headers["Idempotency-Key"], out var key) || key == Guid.Empty || reason.Length is < 3 or > 200 ||
            !LabSettings.ValidId(input.HubId ?? "") || !LabSettings.ValidId(input.ClientId ?? "") || input.PortId == 0 || input.VlanId is < 1 or > 4094 ||
            input.Mac is null || !System.Text.RegularExpressions.Regex.IsMatch(input.Mac, "^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$") ||
            (Convert.ToByte(input.Mac[..2], 16) & 1) != 0 || input.Mac == "00:00:00:00:00:00" ||
            input.CertificateThumbprint is null || !System.Text.RegularExpressions.Regex.IsMatch(input.CertificateThumbprint, "^[0-9a-f]{64}$") ||
            input.CertificateDerBase64 is null || input.CertificateDerBase64.Length > 6000 ||
            input.Acl is not { Length: <= 128 } || input.Acl.Any(r => r is null || r.FromPort == 0 || r.ToPort == 0 || r.FromPort == r.ToPort || (r.FromPort != input.PortId && r.ToPort != input.PortId)) ||
            input.Acl.Distinct().Count() != input.Acl.Length) return Results.BadRequest();
        try
        {
            var der = Convert.FromBase64String(input.CertificateDerBase64);
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (!der.AsSpan().SequenceEqual(certificate.RawData) || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), Convert.FromHexString(input.CertificateThumbprint))) return Results.BadRequest();
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException) { return Results.BadRequest(); }
        var reasonHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason))).ToLowerInvariant();
        var fingerprint = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { p.Organization, input, reasonHash })));
        var begin = confirm ? state.CheckEnrollment(p, key, fingerprint, input.ClientId!, correlation, input.HubId, input.PortId, input.CertificateThumbprint) : state.BeginEnrollment(p, key, fingerprint, input.ClientId!, correlation, input.HubId, input.PortId, input.CertificateThumbprint);
        if (begin != 200) return Results.StatusCode(begin);
        var (status, result) = await engine.Enroll(p.Organization, input, reasonHash, key, confirm, c.RequestAborted);
        if (result is not null && !state.ObserveEnrollment(p, key, result, correlation)) return Results.StatusCode(503);
        if (!state.Audit(p, action, input.ClientId!, status.ToString(), correlation)) return Results.StatusCode(503);
        return result is null ? Results.StatusCode(status) : Results.Json(result, statusCode: status);
    }

    private static async Task<IResult> PlanProvider(HttpContext c, LabState state, EngineStatusClient engine, bool connect)
    {
        var principal = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        c.Response.Headers["X-Correlation-ID"] = correlation;
        var action = connect ? "engine.provider.connect" : "engine.provider.plan";
        if (!LabAuthorization.Allows(principal, action))
            return state.Audit(principal, action, "", "forbidden", correlation) ? Results.StatusCode(403) : Results.StatusCode(503);
        if (!c.Request.HasJsonContentType()) return Results.StatusCode(415);
        if (c.Request.ContentLength is > 16384) return Results.StatusCode(413);
        ProviderPlanInput? input;
        try
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[1024]; int count;
            while ((count = await c.Request.Body.ReadAsync(chunk, c.RequestAborted)) != 0) {
                if (buffer.Length + count > 16384) return Results.StatusCode(413);
                buffer.Write(chunk, 0, count);
            }
            using var json = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
            if (json.RootElement.ValueKind != JsonValueKind.Object) return Results.BadRequest();
            string[] fields = ["providerId", "protocol", "layer", "routes", "dnsSuffixes"];
            var names = json.RootElement.EnumerateObject().Select(p => p.Name).ToArray();
            if (names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length || fields.Any(f => !names.Contains(f, StringComparer.Ordinal)) ||
                names.Any(n => !fields.Contains(n, StringComparer.Ordinal) && n != "target") || names.Length is < 5 or > 6) return Results.BadRequest();
            if (json.RootElement.TryGetProperty("target", out var target)) {
                if (connect || target.ValueKind != JsonValueKind.Object) return Results.BadRequest();
                string[] targetFields = ["hubId", "portId", "generation"];
                var targetNames = target.EnumerateObject().Select(p => p.Name).ToArray();
                if (targetNames.Length != targetFields.Length || targetNames.Distinct(StringComparer.OrdinalIgnoreCase).Count() != targetFields.Length ||
                    targetFields.Any(f => !targetNames.Contains(f, StringComparer.Ordinal))) return Results.BadRequest();
            }
            input = json.Deserialize<ProviderPlanInput>(new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 4 });
        }
        catch (JsonException) { return Results.BadRequest(); }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (input is null || !LabSettings.ValidId(input.ProviderId ?? "") ||
            input.Protocol is not ("quic" or "ikev2" or "openvpn" or "sstp" or "wireguard") || input.Layer is not ("L2" or "L3") ||
            input.Routes is null || input.DnsSuffixes is null || input.Routes.Length > 64 || input.DnsSuffixes.Length > 64 ||
            input.Routes.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 64 || x.Any(char.IsControl)) ||
            input.DnsSuffixes.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 253 || x.Any(char.IsControl)) ||
            (input.Target is not null && (!LabSettings.ValidId(input.Target.HubId ?? "") || input.Target.PortId == 0 || !EngineStatusClient.ValidGeneration(input.Target.Generation))) ||
            c.Request.Headers["Idempotency-Key"].Count != 1 || !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"].ToString(), "D", out var key) || key == Guid.Empty ||
            c.Request.Headers["X-Action-Reason"].Count != 1 || reason.Length is < 3 or > 200)
            return Results.BadRequest();
        var reasonHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason)));
        var fingerprint = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { principal.Organization, input, reasonHash })));
        var status = state.BeginProviderPlan(principal, key, fingerprint, input.ProviderId!, correlation, action);
        if (status != 200) return Results.StatusCode(status);
        var outcome = "unavailable";
        if (!connect && input.Target is { } selected) {
            var sessions = await engine.ReadEffectiveSessions(principal.Organization, c.RequestAborted);
            var session = sessions?.Sessions.SingleOrDefault(s => s.HubId == selected.HubId && s.PortId == selected.PortId && s.Generation == selected.Generation);
            if (session is not null) {
                var (_, grant) = await engine.ReadEffectiveL3(principal.Organization, selected.HubId!, selected.PortId, session.CertificateThumbprint!, sessions!.Revision, selected.Generation, c.RequestAborted);
                var request = ProviderPlanContract.Prepare(principal, input, selected, sessions, grant, key, reasonHash.ToLowerInvariant(), correlation);
                if (request is not null) outcome = await engine.RequestProviderPlan(request, c.RequestAborted);
            }
        }
        if (!state.Audit(principal, action, input.ProviderId!, outcome, correlation)) return Results.StatusCode(503);
        return Results.Json(new { mode = "LAB_ONLY", organization = principal.Organization, result = "unavailable", reason = connect ? "provider_activation_unavailable" : "planner_or_verified_inputs_unavailable", fallback = false }, statusCode: 503);
    }

    private static async Task<IResult> DisconnectEngineSession(HttpContext c, LabState state, EngineStatusClient engine)
    {
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        const string action = "engine.session.disconnect";
        if (!LabAuthorization.Allows(p, action)) { state.Audit(p, action, "", "forbidden", correlation); return Results.StatusCode(403); }
        if (!c.Request.HasJsonContentType()) { state.Audit(p, action, "", "invalid_content_type", correlation); return Results.StatusCode(415); }
        DisconnectInput? input;
        try { input = await JsonSerializer.DeserializeAsync<DisconnectInput>(c.Request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }, c.RequestAborted); }
        catch (JsonException) { state.Audit(p, action, "", "invalid_json", correlation); return Results.BadRequest(); }
        var reason = (input?.Reason??c.Request.Headers["X-Action-Reason"].ToString()).Trim();
        if (input is null || !LabSettings.ValidId(input.HubId ?? "") || input.PortId == 0 || !EngineStatusClient.ValidGeneration(input.Generation) || !Guid.TryParse(c.Request.Headers["Idempotency-Key"], out var key) || key == Guid.Empty || reason.Length is < 3 or > 200 || reason.Any(char.IsControl)) { state.Audit(p, action, "", "invalid_request", correlation); return Results.BadRequest(); }
        if (!state.Audit(p, action, $"{input.HubId}/{input.PortId}", "intent", correlation)) return Results.StatusCode(503);
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason))).ToLowerInvariant();
        var (status, result) = await engine.Disconnect(p.Organization, input, hash, key, c.RequestAborted);
        state.Audit(p, action, $"{input.HubId}/{input.PortId}", status.ToString(), correlation);
        return status == 200 ? Results.Json(result, statusCode: status) : Results.StatusCode(status);
    }

    private static async Task<IResult> ChangeEngineHub(HttpContext c, LabState state, EngineStatusClient engine, bool delete)
    {
        var action = delete ? "engine.hub.delete" : "engine.hub.create";
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        if (!LabAuthorization.Allows(p, action)) { state.Audit(p, action, "", "forbidden", correlation); return Results.StatusCode(403); }
        if (!c.Request.HasJsonContentType()) { state.Audit(p, action, "", "invalid_content_type", correlation); return Results.StatusCode(415); }
        HubInput? input;
        try { input = await JsonSerializer.DeserializeAsync<HubInput>(c.Request.Body, new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }, c.RequestAborted); }
        catch (JsonException) { state.Audit(p, action, "", "invalid_json", correlation); return Results.BadRequest(); }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (input is null || !Guid.TryParse(c.Request.Headers["Idempotency-Key"], out var key) || key == Guid.Empty ||
            reason.Length is < 3 or > 200 || !LabSettings.ValidId(input.Id ?? "") || string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 128)
        { state.Audit(p, action, "", "invalid_request", correlation); return Results.BadRequest(); }
        // L'audit de l'intention doit être durable avant l'appel moteur. Le motif n'est jamais journalisé en clair.
        if (!state.Audit(p, action, input.Id!, "intent", correlation)) return Results.StatusCode(503);
        var reasonHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason))).ToLowerInvariant();
        var (status, result) = await engine.ChangeHub(p.Organization, input, reasonHash, key, delete, c.RequestAborted);
        state.Audit(p, action, input.Id!, status.ToString(), correlation);
        return status is 200 or 201 ? Results.Json(result, statusCode: status) : Results.StatusCode(status);
    }

    private static async Task<IResult> CreateHub(HttpContext c, LabState state)
    {
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        if (!LabAuthorization.Allows(p, "simulate.hub.create"))
        {
            state.Audit(p, "hub.create", "", "forbidden", correlation);
            return Results.StatusCode(403);
        }
        if (!c.Request.HasJsonContentType())
        {
            state.Audit(p, "hub.create", "", "invalid_content_type", correlation);
            return Results.StatusCode(415);
        }
        HubInput? input;
        try
        {
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
            };
            input = await JsonSerializer.DeserializeAsync<HubInput>(c.Request.Body, options, c.RequestAborted);
        }
        catch (JsonException)
        {
            state.Audit(p, "hub.create", "", "invalid_json", correlation);
            return Results.BadRequest(new { code = "INVALID_REQUEST" });
        }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (input is null || !Guid.TryParse(c.Request.Headers["Idempotency-Key"], out var key) || key == Guid.Empty ||
            reason.Length is < 3 or > 200 || !LabSettings.ValidId(input.Id ?? "") ||
            string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 128)
        {
            state.Audit(p, "hub.create", "", "invalid_request", correlation);
            return Results.BadRequest(new { code = "INVALID_REQUEST" });
        }
        var (status, hub) = state.Create(p, key, reason, input, correlation);
        return status switch
        {
            200 => Results.Ok(hub),
            201 => Results.Created("/api/v1/hubs/" + Uri.EscapeDataString(hub!.Id), hub),
            _ => Results.StatusCode(status)
        };
    }
}

// LAB_ONLY : canal local authentifié, borné et fail-closed. Le serveur reste la source des observations.
public sealed record EngineCreateResult(string Mode, string Organization, string Id, string Result);
public sealed record EnginePort(uint Id, string State);
public sealed record EngineCounters(string Received, string ReceivedBytes, string Forwarded, string ForwardedBytes, string Dropped, string RateLimited, string MacFlaps);
public sealed record EngineHub(string Id, EnginePort[] Ports, EngineCounters Counters);
public sealed record EngineSession(string HubId, uint PortId, string State,string? ClientId=null,string? Role=null,string? Transport=null,string? ListenerId=null);
public sealed record EngineLocalPort(string HubId, uint PortId, string Type);
public sealed record SessionTarget(string HubId, uint PortId, string Generation);
public sealed record SessionTargets(string Mode, string Organization, SessionTarget[] Sessions);
public sealed record EffectiveSession(string HubId, uint PortId, string Generation, string State, string? CertificateThumbprint);
public sealed record EffectiveSessions(string Mode, string Organization, string Revision, EffectiveSession[] Sessions);
public sealed record EffectiveL3Grant(string Mode, string Organization, string HubId, uint PortId,
    string CertificateSha256, string Revision, string Generation, string PolicySha256,
    string PolicyDocumentBase64, string PolicySignatureBase64, JsonElement[] Routes, JsonElement[] Dns);
public sealed record EngineHubProtocol(string Id, string[] AuthorizedProtocols, bool RuntimeVerified);
public sealed record EngineHubProtocolInventory(int Version, string Mode, string Organization, string Source,
    string PolicyRevision, string PolicySha256, EngineHubProtocol[] Hubs);public sealed record EngineSnapshot(int Version, string Mode, string Organization, string EngineState, EngineHub[] Hubs, EngineSession[] Sessions,int? ConnectedClients=null, EngineLocalPort[]? LocalPorts=null);
public sealed record EngineProvider(string Id, string State, bool? L2, bool? L3);
public sealed record ProviderInventory(int Version, string Mode, string Organization, string Source, bool? Fallback, int? QuicObservedSessions, EngineProvider[] Providers);
public sealed record ProviderPlanningEvidence(int Version, string Mode, string Organization, string Source,
    string PolicyRevision, string PolicySha256, string OwnershipSnapshot, string Candidate, bool? Fallback, string PolicyExpiresAt)
{
    public bool IsCurrent(DateTimeOffset now) => ulong.TryParse(PolicyExpiresAt, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var expires) &&
        expires.ToString(System.Globalization.CultureInfo.InvariantCulture) == PolicyExpiresAt && now.ToUnixTimeSeconds() >= 0 && (ulong)now.ToUnixTimeSeconds() < expires;
}

public sealed partial class EngineStatusClient : IDisposable
{
    private readonly LabSettings settings;
    private readonly TimeProvider clock;
    private readonly HttpClient client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(2) };
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };
    private static bool Unambiguous(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.Object => element.EnumerateObject().Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == element.EnumerateObject().Count() && element.EnumerateObject().All(p => Unambiguous(p.Value)),
        JsonValueKind.Array => element.EnumerateArray().All(Unambiguous),
        _ => true
    };
    public EngineStatusClient(LabSettings settings, TimeProvider? clock = null) { this.settings = settings; this.clock = clock ?? TimeProvider.System; }
    internal string ExpectedMode=>settings.EngineMode??"LAB_ONLY";
    private string PublicMode(string mode)=>ExpectedMode=="ACTIVE_CANDIDATE"?settings.DeploymentScope:mode;
    public void Dispose() => client.Dispose();
    public async Task<ProviderPlanningEvidence?> ReadProviderPlanningEvidence(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0 || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/provider-planning-evidence?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 4096) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream(); var chunk = new byte[1024]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0) {
                if (buffer.Length + count > 4096) return null;
                buffer.Write(chunk, 0, count);
            }
            using var json = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 3 });
            if (json.RootElement.ValueKind != JsonValueKind.Object) return null;
            var names = json.RootElement.EnumerateObject().Select(p => p.Name).ToArray();
            if (names.Length != 10 || names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length) return null;
            var value = json.Deserialize<ProviderPlanningEvidence>(JsonOptions);
            if (value is null || value.Version != 1 || value.Mode != "LAB_ONLY" || value.Organization != organization || value.Source != "engine" ||
                !ulong.TryParse(value.PolicyRevision, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var revision) ||
                revision == 0 || revision.ToString(System.Globalization.CultureInfo.InvariantCulture) != value.PolicyRevision ||
                !ValidThumbprint(value.PolicySha256) || value.OwnershipSnapshot != "unavailable" || value.Candidate != "unavailable" || value.Fallback != false || !value.IsCurrent(clock.GetUtcNow())) return null;
            return value;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
    public async Task<ProviderInventory?> ReadProviders(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/providers?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.EngineToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 16384) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[1024]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0) {
                if (buffer.Length + count > 16384) return null;
                buffer.Write(chunk, 0, count);
            }
            using var json = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            static bool Unique(JsonElement value) => value.ValueKind switch {
                JsonValueKind.Object => value.EnumerateObject().Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == value.EnumerateObject().Count() && value.EnumerateObject().All(p => Unique(p.Value)),
                JsonValueKind.Array => value.EnumerateArray().All(Unique),
                _ => true
            };
            if (!Unique(json.RootElement)) return null;
            var inventory = json.Deserialize<ProviderInventory>(JsonOptions);
            if (inventory is null || inventory.Version != 1 || inventory.Mode != ExpectedMode || inventory.Organization != organization ||
                inventory.Source != "engine" || inventory.Fallback != false || inventory.QuicObservedSessions is null or < 0 or > 256 ||
                inventory.Providers is null || inventory.Providers.Length != 5 || inventory.Providers.Any(p => p is null)) return null;
            var providers = inventory.Providers.ToDictionary(p => p.Id ?? "", StringComparer.Ordinal);
            if (providers.Count != 5 || !providers.TryGetValue("quic", out var quic) || quic.State != "unavailable" || quic.L2 != true || quic.L3 != true ||
                new[] { "ikev2", "openvpn", "sstp", "wireguard" }.Any(id => !providers.TryGetValue(id, out var p) || p.State != "unsupported" || p.L2 != false || p.L3 != false)) return null;
            return inventory with{Mode=PublicMode(inventory.Mode)};
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException or ArgumentException) { return null; }
    }
    public async Task<(int Status, object? Result)> ChangeHub(string organization, HubInput input, string reasonHash, Guid key, bool delete, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return (503, null);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/hubs{(delete ? "/delete" : "")}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            request.Content = System.Net.Http.Json.JsonContent.Create(new { organization, id = input.Id, name = input.Name, reasonHash, key = key.ToString("D") });
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var status = (int)response.StatusCode;
            if (status is not (200 or 201)) return (status is 400 or 403 or 409 or 429 ? status : 503, null);
            if (response.Content.Headers.ContentLength is not > 0 or > 4096) return (503, null);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length > 4096) return (503, null);
            var result = JsonSerializer.Deserialize<EngineCreateResult>(bytes, JsonOptions);
            if (result is null || result.Mode != "LAB_ONLY" || result.Organization != organization || result.Id != input.Id || (delete ? (status != 200 || result.Result is not ("deleted" or "replayed")) : result.Result != (status == 201 ? "created" : "replayed"))) return (503, null);
            return (status, result);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return (503, null); }
    }
    // Until the loopback engine endpoint has independently authenticated server
    // identity and ownership can be verified, no 200 response becomes a candidate.
    public async Task<string> RequestProviderPlan(InternalProviderPlan plan, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0 || plan.Organization != settings.Organization || !LabSettings.ValidId(plan.Organization) || !ProviderPlanContract.ValidCorrelationId(plan.CorrelationId)) return "engine_unavailable";
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/providers/plan");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            request.Content = new StringContent(JsonSerializer.Serialize(plan, new JsonSerializerOptions(JsonSerializerDefaults.Web)), Encoding.UTF8, "application/json");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.ServiceUnavailable || response.Content.Headers.ContentLength is > 0) return "engine_response_untrusted";
            await using var body = await response.Content.ReadAsStreamAsync(deadline.Token);
            var probe = new byte[1];
            return await body.ReadAsync(probe, deadline.Token) == 0 ? "engine_refused_unavailable" : "engine_response_untrusted";
        } catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException) { return "engine_unavailable"; }
    }

    public async Task<(int Status, EnrollmentResult? Result)> Enroll(string organization, EnrollmentInput input, string reasonHash, Guid key, bool confirm, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return (503, null);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/enrollments{(confirm ? "/apply" : "")}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            request.Content = new StringContent(JsonSerializer.Serialize(new { organization, hubId = input.HubId, portId = input.PortId, vlanId = input.VlanId, clientId = input.ClientId, mac = input.Mac, certificateThumbprint = input.CertificateThumbprint, certificateDerBase64 = input.CertificateDerBase64, acl = input.Acl.Select(r => new { fromPort = r.FromPort, toPort = r.ToPort }), idempotencyKey = key.ToString("D"), reasonHash }), Encoding.UTF8, "application/json");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var status = (int)response.StatusCode;
            if (status is not (200 or 201 or 202)) return (status is 400 or 403 or 409 or 429 ? status : 503, null);
            if (response.Content.Headers.ContentLength is not > 0 or > 4096) return (503, null);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length > 4096) return (503, null);
            using var json = JsonDocument.Parse(bytes);
            if (json.RootElement.ValueKind != JsonValueKind.Object) return (503, null);
            var names = json.RootElement.EnumerateObject().Select(p => p.Name).ToArray();
            string[] fields = ["mode", "organization", "clientId", "state", "revision"];
            if (names.Length != fields.Length || names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != fields.Length ||
                fields.Any(f => !names.Contains(f, StringComparer.Ordinal))) return (503, null);
            var value = JsonSerializer.Deserialize<EnrollmentResult>(bytes, JsonOptions);
            if (value is null || value.Mode != "LAB_ONLY" || value.Organization != organization || value.ClientId != input.ClientId ||
                (!confirm && value.State != "requested") || (confirm && (status != 200 || value.State != "applied" || value.Revision == 0))) return (503, null);
            return (status, value);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return (503, null); }
    }
    public static bool ValidGeneration(string? value) => value is { Length: 32 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public static bool ValidThumbprint(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public async Task<(int Status, EffectiveL3Grant? Result)> ReadEffectiveL3(string organization, string hubId,
        uint portId, string certificateSha256, string revision, string generation, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return (503, null);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            var query = $"organization={Uri.EscapeDataString(organization)}&hubId={Uri.EscapeDataString(hubId)}&portId={portId}&certificateSha256={certificateSha256}&revision={revision}&generation={generation}";
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"http://127.0.0.1:{settings.EnginePort}/internal/v1/effective-l3?{query}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode == HttpStatusCode.Forbidden) return (403, null);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 262144) return (503, null);
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0)
            {
                if (buffer.Length + count > 262144) return (503, null);
                buffer.Write(chunk, 0, count);
            }
            if (buffer.Length == 0) return (503, null);
            using var parsed = JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            if (!Unambiguous(parsed.RootElement)) return (503, null);
            var value = parsed.RootElement.Deserialize<EffectiveL3Grant>(JsonOptions);
            if (value is null || value.Mode != "LAB_ONLY" || value.Organization != organization || value.HubId != hubId ||
                value.PortId != portId || value.CertificateSha256 != certificateSha256 || value.Revision != revision ||
                value.Generation != generation || !ValidThumbprint(value.PolicySha256) ||
                value.Routes is null || value.Dns is null || value.Routes.Length > 64 || value.Dns.Length > 32 ||
                value.PolicyDocumentBase64 is null || value.PolicyDocumentBase64.Length > 200000 ||
                value.PolicySignatureBase64 is null || value.PolicySignatureBase64.Length > 128)
                return (503, null);
            var document = Convert.FromBase64String(value.PolicyDocumentBase64);
            var signature = Convert.FromBase64String(value.PolicySignatureBase64);
            if (document.Length > 131072 || signature.Length != 64 ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(document), Convert.FromHexString(value.PolicySha256)))
                return (503, null);
            return (200, value);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or FormatException or OperationCanceledException)
        { return (503, null); }
    }
    public async Task<EngineHubProtocolInventory?> ReadHubProtocols(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.EngineToken.Length == 0 || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"http://127.0.0.1:{settings.EnginePort}/internal/v1/hub-protocols?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.EngineToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 16384) return null;
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length is 0 or > 16384) return null;
            using var parsed = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 6 });
            if (!Unambiguous(parsed.RootElement)) return null;
            var value = parsed.RootElement.Deserialize<EngineHubProtocolInventory>(JsonOptions);
            if (value is null || value.Version != 1 || value.Mode != ExpectedMode ||
                value.Organization != organization || value.Source != "verified_signed_policy" ||
                !ValidThumbprint(value.PolicySha256) ||
                !ulong.TryParse(value.PolicyRevision, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var revision) || revision == 0 ||
                revision.ToString(System.Globalization.CultureInfo.InvariantCulture) != value.PolicyRevision ||
                value.Hubs is null or { Length: > 256 } ||
                value.Hubs.Any(h => h is null || !LabSettings.ValidId(h.Id ?? "") || h.RuntimeVerified ||
                    h.AuthorizedProtocols is null or { Length: > 5 } ||
                    h.AuthorizedProtocols.Any(protocol => protocol is not ("kermaria" or "wireguard" or "ikev2" or "openvpn" or "sstp")) ||
                    h.AuthorizedProtocols.Distinct(StringComparer.Ordinal).Count() != h.AuthorizedProtocols.Length) ||
                value.Hubs.Select(h => h.Id).Distinct(StringComparer.Ordinal).Count() != value.Hubs.Length)
                return null;
            return value with { Mode = PublicMode(value.Mode) };
        }
        catch (Exception e) when (e is IOException or HttpRequestException or JsonException or OperationCanceledException or ArgumentException)
        {
            return null;
        }
    }
    public async Task<EffectiveSessions?> ReadEffectiveSessions(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return null;
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/effective-sessions?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is not > 0 or > 65536) return null;
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length > 65536) return null;
            using var parsed = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
            if (!Unambiguous(parsed.RootElement)) return null;
            var value = parsed.RootElement.Deserialize<EffectiveSessions>(JsonOptions);
            if (value is null || value.Mode != ExpectedMode || value.Organization != organization || !ulong.TryParse(value.Revision, out var revision) || revision == 0 || revision.ToString(System.Globalization.CultureInfo.InvariantCulture) != value.Revision || value.Sessions is null || value.Sessions.Length > 256 || value.Sessions.Any(s => s is null || !LabSettings.ValidId(s.HubId ?? "") || s.PortId == 0 || !ValidGeneration(s.Generation) || s.State != "connected" || !ValidThumbprint(s.CertificateThumbprint)) || value.Sessions.Select(s => (s.HubId, s.PortId)).Distinct().Count() != value.Sessions.Length) return null;
            return value with{Mode=PublicMode(value.Mode)};
        } catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
    public async Task<SessionTargets?> ReadTargets(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return null;
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/session-targets?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is not > 0 or > 65536) return null;
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length > 65536) return null;
            var value = JsonSerializer.Deserialize<SessionTargets>(bytes, JsonOptions);
            if (value is null || value.Mode != ExpectedMode || value.Organization != organization || value.Sessions is null || value.Sessions.Length > 256 || value.Sessions.Any(x => x is null || !LabSettings.ValidId(x.HubId ?? "") || x.PortId == 0 || !ValidGeneration(x.Generation)) || value.Sessions.Select(x => (x.HubId, x.PortId)).Distinct().Count() != value.Sessions.Length) return null;
            return value with{Mode=PublicMode(value.Mode)};
        } catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
    public async Task<(int Status, object? Result)> Disconnect(string organization, DisconnectInput input, string reasonHash, Guid key, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0) return (503, null);
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/sessions/disconnect");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            request.Content = new StringContent(JsonSerializer.Serialize(new { organization, id = input.HubId, name = $"{input.PortId}-{input.Generation}", reasonHash, key = key.ToString("D") }), Encoding.UTF8, "application/json");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var status = (int)response.StatusCode;
            if (status != 200) return (status is 400 or 403 or 409 or 429 ? status : 503, null);
            if (response.Content.Headers.ContentLength is not > 0 or > 4096) return (503, null);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token);
            if (bytes.Length > 4096) return (503, null);
            var value = JsonSerializer.Deserialize<EngineCreateResult>(bytes, JsonOptions);
            if (value is null || value.Mode != ExpectedMode || value.Organization != organization || value.Id != input.HubId || value.Result is not ("disconnected" or "replayed")) return (503, null);
            return (200, value with{Mode=PublicMode(value.Mode)});
        } catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return (503, null); }
    }
    public async Task<EngineSnapshot?> Read(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            var token = deadline.Token;
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/status?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.EngineToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 262144) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(token);
            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            int count;
            while ((count = await stream.ReadAsync(chunk, token)) != 0)
            {
                if (buffer.Length + count > 262144) return null;
                buffer.Write(chunk, 0, count);
            }
            var snapshot = JsonSerializer.Deserialize<EngineSnapshot>(buffer.ToArray(), JsonOptions);
            if (snapshot is null || snapshot.Version != 2 || snapshot.Mode != ExpectedMode || snapshot.Organization != organization || snapshot.EngineState != "available" || snapshot.Hubs is null || snapshot.Sessions is null || snapshot.Hubs.Length > 256 || snapshot.Sessions.Length > 256) return null;
            if (snapshot.Hubs.Any(h => h is null || !LabSettings.ValidId(h.Id ?? "") || h.Ports is null || h.Ports.Length > 256 || h.Ports.Any(p => p is null || p.Id <= 0 || p.State is not ("connected" or "disconnected" or "unknown"))) || snapshot.Hubs.Select(h => h.Id).Distinct().Count() != snapshot.Hubs.Length) return null;
            if (snapshot.Hubs.Any(h => h.Ports.Select(p => p.Id).Distinct().Count() != h.Ports.Length)) return null;
            // Compteurs décimaux canoniques u64 : aucun arrondi côté navigateur.
            static bool Counter(string? value) => value is not null && ulong.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var parsed) && parsed.ToString(System.Globalization.CultureInfo.InvariantCulture) == value;
            if (snapshot.Hubs.Any(h => h.Counters is null || !Counter(h.Counters.Received) || !Counter(h.Counters.ReceivedBytes) || !Counter(h.Counters.Forwarded) || !Counter(h.Counters.ForwardedBytes) || !Counter(h.Counters.Dropped) || !Counter(h.Counters.RateLimited) || !Counter(h.Counters.MacFlaps))) return null;
            // Ces deux compteurs sont des sous-ensembles des rejets du switch.
            if (snapshot.Hubs.Any(h => ulong.Parse(h.Counters.RateLimited, System.Globalization.CultureInfo.InvariantCulture) > ulong.Parse(h.Counters.Dropped, System.Globalization.CultureInfo.InvariantCulture) || ulong.Parse(h.Counters.MacFlaps, System.Globalization.CultureInfo.InvariantCulture) > ulong.Parse(h.Counters.Dropped, System.Globalization.CultureInfo.InvariantCulture))) return null;
            if (snapshot.Sessions.Any(s => s is null || s.State != "connected" || s.Transport is not (null or "quic_udp" or "tls_tcp") || (s.ListenerId is not null && !ListenerContract.ValidInstanceId(s.ListenerId)) || !snapshot.Hubs.Any(h => h.Id == s.HubId && h.Ports.Any(p => p.Id == s.PortId && p.State == "connected"))) || snapshot.Sessions.Select(s => (s.HubId, s.PortId)).Distinct().Count() != snapshot.Sessions.Length) return null;
            // Un port local n'est pas une session distante et ne peut pas lui être superposé.
            var localPorts = snapshot.LocalPorts ?? [];
            if (localPorts.Length > 256 || localPorts.Any(p => p is null || p.Type != "local_wintun" || !LabSettings.ValidId(p.HubId ?? "") || p.PortId == 0 ||
                !snapshot.Hubs.Any(h => h.Id == p.HubId && h.Ports.Any(port => port.Id == p.PortId && port.State == "connected")) ||
                snapshot.Sessions.Any(s => s.HubId == p.HubId && s.PortId == p.PortId)) || localPorts.Select(p => (p.HubId, p.PortId)).Distinct().Count() != localPorts.Length) return null;
            if (snapshot.Hubs.Sum(h => h.Ports.Count(p => p.State == "connected")) != snapshot.Sessions.Length + localPorts.Length) return null;
            snapshot=snapshot with{Mode=PublicMode(snapshot.Mode)};
            if(ExpectedMode=="ACTIVE_CANDIDATE")return await DecorateActive(snapshot,cancellation);
            return snapshot;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
}
