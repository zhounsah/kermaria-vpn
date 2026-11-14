using System.Security.Principal;
using System.Security.AccessControl;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;

// LAB_ONLY : a protected machine file, not environment variables or command-line secrets.
internal sealed record ControlApiServiceConfig(string Schema, string Mode, string Organization, int Port,
    string AdminToken, string AuditorToken, string WebOrigin, int? EnginePort, string EngineToken,
    string ControlToken, bool EnableUpdateStore, MachineEndpointSettings? Machine, string UpdateEnrollmentRootSha256 = "", string? UpdateRoot = null, string? AllowedWindowsAdminGroupSid = null, AdminHttpsSettings? AdminHttps = null, string? NetworkAccessRoot = null,string? EngineMode=null, ManagedNativeApiSettings? NativeGateway=null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 8
    };

    internal static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "DEV", "ControlApi");
    internal static string AuditDirectory => Path.Combine(DirectoryPath, "audit");
    internal static string AuditPath => Path.Combine(AuditDirectory, "api-audit.jsonl");
    internal static string UpdateEnrollmentPath => AuditPath + ".update-enrollments.jsonl";

    internal static ControlApiServiceConfig Load() => Load(DirectoryPath, UpdateStorageProtection.CheckDirectory, CheckSecretFile);
    internal static string V212Directory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "V212UpdateLabKvpV12", "ControlApi");
    internal static string V212AuditPath => Path.Combine(V212Directory, "audit", "api-audit.jsonl");
    internal static ControlApiServiceConfig LoadV212() => Load(V212Directory, UpdateStorageProtection.CheckDirectory, CheckSecretFile);
    internal static void CheckV212Audit(string path) => CheckAuditAt(path, V212AuditPath);


    private static void CheckSecretFile(string path)
    {
        UpdateStorageProtection.CheckFile(path);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        CheckSecretAcl(new FileInfo(path).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    internal static void CheckSecretAcl(FileSecurity acl)
    {
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & (FileSystemRights.ReadData | FileSystemRights.ReadExtendedAttributes)) != 0 &&
                !sid.IsWellKnown(WellKnownSidType.LocalSystemSid) && !sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                throw new InvalidDataException("Lecture du fichier de secrets non protégée.");
        }
    }

    internal static ControlApiServiceConfig Load(string directory, Action<string> checkDirectory, Action<string> checkFile)
        => LoadFile(Path.Combine(directory, "service.json"), "LAB_ONLY", checkDirectory, checkFile);

    internal static ControlApiServiceConfig LoadFile(string path, string expectedMode, Action<string> checkDirectory, Action<string> checkFile, bool serverEdition = false)
    {
        if (!Path.IsPathFullyQualified(path) || string.IsNullOrWhiteSpace(Path.GetFileName(path))) throw new InvalidDataException("Chemin de configuration invalide.");
        string directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        checkDirectory(directory);
        checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 16384) throw new InvalidDataException("Configuration de service invalide.");
        using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 8 });
        UpdateStore.NoDuplicates(document.RootElement);
        var config = document.Deserialize<ControlApiServiceConfig>(Json) ?? throw new InvalidDataException("Configuration de service absente.");
        if (config.Schema != "kermaria-control-service-v1" || config.Mode != expectedMode || config.Port is < 1 or > 65535 ||
            config.AdminToken is null || config.AuditorToken is null || config.EngineToken is null || config.ControlToken is null || config.WebOrigin is null)
            throw new InvalidDataException("Configuration de service invalide.");
        if (expectedMode == "PREPRODUCTION_CANDIDATE" && (!config.EnableUpdateStore || config.Machine is null || config.Machine.Mode != expectedMode || config.UpdateRoot is null || !Path.IsPathFullyQualified(config.UpdateRoot)))
            throw new InvalidDataException("Configuration candidate incomplète.");
        (config.Settings(Path.Combine(directory, "audit", "api-audit.jsonl")) with { ServerEdition = serverEdition }).Validate();
        return config;
    }

    internal LabSettings Settings(string auditPath) => new(AdminToken, AuditorToken, Organization, auditPath, Port, EnginePort, EngineToken, ControlToken, WebOrigin, Machine, UpdateEnrollmentRootSha256, Mode, AllowedWindowsAdminGroupSid, AdminHttps, NetworkAccessRoot,EngineMode,NativeGateway);

    internal static ControlApiServiceConfig LoadCandidate(string path) => LoadFile(path, "PREPRODUCTION_CANDIDATE", UpdateStorageProtection.CheckDirectory, CheckSecretFile);
    internal static ControlApiServiceConfig LoadServerLab(string path)
    {
        var config = LoadFile(path, "LAB_ONLY", UpdateStorageProtection.CheckDirectory, CheckSecretFile, serverEdition: true);
        RequireServerLab(config);
        return config;
    }
    internal static void RequireServerLab(ControlApiServiceConfig config)
    {
        // No authority/update-store bootstrap or journal initialization in this edition entry.
        if (config.Mode != "LAB_ONLY" || config.EnableUpdateStore || config.Port == 443 || config.EnginePort == 443 || config.AdminHttps?.Port == 443 || config.Machine?.Port == 443 ||
            (config.EngineMode is not null && config.EngineMode != "LAB_ONLY"))
            throw new InvalidDataException("Server LAB requires separate management ports and an externally provisioned authority.");
    }
    internal static void CheckCandidateAudit(string path, string auditPath) => CheckAuditAt(path, auditPath);

    internal static void PrepareCandidateAudit(string auditPath, Action<string> checkDirectory, Action<string> checkFile)
    {
        if (!Path.IsPathFullyQualified(auditPath)) throw new InvalidDataException("Chemin d'audit invalide.");
        var directory = Path.GetDirectoryName(Path.GetFullPath(auditPath))!;
        checkDirectory(directory);
        if (!File.Exists(auditPath)) {
            using var output = new FileStream(auditPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            output.Flush(true);
        }
        checkFile(auditPath);
        checkDirectory(directory);
    }

    internal static void RequireLocalSystem()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is null || !identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
            throw new InvalidDataException("Compte LocalSystem requis.");
    }

    internal static void CheckAudit(string path) => CheckAuditAt(path, AuditPath);
    private static void CheckAuditAt(string path, string auditPath)
    {
        UpdateStorageProtection.CheckDirectory(Path.GetDirectoryName(auditPath)!);
        var full = Path.GetFullPath(path);
        if (!string.Equals(full, Path.GetFullPath(auditPath), StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(full, Path.GetFullPath(auditPath + ".update-enrollments.jsonl"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Chemin d'audit incorrect.");
        if (File.Exists(path)) UpdateStorageProtection.CheckFile(path);
        else if (!string.Equals(full, Path.GetFullPath(auditPath + ".update-enrollments.jsonl"), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Journal d'audit absent.");
    }
}
