using System.Security.Principal;
using System.Security.AccessControl;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.Diagnostics;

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

internal sealed record ProductionManagementConfig(string Schema, string Scope, string TargetMachine, string Version,
    string ManagementConfig, string ReceiptPath, string ReceiptSha256, string PackagePath,
    string GuardPath, string GuardSha256, string SignerSha256, DateTimeOffset ExpiresUtc)
{
    internal static ProductionManagementConfig LoadAndVerify(string path)
    {
        static bool Local(string? p) => p is { Length: > 3 } && Path.IsPathFullyQualified(p) && !p.StartsWith(@"\\", StringComparison.Ordinal) && p.AsSpan(2).IndexOf(':') < 0 && string.Equals(Path.GetFullPath(p), p, StringComparison.OrdinalIgnoreCase);
        static bool Hash(string? p) => p is { Length: 64 } && p.All(Uri.IsHexDigit);
        static void Protect(string p) { UpdateStorageProtection.CheckDirectory(Path.GetDirectoryName(p)!); UpdateStorageProtection.CheckFile(p); }
        if (!OperatingSystem.IsWindows() || !Local(path)) throw new InvalidDataException("Protected local configuration required.");
        Protect(path); ControlApiServiceConfig.CheckSecretAcl(new FileInfo(path).GetAccessControl());
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 2 or > 16384) throw new InvalidDataException("Configuration size invalid.");
        using var document = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 3 });
        UpdateStore.NoDuplicates(document.RootElement);
        var cfg = document.Deserialize<ProductionManagementConfig>(new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true }) ?? throw new InvalidDataException();
        if (cfg.Schema != "kermaria-production-management-v1" || cfg.Scope != "PRODUCTION_TARGET_CANDIDATE" || cfg.Version != "1.0.0" || (string.IsNullOrWhiteSpace(cfg.TargetMachine) || cfg.TargetMachine.Length>253 || cfg.TargetMachine.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not ('-' or '.'))) || cfg.ExpiresUtc <= DateTimeOffset.UtcNow || cfg.ExpiresUtc > DateTimeOffset.UtcNow.AddDays(30) ||
            !Local(cfg.ManagementConfig) || !Local(cfg.ReceiptPath) || !Local(cfg.PackagePath) || !Local(cfg.GuardPath) || !Hash(cfg.GuardSha256) || !Hash(cfg.ReceiptSha256) || !Hash(cfg.SignerSha256) || !string.Equals(Path.GetFileName(cfg.GuardPath), "Kermaria.ProductionGuard.exe", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Production configuration invalid.");
        Protect(cfg.GuardPath); Protect(cfg.PackagePath);
        void ProtectTree(string directory) {
            UpdateStorageProtection.CheckDirectory(directory);
            foreach (string file in Directory.EnumerateFiles(directory)) UpdateStorageProtection.CheckFile(file);
            foreach (string child in Directory.EnumerateDirectories(directory)) ProtectTree(child);
        }
        ProtectTree(Path.GetDirectoryName(cfg.GuardPath)!);
        using var guard = new FileStream(cfg.GuardPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(guard), Convert.FromHexString(cfg.GuardSha256))) throw new InvalidDataException("Guard hash mismatch.");
        guard.Position = 0; UpdatePackageAuthenticode.Verify(cfg.GuardPath, guard, cfg.SignerSha256);
        var start = new ProcessStartInfo(cfg.GuardPath) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        string systemRoot = Directory.GetParent(Environment.SystemDirectory)?.FullName ?? throw new InvalidDataException("SystemRoot missing.");
        start.Environment.Clear(); start.Environment["SystemRoot"] = systemRoot; start.Environment["WINDIR"] = systemRoot;
        foreach (string value in new[] { "--check", "--receipt", cfg.ReceiptPath, "--receipt-sha256", cfg.ReceiptSha256, "--target", cfg.TargetMachine, "--edition", "server", "--version", cfg.Version, "--package", cfg.PackagePath }) start.ArgumentList.Add(value);
        using var child = Process.Start(start) ?? throw new IOException("Guard start failed.");
        var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
        if (!child.WaitForExit(30000)) { child.Kill(true); throw new TimeoutException("Guard timed out."); }
        Task.WaitAll(stdout, stderr);
        if (child.ExitCode != 0) throw new InvalidDataException("Production guard refused.");
        return cfg;
    }
}
