using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json;
using Microsoft.Win32;
using Kermaria.Configuration;

try
{
    if (args.Length < 2 || !Path.IsPathFullyQualified(args[1]) || args[1].StartsWith(@"\\", StringComparison.Ordinal))
        throw new ArgumentException("A local installation directory is required.");

    string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(args[1]));
    if (new DriveInfo(Path.GetPathRoot(root)!).DriveType != DriveType.Fixed || root == Path.GetPathRoot(root))
        throw new ArgumentException("A directory on a fixed local drive is required.");

    if (args is ["preflight", _])
        CheckFileReplacementState(root);
    else if (args is ["stop-services", _, var stopProduct] && Guid.TryParseExact(stopProduct, "B", out var stopId))
    {
        CheckFileReplacementState(root);
        UpgradeServiceStop.Stop(root, stopId);
        CheckFilesReady(root);
    }
    else if (args is ["restore-services", _, var restoreProduct] && Guid.TryParseExact(restoreProduct, "B", out var restoreId))
        UpgradeServiceStop.Restore(root, restoreId);
    else if (args is ["clear-service-journal", _, var clearProduct] && Guid.TryParseExact(clearProduct, "B", out var clearId))
        UpgradeServiceStop.Clear(root, clearId);
    else if (args is [("rebind-engine" or "restore-engine-binding" or "commit-engine-binding") and var binding, _, var bindingProduct, var managementSha256] &&
        Guid.TryParseExact(bindingProduct, "B", out var bindingId))
    {
        RunEngineBinding(root, bindingId, managementSha256, binding);
        if (binding == "commit-engine-binding") UpgradeServiceStop.Clear(root, bindingId);
    }
    else if (args is ["prepare-uninstall", _, var removeProduct] && Guid.TryParseExact(removeProduct, "B", out var removeId))
        ServerUninstall.Prepare(root, removeId);
    else if (args is ["restore-uninstall", _, var restoreUninstallProduct] && Guid.TryParseExact(restoreUninstallProduct, "B", out var restoreUninstallId))
        ServerUninstall.Restore(root, restoreUninstallId);
    else if (args is ["commit-uninstall", _, var commitProduct] && Guid.TryParseExact(commitProduct, "B", out var commitId))
        ServerUninstall.Commit(root, commitId);
    else if (args is ["verify", _, var expectedManifest, var expectedSignature])
        VerifyInstalledFiles(root, expectedManifest, expectedSignature);
    else
        throw new ArgumentException("Unknown installer maintenance operation.");

    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine($"Kermaria Server MSI: {error.Message}");
    return 1;
}

static void CheckFilesReady(string root)
{
    ExplicitServiceGuard.Check(root, uninstall: false);
    using var engine = new ServiceController("KermariaVpnServerEngine");
    try
    {
        if (engine.Status != ServiceControllerStatus.Stopped)
            throw new InvalidOperationException("Stop Kermaria VPN Server Engine before continuing the installation.");
    }
    catch (InvalidOperationException error) when (error.InnerException is Win32Exception { NativeErrorCode: 1060 })
    {
        // A clean installation has no engine service.
    }

    CheckFileReplacementState(root);
}

static void CheckFileReplacementState(string root)
{
    using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
    using var sessionManager = registry.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager")
        ?? throw new InvalidOperationException("Windows file replacement state could not be read.");

    foreach (string name in new[] { "PendingFileRenameOperations", "PendingFileRenameOperations2" })
    {
        if (sessionManager.GetValue(name) is string[] pending &&
            pending.Any(path => path.Contains(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Windows has pending file replacements in this installation. Restart Windows before continuing.");
    }
}

static void VerifyInstalledFiles(string root, string expectedManifest, string expectedSignature)
{
    CheckFilesReady(root);
    using var manifest = OpenInstalledFile(root, "manifest.json");
    RequireDigest(manifest, expectedManifest, "manifest.json");
    manifest.Position = 0;
    using var document = JsonDocument.Parse(manifest);
    var files = document.RootElement.GetProperty("files");
    var verified = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    foreach (var file in files.EnumerateArray())
    {
        string relative = file.GetProperty("path").GetString() ?? throw new InvalidDataException("Missing manifest path.");
        if (!verified.Add(relative))
            throw new InvalidDataException("Duplicate path in the installer manifest.");

        using var installed = OpenInstalledFile(root, relative);
        if (installed.Length != file.GetProperty("bytes").GetInt64())
            throw new InvalidDataException($"Installed file has an unexpected length: {relative}");
        RequireDigest(installed, file.GetProperty("sha256").GetString()!, relative);
    }

    if (!verified.Contains("engine/kvp-server-production.exe"))
        throw new InvalidDataException("The signed manifest does not include the engine.");
    using var signature = OpenInstalledFile(root, "manifest.p7s");
    RequireDigest(signature, expectedSignature, "manifest.p7s");
}

static void RunEngineBinding(string root, Guid product, string expectedManagementHash, string action)
{
    bool rollback = action == "restore-engine-binding";
    var transition = UpgradeServiceStop.EngineBindingOperation(root, product, allowMissing: action != "rebind-engine");
    if (transition is not { } binding) return;
    if (rollback) UpgradeServiceStop.BeginBindingRollback(product);

    const string relative = "api/Kermaria.ControlApi.exe";
    string executable = Path.Combine(root, "api", "Kermaria.ControlApi.exe");
    StorageSecurity.Verify(executable, false);
    using var pinned = OpenInstalledFile(root, relative);
    RequireDigest(pinned, expectedManagementHash, relative);

    var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = root,
        RedirectStandardError = true };
    start.ArgumentList.Add(action switch
    {
        "commit-engine-binding" => "--commit-msi-engine-package",
        "restore-engine-binding" => "--restore-msi-engine-package",
        _ => "--refresh-msi-engine-package"
    });
    start.ArgumentList.Add(binding.Operation.ToString("N"));
    if (action == "rebind-engine")
        start.ArgumentList.Add(binding.EngineWasRunning ? "running" : "stopped");
    using var process = Process.Start(start) ?? throw new IOException("Could not start the installed package maintenance.");
    string diagnostic = "msi_engine_binding_failed";
    const string prefix = "KERMARIA_MSI_DIAGNOSTIC=";
    while (process.StandardError.ReadLine() is { } line)
        if (line.StartsWith(prefix, StringComparison.Ordinal) && line.Length <= prefix.Length + 80 &&
            line[prefix.Length..].All(c => char.IsAsciiLetterLower(c) || c == '_'))
            diagnostic = line[prefix.Length..];
    process.WaitForExit();
    UpgradeServiceStop.RecordBindingDiagnostic(product, binding.Operation, action, process.ExitCode == 0 ? "ok" : diagnostic);
    if (process.ExitCode != 0) throw new InvalidOperationException("Engine package binding failed: " + diagnostic);
    if (rollback) UpgradeServiceStop.CompleteBindingRollback(product);
}

static FileStream OpenInstalledFile(string root, string relative)
{
    if (relative.Split('/').Any(part => part is "" or "." or ".." || part.IndexOfAny(['\\', ':']) >= 0))
        throw new InvalidDataException("Invalid path in the installer manifest.");

    string fullPath = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
    for (var directory = new DirectoryInfo(Path.GetDirectoryName(fullPath)!); directory is not null; directory = directory.Parent)
    {
        if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException($"Installed directory is missing or redirected: {relative}");
    }

    var file = new FileInfo(fullPath);
    if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
        throw new InvalidDataException($"Installed file is missing or redirected: {relative}");
    return file.Open(FileMode.Open, FileAccess.Read, FileShare.Read);
}

static void RequireDigest(Stream file, string expected, string relative)
{
    if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(expected)))
        throw new InvalidDataException($"Installed file does not match the installer manifest: {relative}");
}
