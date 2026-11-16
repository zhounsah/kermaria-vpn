using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Net.NetworkInformation;
[assembly: InternalsVisibleTo("Kermaria.ProductionGuard.Tests")]

namespace Kermaria.ProductionMigration;

// This verifies a separately authorized, hash-pinned operator receipt. It neither
// creates approval nor substitutes for the Rust signed data-policy verification.
public enum GuardPhase { Install, Runtime, Repair, Uninstall }

public static class ProductionGuard
{
    private static readonly string[] Gates = ["inventory", "backup_restore", "clone_native_lifecycle", "identity_cng_crl",
        "approved_data_policy", "tls_native_e2e", "windows_l3_e2e", "rollback_data_compatibility", "out_of_band_access", "clean_source", "legacy_msi_retirement"];
    private static readonly string[] ClientServices = ["KermariaVpnService", "KermariaVpnPolicy", "KermariaVpnTrayManager", "KermariaVpnTunnel", "KermariaVpnUpdater"];
    private static readonly string[] ServerServices = ["KermariaVpnServerEngine", "KermariaVpnServerManagement", "KermariaVpnServerCrl"];
    internal sealed record InstalledService(string Name, string CommandLineSha256);
    internal sealed record InstalledMsi(int State, string ProductCode, string Version, string LocalPackageSha256);
    internal static bool Hash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    internal static void ValidateClientPlatform(bool nativeX64, string? build, string? productType)
    {
        if (!nativeX64 || !int.TryParse(build, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int number) || number < 22000 ||
            !string.Equals(productType, "WinNT", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Windows 11 x64 client platform required");
    }
    internal static void VerifyCurrentClientPlatform()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var os = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        using var product = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions");
        ValidateClientPlatform(RuntimeInformation.OSArchitecture == Architecture.X64,
            os?.GetValue("CurrentBuildNumber") as string, product?.GetValue("ProductType") as string);
    }
    internal static string ImagePathSha256(string image) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(image)));
    private static bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);

    private static void ProtectedPath(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || path.AsSpan(2).Contains(':')) throw new InvalidDataException("Protected local receipt path required");
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Receipt absent or redirected");
        void Check(FileSystemSecurity acl, bool ancestor = false)
        {
            var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            if (raw.DiscretionaryAcl is null || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                !(Trusted(owner) || ancestor && owner.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")) throw new InvalidDataException("Receipt owner/DACL not trusted");
            var writes = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (!ancestor) writes |= FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rule.FileSystemRights & writes) != 0 && !(Trusted((SecurityIdentifier)rule.IdentityReference) || ancestor && rule.IdentityReference.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")) throw new InvalidDataException("Receipt path writable by untrusted principal");
        }
        Check(file.GetAccessControl());
        for (var dir = file.Directory; dir is not null; dir = dir.Parent)
        {
            if (!dir.Exists || (dir.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Receipt ancestor unsafe");
            var acl = dir.GetAccessControl();
            Check(acl, ancestor: true);
        }
    }
    internal static void Unique(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject()) { if (!names.Add(property.Name)) throw new InvalidDataException("Duplicate receipt field"); Unique(property.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array) foreach (var child in element.EnumerateArray()) Unique(child);
    }
    internal static void Validate(JsonElement root, string target, string edition, string version, string packageHash,
        string machineFingerprint, DateTimeOffset now, Action<string, string> checkEvidence, Func<InstalledService[]>? enumerateServices = null, Func<string[]>? enumerateProducts = null, GuardPhase phase = GuardPhase.Runtime, Func<bool>? endpointOccupied = null, int? actualEndpointPort = null, Func<string, InstalledMsi>? installedMsi = null, string? transactionProductCode = null)
    {
        Unique(root);
        string Text(string name) => root.GetProperty(name).GetString() ?? "";
        bool fresh = Text("schema") == "kermaria-production-postcleanup-receipt-v2";
        if (!fresh || Text("scope") != "PRODUCTION_CUTOVER" ||
            Text("target") != target || Text("edition") != edition || Text("version") != version ||
            !Hash(packageHash) || !string.Equals(Text("packageSha256"), packageHash, StringComparison.OrdinalIgnoreCase) ||
            Text("machineFingerprint") != machineFingerprint || root.GetProperty("confirmedByUser").ValueKind != JsonValueKind.True)
            throw new InvalidDataException("Production receipt binding/confirmation invalid");
        var issued = root.GetProperty("issuedAtUtc").GetDateTimeOffset(); var expires = root.GetProperty("expiresAtUtc").GetDateTimeOffset();
        if (issued > now || expires <= now || expires <= issued || expires - issued > TimeSpan.FromHours(4)) throw new InvalidDataException("Production receipt expired or invalid");
        var required = Gates.Concat(["post_cleanup_inventory", "preserved_state", "new_family_isolation", "msi_provenance"])
            .Concat(edition == "server" ? ["endpoint_coexistence"] : Array.Empty<string>()).ToHashSet(StringComparer.Ordinal);
        foreach (var gate in root.GetProperty("matrix").EnumerateArray())
        {
            string name = gate.GetProperty("gate").GetString() ?? "";
            if (!required.Remove(name) || gate.GetProperty("status").GetString() != "GREEN" ||
                gate.GetProperty("scope").GetString() is not ("native_isolated_clone" or "production_readonly")) throw new InvalidDataException("Native gate absent, repeated or not GREEN");
            if (name is "clone_native_lifecycle" or "tls_native_e2e" or "windows_l3_e2e" or "rollback_data_compatibility" or "endpoint_coexistence" or "legacy_msi_retirement" or "new_family_isolation")
                if (gate.GetProperty("scope").GetString() != "native_isolated_clone") throw new InvalidDataException("Clone qualification required");
            string digest = gate.GetProperty("sha256").GetString() ?? "";
            if (!Hash(digest)) throw new InvalidDataException("Evidence digest invalid");
            checkEvidence(gate.GetProperty("file").GetString() ?? "", digest);
            if (name == "msi_provenance" && !string.Equals(digest, root.GetProperty("postCleanup").GetProperty("residualMsi").GetProperty("provenanceSha256").GetString(), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("MSI provenance digest mismatch");
        }
        if (required.Count != 0) throw new InvalidDataException("Native qualification gates missing");
        var sourceMsi = root.GetProperty("postCleanup").GetProperty("residualMsi");
        checkEvidence(sourceMsi.GetProperty("sourceMsiFile").GetString() ?? "", sourceMsi.GetProperty("sourceMsiSha256").GetString() ?? "");
        ValidatePostCleanup(root, edition, enumerateServices, enumerateProducts, phase, endpointOccupied, actualEndpointPort, installedMsi, transactionProductCode, version);
    }

    internal static void ValidatePostCleanup(JsonElement root, string edition, Func<InstalledService[]>? enumerateServices = null, Func<string[]>? enumerateProducts = null, GuardPhase phase = GuardPhase.Runtime, Func<bool>? endpointOccupied = null, int? actualEndpointPort = null, Func<string, InstalledMsi>? installedMsi = null, string? transactionProductCode = null, string? packageVersion = null)
    {
        if (!Enum.IsDefined(phase) || edition is not ("client" or "server")) throw new InvalidDataException("Guard phase/edition invalid");
        Unique(root);
        // The protected receipt authorizes an exact complete service contract.
        // During staged creation, runtime may observe only a subset.
        string[] allowed = edition == "client" ? ClientServices : ServerServices;
        var approved = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var service in root.GetProperty("newServices").EnumerateArray())
        {
            string name = service.GetProperty("name").GetString() ?? "";
            string digest = service.GetProperty("commandLineSha256").GetString() ?? "";
            if (!allowed.Contains(name, StringComparer.Ordinal) || !Hash(digest) || !approved.TryAdd(name, digest))
                throw new InvalidDataException("Invalid approved service contract");
        }
        if (approved.Count != allowed.Length) throw new InvalidDataException("Complete approved newServices required");
        // Historical absence is evidence; current services are independently checked.
        var snapshot = root.GetProperty("postCleanup");
        if (snapshot.GetProperty("inventoryComplete").ValueKind != JsonValueKind.True ||
            snapshot.GetProperty("preservedStateUnchanged").ValueKind != JsonValueKind.True ||
            snapshot.GetProperty("legacyServices").GetArrayLength() != 0)
            throw new InvalidDataException("Post-cleanup evidence incomplete");
        var residual = snapshot.GetProperty("residualMsi");
        if (residual.GetProperty("detectionOnly").ValueKind != JsonValueKind.True ||
            residual.GetProperty("newFamilyIsolated").ValueKind != JsonValueKind.True ||
            !Hash(residual.GetProperty("provenanceSha256").GetString()))
            throw new InvalidDataException("Residual MSI isolation/provenance required");
        var expected = residual.GetProperty("productCodes").EnumerateArray().Select(x => x.GetString() ?? "").ToArray();
        string registration = residual.GetProperty("registrationState").GetString() ?? "";
        if ((registration == "registered" && expected.Length == 0) || (registration == "absent" && expected.Length != 0) ||
            registration is not ("registered" or "absent") || !Hash(residual.GetProperty("sourceMsiSha256").GetString()) ||
            expected.Any(x => !Guid.TryParseExact(x, "B", out _)) || expected.Distinct(StringComparer.OrdinalIgnoreCase).Count() != expected.Length)
            throw new InvalidDataException("Residual ProductCodes invalid");
        if (edition == "server" && (snapshot.GetProperty("tunnelPort").GetInt32() is <1 or >65535 ||
            snapshot.GetProperty("protectedServicesUnchanged").ValueKind != JsonValueKind.True ||
            snapshot.GetProperty("fallbackAllowed").ValueKind != JsonValueKind.False))
            throw new InvalidDataException("Explicit endpoint and protected-service evidence required");
        if (actualEndpointPort is not null && (actualEndpointPort is <1 or >65535 || snapshot.GetProperty("tunnelPort").GetInt32() != actualEndpointPort)) throw new InvalidDataException("Receipt endpoint differs from actual engine configuration");
        if (phase == GuardPhase.Install && edition == "server" &&
            (endpointOccupied ?? (() => IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x => x.Port == snapshot.GetProperty("tunnelPort").GetInt32())))())
            throw new InvalidDataException("Configured endpoint already has a listener before installation");
        var installedServices = (enumerateServices ?? LiveKermariaServices)();
        var observed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var service in installedServices)
        {
            if (phase == GuardPhase.Install || !observed.Add(service.Name) ||
                !approved.TryGetValue(service.Name, out string? expectedImage) || !Hash(service.CommandLineSha256) ||
                !string.Equals(expectedImage, service.CommandLineSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Unapproved, legacy or changed SCM service");
        }
        if (phase is GuardPhase.Repair or GuardPhase.Uninstall && (edition != "client" || observed.Count != allowed.Length))
            throw new InvalidDataException("Maintenance requires all client services");
        // Runtime does not attest port ownership or tunnel health. The actual
        // engine must bind exclusively and fail if an adverse listener owns it.
        var newProductCodes = root.TryGetProperty("newMsiProductCodes", out var codes) ? codes.EnumerateArray().Select(x => x.GetString() ?? "").ToArray() : [];
        if (newProductCodes.Any(x => !Guid.TryParseExact(x, "B", out _)) || newProductCodes.Distinct(StringComparer.OrdinalIgnoreCase).Count() != newProductCodes.Length ||
            newProductCodes.Intersect(expected, StringComparer.OrdinalIgnoreCase).Any() || edition == "server" && newProductCodes.Length != 0 || newProductCodes.Length > 1)
            throw new InvalidDataException("New MSI identity not isolated from residual registrations");
        if (phase is GuardPhase.Repair or GuardPhase.Uninstall)
        {
            if (edition != "client" || !root.TryGetProperty("maintenance", out var maintenance) || maintenance.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Maintenance authorization missing");
            string operation = maintenance.GetProperty("operation").GetString() ?? "";
            string productCode = maintenance.GetProperty("installedProductCode").GetString() ?? "";
            string installedVersion = maintenance.GetProperty("installedVersion").GetString() ?? "";
            string cachedHash = maintenance.GetProperty("localPackageSha256").GetString() ?? "";
            if (operation != (phase == GuardPhase.Repair ? "repair" : "uninstall") ||
                !Guid.TryParseExact(productCode, "B", out _) || !Guid.TryParseExact(transactionProductCode, "B", out _) ||
                !string.Equals(productCode, transactionProductCode, StringComparison.OrdinalIgnoreCase) ||
                newProductCodes.Length != 1 || !string.Equals(productCode, newProductCodes[0], StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(packageVersion) || installedVersion != packageVersion || !Hash(cachedHash))
                throw new InvalidDataException("Maintenance receipt binding invalid");
            var registered = (installedMsi ?? LiveInstalledMsi)(productCode);
            if (registered.State != 5 || !string.Equals(registered.ProductCode, productCode, StringComparison.OrdinalIgnoreCase) ||
                registered.Version != installedVersion || !Hash(registered.LocalPackageSha256) ||
                !string.Equals(registered.LocalPackageSha256, cachedHash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Installed MSI identity or cached package mismatch");
        }
        var products = (enumerateProducts ?? LiveResidualProducts)().Except(newProductCodes, StringComparer.OrdinalIgnoreCase);
        if (!products.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).SequenceEqual(expected.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase))
            throw new InvalidDataException("Residual MSI inventory changed");
    }

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int MsiQueryProductStateW(string productCode);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetProductInfoW(string productCode, string property, StringBuilder value, ref uint size);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetProductInfoExW(string productCode, string? userSid, uint context, string property, StringBuilder value, ref uint size);
    private static string MachineMsiProperty(string productCode, string property)
    {
        var value = new StringBuilder(32768);
        uint size = (uint)value.Capacity;
        // MSIINSTALLCONTEXT_MACHINE: do not accept a per-user registration.
        if (MsiGetProductInfoExW(productCode, null, 4, property, value, ref size) != 0 || size == 0 || size >= value.Capacity)
            throw new InvalidDataException("Machine MSI property unavailable");
        return value.ToString();
    }
    private static string InstalledMsiProperty(string productCode, string property)
    {
        var value = new StringBuilder(32768);
        uint size = (uint)value.Capacity;
        if (MsiGetProductInfoW(productCode, property, value, ref size) != 0 || size == 0 || size >= value.Capacity)
            throw new InvalidDataException("Installed MSI property unavailable");
        return value.ToString();
    }
    private static InstalledMsi LiveInstalledMsi(string productCode)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        int state = MsiQueryProductStateW(productCode);
        if (state != 5) throw new InvalidDataException("Installed MSI is not in DEFAULT state");
        string version = InstalledMsiProperty(productCode, "VersionString"); // MSI ProductVersion
        string path = InstalledMsiProperty(productCode, "LocalPackage");
        // MsiGetProductInfo can return a non-cache path. Require agreement with
        // the documented machine-context cache path from MsiGetProductInfoEx.
        string machinePath = MachineMsiProperty(productCode, "LocalPackage");
        string machineVersion = MachineMsiProperty(productCode, "VersionString");
        if (!string.Equals(path, machinePath, StringComparison.OrdinalIgnoreCase) || version != machineVersion)
            throw new InvalidDataException("Installed MSI machine registration differs");
        ProtectedPath(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 or > 1073741824) throw new InvalidDataException("Installed MSI cache size invalid");
        string hash = Convert.ToHexString(SHA256.HashData(file));
        return new InstalledMsi(state, productCode, version, hash);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumServicesStatusEx(IntPtr manager, int level, uint type, uint state, IntPtr buffer, uint size, out uint needed, out uint returned, ref uint resume, string? group);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess { public uint type, state, controls, win32Exit, serviceExit, checkpoint, waitHint, processId, flags; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct EnumeratedService { public IntPtr name, displayName; public ServiceStatusProcess status; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        public uint serviceType, startType, errorControl;
        public IntPtr binaryPathName, loadOrderGroup;
        public uint tagId;
        public IntPtr dependencies, serviceStartName, displayName;
    }
    private static string ReadScmImageHash(IntPtr manager, string name)
    {
        IntPtr service = OpenService(manager, name, 0x0001); // SERVICE_QUERY_CONFIG only
        if (service == IntPtr.Zero) throw new InvalidDataException("Service configuration unavailable");
        try
        {
            if (QueryServiceConfig(service, IntPtr.Zero, 0, out uint needed) || Marshal.GetLastWin32Error() != 122 || needed == 0 || needed > 1048576)
                throw new InvalidDataException("Service configuration sizing failed");
            IntPtr buffer = Marshal.AllocHGlobal(checked((int)needed));
            try
            {
                if (!QueryServiceConfig(service, buffer, needed, out _)) throw new InvalidDataException("Service configuration changed");
                var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                string image = Marshal.PtrToStringUni(config.binaryPathName) ?? throw new InvalidDataException("Service ImagePath unavailable");
                if (image.Length == 0) throw new InvalidDataException("Service ImagePath empty");
                return ImagePathSha256(image);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseServiceHandle(service); }
    }

    private static InstalledService[] LiveKermariaServices()
    {
        IntPtr manager = OpenSCManager(null, null, 0x0005); // SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE
        if (manager == IntPtr.Zero) throw new InvalidDataException("SCM inventory unavailable");
        try
        {
            uint resume = 0;
            if (EnumServicesStatusEx(manager, 0, 0x3f, 3, IntPtr.Zero, 0, out uint needed, out _, ref resume, null) || Marshal.GetLastWin32Error() != 234 || needed == 0 || needed > 16777216)
                throw new InvalidDataException("SCM inventory sizing failed");
            IntPtr buffer = Marshal.AllocHGlobal(checked((int)needed));
            try
            {
                resume = 0;
                if (!EnumServicesStatusEx(manager, 0, 0x3f, 3, buffer, needed, out _, out uint count, ref resume, null) || resume != 0)
                    throw new InvalidDataException("SCM inventory incomplete");
                var result = new List<InstalledService>();
                int stride = Marshal.SizeOf<EnumeratedService>();
                for (int i = 0; i < count; i++)
                {
                    var item = Marshal.PtrToStructure<EnumeratedService>(IntPtr.Add(buffer, checked(i * stride)));
                    string name = Marshal.PtrToStringUni(item.name) ?? throw new InvalidDataException("SCM name unavailable");
                    if (name.StartsWith("Kermaria", StringComparison.OrdinalIgnoreCase)) result.Add(new InstalledService(name, ReadScmImageHash(manager, name)));
                }
                return result.ToArray();
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseServiceHandle(manager); }
    }

    private static string[] LiveResidualProducts()
    {
        return MsiProductInventory.Read().Select(x => x.ProductCode).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
    public static void Verify(string receiptPath, string receiptSha256, string targetMachine, string edition, string version, string packageSha256, GuardPhase phase = GuardPhase.Runtime) => VerifyCore(receiptPath,receiptSha256,targetMachine,edition,version,packageSha256,phase,null,null);
    public static void VerifyEndpoint(string receiptPath, string receiptSha256, string targetMachine, string edition, string version, string packageSha256,int actualEndpointPort, GuardPhase phase = GuardPhase.Runtime) => VerifyCore(receiptPath,receiptSha256,targetMachine,edition,version,packageSha256,phase,actualEndpointPort,null);
    public static void VerifyMaintenance(string receiptPath, string receiptSha256, string targetMachine, string edition, string version, string packageSha256, GuardPhase phase, string productCode)
    {
        if (phase is not (GuardPhase.Repair or GuardPhase.Uninstall) || edition != "client") throw new InvalidDataException("Invalid maintenance phase or edition");
        VerifyCore(receiptPath,receiptSha256,targetMachine,edition,version,packageSha256,phase,null,productCode);
    }
    private static void VerifyCore(string receiptPath, string receiptSha256, string targetMachine, string edition, string version, string packageSha256, GuardPhase phase,int? actualEndpointPort, string? transactionProductCode)
    {
        if (!OperatingSystem.IsWindows() || edition is not ("client" or "server") || !Hash(receiptSha256) || !Enum.IsDefined(phase)) throw new InvalidDataException("Production guard arguments invalid");
        if (edition == "client") VerifyCurrentClientPlatform(); // Independently recheck; never trust an MSI property supplied by a caller.
        if (!string.Equals(Environment.MachineName, targetMachine.Split('.')[0], StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Wrong target machine");
        ProtectedPath(receiptPath);
        using var input = new FileStream(receiptPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 1048576) throw new InvalidDataException("Receipt size invalid");
        byte[] bytes = new byte[(int)input.Length]; input.ReadExactly(bytes);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(receiptSha256))) throw new InvalidDataException("Receipt digest mismatch");
        using var machine = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", false) ?? throw new InvalidDataException("Machine fingerprint unavailable");
        string fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Environment.MachineName.ToUpperInvariant()+"\n"+(string?)machine.GetValue("MachineGuid"))));
        string directory = Path.GetDirectoryName(Path.GetFullPath(receiptPath))!;
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        Validate(document.RootElement, targetMachine, edition, version, packageSha256, fingerprint, DateTimeOffset.UtcNow, (relative, digest) => {
            if (relative.Length > 128 || relative != Path.GetFileName(relative) || relative.Contains(':') || Path.GetExtension(relative) is not (".json" or ".txt" or ".msi")) throw new InvalidDataException("Evidence must be a local report filename");
            string path = Path.Combine(directory, relative); ProtectedPath(path);
            using var evidence = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (evidence.Length < 1 || evidence.Length > (Path.GetExtension(relative) == ".msi" ? 1073741824 : 16777216) || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(evidence), Convert.FromHexString(digest))) throw new InvalidDataException("Evidence digest mismatch");
        }, phase: phase, actualEndpointPort: actualEndpointPort, transactionProductCode: transactionProductCode);
    }
}
