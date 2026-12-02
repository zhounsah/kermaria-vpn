using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Kermaria.Agent;

internal sealed class TapDhcpWindowsBackend : ITapDhcpBackend
{
    private static readonly string[] StaticDnsKeys = ["NameServer", "Domain", "SearchList"];

    internal static void RequireNoStaticDns(IEnumerable<object?> values)
    {
        foreach (object? setting in values)
            if (setting is not null && (setting is not string text || !string.IsNullOrWhiteSpace(text)))
                throw new InvalidDataException("tap_dhcp_static_dns_present");
    }

    internal static void RequireSafeAddresses(IEnumerable<(IPAddress Address, PrefixOrigin Origin, int Prefix)> addresses)
    {
        var all = addresses.ToArray();
        var apipa = all.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
            a.Address.GetAddressBytes()[0] == 169 && a.Address.GetAddressBytes()[1] == 254).ToArray();
        if (apipa.Length > 1 || apipa.Any(a => a.Origin != PrefixOrigin.WellKnown || a.Prefix != 16 ||
                a.Address.GetAddressBytes()[2] is 0 or 255) ||
            all.Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                (!a.Address.IsIPv6LinkLocal || a.Origin == PrefixOrigin.Manual)))
            throw new InvalidDataException("tap_dhcp_foreign_address_or_gateway");
    }

    public TapDhcpSnapshot Capture(TapWindows6Binding binding, int index)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n => Guid.TryParse(n.Id, out var id) && id == binding.InterfaceId).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("tap_dhcp_adapter_ambiguous");
        var nic = matches[0]; var properties = nic.GetIPProperties();
        var ipv4 = properties.GetIPv4Properties() ?? throw new InvalidDataException("tap_dhcp_ipv4_unavailable");
        if (ipv4.Index != index || nic.OperationalStatus is not (OperationalStatus.Up or OperationalStatus.Down) ||
            !string.Equals(Convert.ToHexString(nic.GetPhysicalAddress().GetAddressBytes()), binding.MacHex, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("tap_dhcp_adapter_changed");
        RequireSafeAddresses(properties.UnicastAddresses.Select(a => (a.Address, a.PrefixOrigin, a.PrefixLength)));
        var apipa = properties.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
            a.Address.GetAddressBytes()[0] == 169 && a.Address.GetAddressBytes()[1] == 254).SingleOrDefault();
        var addresses = properties.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
            !(a.Address.GetAddressBytes()[0] == 169 && a.Address.GetAddressBytes()[1] == 254)).ToArray();
        if (addresses.Length > 1 || properties.GatewayAddresses.Count != 0)
            throw new InvalidDataException("tap_dhcp_foreign_address_or_gateway");
        using var v4 = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{binding.InterfaceId:B}")
            ?? throw new InvalidDataException("tap_dhcp_registry_unavailable");
        using var v6 = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{binding.InterfaceId:B}")
            ?? throw new InvalidDataException("tap_dhcp_registry_unavailable");
        foreach (var key in new[] { v4, v6 })
            RequireNoStaticDns(StaticDnsKeys.Select(name => key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)));
        using var query = new ManagementObjectSearcher($"SELECT Destination,Mask,NextHop,Protocol FROM Win32_IP4RouteTable WHERE InterfaceIndex={index}");
        using var rows = query.Get();
        var routes = new List<TapDhcpRoute>();
        foreach (ManagementObject row in rows) using (row)
            routes.Add(new(row["Destination"] as string ?? throw new InvalidDataException("tap_dhcp_route_invalid"),
                row["Mask"] as string ?? "", row["NextHop"] as string ?? throw new InvalidDataException("tap_dhcp_route_invalid"),
                Convert.ToUInt32(row["Protocol"])));
        var address = addresses.SingleOrDefault();
        return new(binding.InterfaceId, binding.MacHex, index, ipv4.IsDhcpEnabled, nic.OperationalStatus == OperationalStatus.Up,
            address?.Address.ToString() ?? "", address?.PrefixLength ?? 0, address?.PrefixOrigin.ToString() ?? "",
            v4.GetValue("DhcpIPAddress") as string ?? "", v4.GetValue("DhcpServer") as string ?? "",
            Convert.ToInt64(v4.GetValue("LeaseObtainedTime") ?? 0), Convert.ToInt64(v4.GetValue("LeaseTerminatesTime") ?? 0),
            properties.DnsAddresses.Select(a => a.ToString()).Order(StringComparer.Ordinal).ToArray(),
            routes.OrderBy(r => r.Destination, StringComparer.Ordinal).ThenBy(r => r.Mask, StringComparer.Ordinal)
                .ThenBy(r => r.NextHop, StringComparer.Ordinal).ThenBy(r => r.Protocol).ToArray(),
            apipa?.Address.ToString() ?? "", apipa?.PrefixLength ?? 0,
            properties.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && a.Address.IsIPv6LinkLocal)
                .Select(a => a.Address.ToString()).Order(StringComparer.Ordinal).ToArray());
    }

    public uint Release(TapWindows6Binding binding, int index, TapDhcpSnapshot expected, CancellationToken stop)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        using var query = new ManagementObjectSearcher($"SELECT * FROM Win32_NetworkAdapterConfiguration WHERE InterfaceIndex={index}");
        using var items = query.Get();
        var rows = items.Cast<ManagementObject>().ToArray();
        try
        {
            if (rows.Length != 1 || !Guid.TryParse(rows[0]["SettingID"] as string, out var id) || id != binding.InterfaceId ||
                rows[0]["DHCPEnabled"] is not true || !TapDhcpLeaseLifecycle.SameLease(Capture(binding, index), expected))
                throw new InvalidDataException("tap_dhcp_state_changed_before_release");
            stop.ThrowIfCancellationRequested();
            using var result = rows[0].InvokeMethod("ReleaseDHCPLease", null, new InvokeMethodOptions { Timeout = TimeSpan.FromSeconds(8) });
            return Convert.ToUInt32(result?["ReturnValue"] ?? throw new IOException("tap_dhcp_release_no_result"));
        }
        finally { foreach (var row in rows) row.Dispose(); }
    }
}

// Reuses the machine profile directory trust checks and an exclusive lock.
// A pre-existing or partially written journal is never reset automatically.
internal sealed class TapDhcpProtectedJournal : ITapDhcpJournal
{
    private readonly DirectoryInfo directory;
    private readonly string path;
    private readonly FileStream heldLock;
    private static readonly JsonSerializerOptions Options = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 12 };

    internal TapDhcpProtectedJournal(string root, Guid interfaceId)
    {
        if (!OperatingSystem.IsWindows() || interfaceId == Guid.Empty || !Path.IsPathFullyQualified(root) ||
            root.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(Path.GetPathRoot(root)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("tap_dhcp_journal_path_invalid");
        directory = new DirectoryInfo(Path.GetFullPath(root));
        PrepareRoot(directory.FullName, L3ActiveProfiles.DirectoryPath, Directory.Exists, CreateCanonicalRoot, _ => CheckDirectory());
        path = Path.Combine(directory.FullName, "tap-dhcp-" + interfaceId.ToString("N") + ".json");
        string lockPath = Path.Combine(directory.FullName, "tap-dhcp-" + interfaceId.ToString("N") + ".lock");
        CheckFile(lockPath);
        heldLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try { CheckFile(lockPath); } catch { heldLock.Dispose(); throw; }
    }
    internal static void PrepareRoot(string root, string canonical, Func<string, bool> exists,
        Action<string> create, Action<string> validate)
    {
        if (!exists(root))
        {
            if (!string.Equals(Path.GetFullPath(root), Path.GetFullPath(canonical), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("tap_dhcp_journal_path_invalid");
            create(root);
        }
        // Never repair or replace an existing directory with a bad ACL.
        validate(root);
    }
    private static void CreateCanonicalRoot(string root)
    {
        string common = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string relative = Path.GetRelativePath(common, root);
        if (Path.IsPathRooted(relative) || relative == "." || relative == ".." ||
            relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidDataException("tap_dhcp_journal_path_invalid");
        var baseDirectory = new DirectoryInfo(common);
        RequireSafeAncestors(baseDirectory);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var kind in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(kind, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        var current = baseDirectory;
        foreach (string part in relative.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            if (part is "." or "..") throw new InvalidDataException("tap_dhcp_journal_path_invalid");
            var next = new DirectoryInfo(Path.Combine(current.FullName, part));
            bool created = false;
            if (!next.Exists)
            {
                if (Path.Exists(next.FullName)) throw new InvalidDataException("tap_dhcp_journal_path_invalid");
                next.Create(security);
                created = true;
            }
            // A newly created directory must already satisfy the product's
            // strict profile ACL. Existing ancestors retain the established
            // ancestor policy and are never repaired here.
            if (created || string.Equals(next.FullName, root, StringComparison.OrdinalIgnoreCase))
            {
                PilotProfilesLab.CheckDirectory(next);
                L3ServiceLab.RequireDacl(next.GetAccessControl());
            }
            else RequireSafeAncestors(next);
            current = next;
        }
    }
    private static void RequireSafeAncestors(DirectoryInfo start)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var installer = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        bool Trusted(SecurityIdentifier? sid) => sid == system || sid == admins || sid == installer;
        for (DirectoryInfo? item = start; item is not null; item = item.Parent)
        {
            item.Refresh();
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("tap_dhcp_journal_path_invalid");
            var acl = item.GetAccessControl();
            L3ServiceLab.RequireDacl(acl);
            if (!Trusted(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier))
                throw new InvalidDataException("tap_dhcp_journal_path_invalid");
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow &&
                    (rule.FileSystemRights & (FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference))
                    throw new InvalidDataException("tap_dhcp_journal_path_invalid");
        }
    }
    private void CheckDirectory() { PilotProfilesLab.CheckDirectory(directory); L3ServiceLab.RequireDacl(directory.GetAccessControl()); }
    private static void CheckFile(string file)
    {
        var info = new FileInfo(file);
        if (!info.Exists) return;
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("tap_dhcp_journal_redirected");
        var acl = info.GetAccessControl(); PilotProfilesLab.CheckAcl(acl); L3ServiceLab.RequireDacl(acl);
    }
    public TapDhcpJournal? Read()
    {
        CheckDirectory(); CheckFile(path);
        if (!File.Exists(path)) return null;
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 131072) throw new InvalidDataException("tap_dhcp_journal_invalid");
        using var memory = new MemoryStream(); input.CopyTo(memory);
        return ParseJournal(memory.ToArray());
    }
    // Parsing has no filesystem side effects; Read still performs all of the
    // directory, reparse-point, ACL and size checks before calling it.
    internal static TapDhcpJournal ParseJournal(byte[] bytes)
    {
        if (bytes is null || bytes.Length is <= 0 or > 131072) throw new InvalidDataException("tap_dhcp_journal_invalid");
        try { return ParseJournalCore(bytes); }
        catch (Exception error) when (error is JsonException or System.Text.DecoderFallbackException or InvalidDataException)
        { throw new InvalidDataException("tap_dhcp_journal_invalid", error); }
    }
    private static TapDhcpJournal ParseJournalCore(byte[] bytes)
    {
        if (bytes[^1] != (byte)'\n') throw new InvalidDataException("tap_dhcp_journal_invalid");
        string text = new System.Text.UTF8Encoding(false, true).GetString(bytes);
        string[] lines = text.Split('\n');
        if (lines.Length is < 2 or > 5 || lines[^1] != "") throw new InvalidDataException("tap_dhcp_journal_invalid");
        TapDhcpJournal? previous = null;
        foreach (string line in lines[..^1])
        {
            using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 12 });
            PilotProfilesLab.ValidateUnique(json.RootElement);
            var next = json.Deserialize<TapDhcpJournal>(Options) ?? throw new InvalidDataException("tap_dhcp_journal_invalid");
            if (!ValidTransition(previous, next)) throw new InvalidDataException("tap_dhcp_journal_invalid");
            previous = next;
        }
        return previous ?? throw new InvalidDataException("tap_dhcp_journal_invalid");
    }
    private static bool ValidTransition(TapDhcpJournal? previous, TapDhcpJournal next)
    {
        if (next.Generation == Guid.Empty || next.Session is not { Length: 32 } || !next.Session.All(Uri.IsHexDigit) ||
            next.Binding is null || next.Baseline is null || next.Index <= 0 || next.Started <= 0) return false;
        if (previous is null) return next.Phase == "prepared" && next.Lease is null;
        if (previous.Generation != next.Generation || previous.Session != next.Session || previous.Binding != next.Binding ||
            previous.Index != next.Index || previous.Started != next.Started ||
            JsonSerializer.Serialize(previous.Baseline) != JsonSerializer.Serialize(next.Baseline)) return false;
        return (previous.Phase, next.Phase) switch
        {
            ("prepared", "owned") => next.Lease is not null,
            ("prepared", "released") => next.Lease is null,
            ("owned", "release_started") or ("release_started", "released") =>
                previous.Lease is not null && JsonSerializer.Serialize(previous.Lease) == JsonSerializer.Serialize(next.Lease),
            _ => false
        };
    }
    public void Save(TapDhcpJournal value)
    {
        CheckDirectory(); CheckFile(path);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, Options);
        var previous = Read();
        if (bytes.Length > 32768 || !ValidTransition(previous, value)) throw new InvalidDataException("tap_dhcp_journal_invalid");
        using (var stream = new FileStream(path, previous is null ? FileMode.CreateNew : FileMode.Append,
            FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { stream.Write(bytes); stream.WriteByte((byte)'\n'); stream.Flush(true); }
        CheckFile(path);
    }
    public void Clear() { CheckDirectory(); CheckFile(path); File.Delete(path); if (File.Exists(path)) throw new IOException("tap_dhcp_journal_clear_failed"); }
    public void Dispose() => heldLock.Dispose();
}
