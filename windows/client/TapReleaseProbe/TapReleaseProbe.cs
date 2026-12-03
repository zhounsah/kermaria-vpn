using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using Kermaria.Agent;

// LAB_ONLY probe. The TAP stream is deliberately never read, written or relayed.
internal static class TapReleaseProbe
{
    private static readonly Guid P0Tap = Guid.Parse("699625ba-fa19-4967-a855-582999631d22");
    private const string P0Mac = "7E8D360DFFD7";
    private static string stage = "arguments";
    private static readonly string[] DnsRegistryKeys = ["NameServer", "Domain", "SearchList"];
    private sealed record Route(string Destination, string? Mask, string NextHop, uint Protocol);
    private sealed record Sample(Guid InterfaceId, string Mac, int Index, bool Dhcp, string Ip, int Prefix,
        string Origin, string RegistryIp, string Server, long LeaseObtained, long LeaseExpires, string[] Dns, Route[] Routes, string Media);

    private static async Task<int> Main(string[] args)
    {
        if (args is ["--selftest"]) { await SelfTest(); return 0; }
        if (args.Length != 7 || args[0] != "--run" || args[1] != "LAB_ONLY" ||
            !IPAddress.TryParse(args[2], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(args[3], out int prefix) || prefix is < 1 or > 30 ||
            !IPAddress.TryParse(args[4], out var server) || server.AddressFamily != AddressFamily.InterNetwork ||
            !IPAddress.TryParse(args[5], out var dns) || dns.AddressFamily != AddressFamily.InterNetwork ||
            !DateTimeOffset.TryParseExact(args[6], "yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var lease))
        {
            Console.Error.WriteLine("Usage: --run LAB_ONLY <IPv4> <prefix> <DHCP-server> <DNS> <lease-obtained-UTC:yyyy-MM-ddTHH:mm:ssZ>");
            return 2;
        }
        try { await Run(ip, prefix, server, dns, lease); return 0; }
        catch (Exception error) { Console.Error.WriteLine("PROBE_INCOMPLETE:" + stage + ":" + error.GetType().Name); return 1; }
    }

    private static async Task Run(IPAddress ip, int prefix, IPAddress server, IPAddress dns, DateTimeOffset lease)
    {
        stage = "target_validation";
        if (!OperatingSystem.IsWindows() || Environment.MachineName != "KVP-P0-CLIENT" ||
            Environment.GetEnvironmentVariable("KVP_TAP_RELEASE_PROBE") != "LAB_ONLY")
            throw new InvalidOperationException("Isolated P0 fixture required.");
        if (ip.ToString() != "198.51.100.100" || prefix != 24 || server.ToString() != "198.51.100.2" || dns.ToString() != "198.51.100.2")
            throw new InvalidOperationException("Unexpected P0 lease fixture.");
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException();
        stage = "discover_tap";
        var card = TapWindows6NativeDevice.Discover().Single(a => a.InterfaceGuid == P0Tap && a.Binding.MacHex == P0Mac);
        stage = "capture_disconnected";
        var before = Capture(card.Binding, card.InterfaceIndex);
        stage = "validate_disconnected";
        RequireExpected(before, ip, prefix, server, dns, lease, "Down");
        string root = @"C:\Kermaria-P0-Staging";
        stage = "verify_journal_directory";
        CheckPrivateDirectory(root);
        string journalPath = Path.Combine(root, "tap-release-no-relay.jsonl");
        stage = "create_journal";
        using var journal = new FileStream(journalPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        CheckPrivateFile(journalPath);
        void Record(string stage, object detail)
        {
            var line = JsonSerializer.SerializeToUtf8Bytes(new { utc = DateTimeOffset.UtcNow, stage, detail });
            journal.Write(line); journal.WriteByte(10); journal.Flush(true);
        }
        Record("intent", before);
        stage = "open_tap";
        await using var device = TapWindows6NativeDevice.OpenApproved(card.Binding);
        await Exercise(before, ip, prefix, server, dns, lease, device.SetMediaConnected,
            () => Capture(card.Binding, card.InterfaceIndex),
            (expected, token) => Task.Run(() => Release(card.Binding, card.InterfaceIndex, expected, token)), Record);
        Console.WriteLine("LAB_ONLY: release returned zero, observations recorded; journal=" + journalPath);
    }

    private static async Task Exercise(Sample before, IPAddress ip, int prefix, IPAddress server, IPAddress dns,
        DateTimeOffset lease, Action<bool> media, Func<Sample> capture,
        Func<Sample, CancellationToken, Task<uint>> release, Action<string, object> record)
    {
        bool uncertain = true;
        try
        {
            stage = "media_up";
            record("media_up_intent", new { before.InterfaceId });
            media(true);
            var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            Sample active;
            stage = "capture_media_up";
            do { await Task.Delay(100); active = capture(); }
            while (active.Media != "Up" && DateTimeOffset.UtcNow < deadline);
            stage = "validate_media_up";
            RequireExpected(active, ip, prefix, server, dns, lease, "Up");
            if (!SameSignature(before, active)) throw new InvalidOperationException("Lease or configuration changed when media came up.");
            record("before_release", active);
            stage = "validate_before_release";
            var immediatelyBefore = capture();
            RequireExpected(immediatelyBefore, ip, prefix, server, dns, lease, "Up");
            if (!SameSignature(active, immediatelyBefore)) throw new InvalidOperationException("Lease changed before release.");
            record("release_intent", new { interfaceId = P0Tap, leaseObtained = lease });
            stage = "release";
            using var cancel = new CancellationTokenSource();
            Task<uint> invocation = release(immediatelyBefore, cancel.Token);
            uint result;
            try { result = await invocation.WaitAsync(TimeSpan.FromSeconds(10)); }
            catch { cancel.Cancel(); throw; }
            record("release_return", new { code = result });
            if (result != 0) throw new InvalidOperationException("DHCP release not confirmed.");
            stage = "capture_after_release";
            var after = capture();
            record("after_release", after);
            stage = "validate_after_release";
            if (after.Media != "Up" || after.Ip != "" || after.RegistryIp is not ("" or "0.0.0.0") || after.Dns.Length != 0 ||
                after.Routes.Any(r => IsLeaseNetwork(r, ip, prefix)) ||
                !after.Routes.SequenceEqual(active.Routes.Where(r => !IsLeaseNetwork(r, ip, prefix))))
                throw new InvalidOperationException("DHCP cleanup not confirmed.");
            uncertain = false;
        }
        finally
        {
            try { media(false); record("media_down", new { ioctlConfirmed = true, uncertain }); }
            catch (Exception e) { stage = "media_down"; record("media_down", new { ioctlConfirmed = false, uncertain = true, error = e.GetType().Name }); throw; }
        }
    }

    private static uint Release(TapWindows6Binding binding, int index, Sample expected, CancellationToken stop)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        using var query = new ManagementObjectSearcher($"SELECT * FROM Win32_NetworkAdapterConfiguration WHERE InterfaceIndex={index}");
        using var items = query.Get();
        var rows = items.Cast<ManagementObject>().ToArray();
        try
        {
            if (rows.Length != 1 || !Guid.TryParse(rows[0]["SettingID"] as string, out var id) || id != binding.InterfaceId ||
                rows[0]["DHCPEnabled"] is not true) throw new InvalidOperationException("DHCP instance mismatch.");
            var current = Capture(binding, index);
            if (current.Media != "Up" || !SameSignature(expected, current)) throw new InvalidOperationException("DHCP state changed before invocation.");
            stop.ThrowIfCancellationRequested();
            using var reply = rows[0].InvokeMethod("ReleaseDHCPLease", null, new InvokeMethodOptions { Timeout = TimeSpan.FromSeconds(8) });
            return Convert.ToUInt32(reply?["ReturnValue"] ?? throw new InvalidOperationException("No WMI result."));
        }
        finally { foreach (var row in rows) row.Dispose(); }
    }

    private static Sample Capture(TapWindows6Binding binding, int expectedIndex)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        var nic = NetworkInterface.GetAllNetworkInterfaces().Single(n => Guid.TryParse(n.Id, out var id) && id == binding.InterfaceId);
        var props = nic.GetIPProperties(); var v4 = props.GetIPv4Properties() ?? throw new InvalidOperationException();
        if (v4.Index != expectedIndex) throw new InvalidOperationException("TAP index changed.");
        var addresses = props.UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
            !a.Address.GetAddressBytes().AsSpan(0, 2).SequenceEqual(new byte[] { 169, 254 })).ToArray();
        if (addresses.Length > 1 || props.UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && !a.Address.IsIPv6LinkLocal) ||
            props.GatewayAddresses.Count != 0)
            throw new InvalidOperationException("Foreign addressing or gateway.");
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{binding.InterfaceId:B}")
            ?? throw new InvalidOperationException("DHCP registry missing.");
        foreach (var name in DnsRegistryKeys)
        {
            object? setting = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (setting is not null && (setting is not string text || !string.IsNullOrWhiteSpace(text)))
                throw new InvalidOperationException("Static or unsupported DNS configuration present.");
        }
        using var v6key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{binding.InterfaceId:B}")
            ?? throw new InvalidOperationException("IPv6 DNS registry missing.");
        foreach (var name in DnsRegistryKeys)
        {
            object? setting = v6key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (setting is not null && (setting is not string text || !string.IsNullOrWhiteSpace(text)))
                throw new InvalidOperationException("Static or unsupported IPv6 DNS configuration present.");
        }
        string server = key.GetValue("DhcpServer") as string ?? "";
        string registryIp = key.GetValue("DhcpIPAddress") as string ?? "";
        long obtained = Convert.ToInt64(key.GetValue("LeaseObtainedTime") ?? 0);
        long expires = Convert.ToInt64(key.GetValue("LeaseTerminatesTime") ?? 0);
        using var query = new ManagementObjectSearcher($"SELECT Destination,Mask,NextHop,Protocol FROM Win32_IP4RouteTable WHERE InterfaceIndex={expectedIndex}");
        using var table = query.Get();
        var routes = new List<Route>();
        foreach (ManagementObject row in table)
            using (row) routes.Add(new(row["Destination"] as string ?? throw new InvalidOperationException("Route destination missing."),
                row["Mask"] as string, row["NextHop"] as string ?? throw new InvalidOperationException("Route next hop missing."), Convert.ToUInt32(row["Protocol"])));
        return new(binding.InterfaceId, binding.MacHex, expectedIndex, v4.IsDhcpEnabled,
            addresses.FirstOrDefault()?.Address.ToString() ?? "", addresses.FirstOrDefault()?.PrefixLength ?? 0,
            addresses.FirstOrDefault()?.PrefixOrigin.ToString() ?? "", registryIp, server, obtained, expires,
            props.DnsAddresses.Select(a => a.ToString()).Order(StringComparer.Ordinal).ToArray(),
            routes.OrderBy(r => r.Destination, StringComparer.Ordinal).ThenBy(r => r.Mask, StringComparer.Ordinal).ThenBy(r => r.NextHop, StringComparer.Ordinal).ToArray(),
            nic.OperationalStatus == OperationalStatus.Up ? "Up" : nic.OperationalStatus == OperationalStatus.Down ? "Down" : nic.OperationalStatus.ToString());
    }

    private static void RequireExpected(Sample value, IPAddress ip, int prefix, IPAddress server, IPAddress dns, DateTimeOffset lease, string media)
    {
        if (value.InterfaceId != P0Tap || value.Mac != P0Mac || value.Index <= 0 || !value.Dhcp || value.Media != media ||
            value.Ip != ip.ToString() || value.Prefix != prefix || value.Origin != "Dhcp" || value.RegistryIp != value.Ip || value.Server != server.ToString() ||
            value.LeaseObtained != lease.ToUnixTimeSeconds() || value.LeaseObtained <= 0 ||
            value.LeaseObtained > DateTimeOffset.UtcNow.ToUnixTimeSeconds() || value.LeaseExpires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() ||
            value.LeaseExpires <= value.LeaseObtained || !value.Dns.SequenceEqual(new[] { dns.ToString() }) ||
            value.Routes.Any(r => !AllowedRoute(r, ip, prefix)))
            throw new InvalidOperationException("Expected isolated P0 DHCP lease not confirmed.");
    }

    private static bool SameSignature(Sample a, Sample b) => a.InterfaceId == b.InterfaceId && a.Mac == b.Mac && a.Index == b.Index &&
        a.Dhcp == b.Dhcp && a.Ip == b.Ip && a.Prefix == b.Prefix && a.Origin == b.Origin && a.RegistryIp == b.RegistryIp &&
        a.Server == b.Server && a.LeaseObtained == b.LeaseObtained && a.LeaseExpires == b.LeaseExpires &&
        a.Dns.SequenceEqual(b.Dns) && a.Routes.SequenceEqual(b.Routes);

    private static bool IsLeaseNetwork(Route route, IPAddress ip, int prefix)
    {
        uint address = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        uint mask = uint.MaxValue << (32 - prefix);
        if (!IPAddress.TryParse(route.Destination, out var destination) || !IPAddress.TryParse(route.Mask, out var routeMask) ||
            destination.AddressFamily != AddressFamily.InterNetwork || routeMask.AddressFamily != AddressFamily.InterNetwork) return false;
        uint d = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(destination.GetAddressBytes());
        uint m = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(routeMask.GetAddressBytes());
        return (d == (address & mask) && m == mask) || (d == address && m == uint.MaxValue) ||
            (d == (address | ~mask) && m == uint.MaxValue);
    }

    private static bool AllowedRoute(Route route, IPAddress ip, int prefix)
    {
        if (route.Protocol != 2 || !IPAddress.TryParse(route.Destination, out var address)) return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return IPAddress.TryParse(route.NextHop, out var hop) && hop.Equals(IPAddress.IPv6Any) &&
                (address.IsIPv6LinkLocal || address.IsIPv6Multicast);
        return route.NextHop == "0.0.0.0" && (IsLeaseNetwork(route, ip, prefix) ||
            route is { Destination: "224.0.0.0", Mask: "240.0.0.0" } or { Destination: "255.255.255.255", Mask: "255.255.255.255" });
    }

    private static void CheckPrivateDirectory(string path)
    {
        var directory = new DirectoryInfo(path);
        for (DirectoryInfo? current = directory; current is not null; current = current.Parent)
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("Unsafe staging path.");
        var acl = directory.GetAccessControl();
        var trusted = new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) };
        if (!acl.AreAccessRulesProtected || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !trusted.Contains(owner))
            throw new InvalidOperationException("Untrusted staging owner or ACL.");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0 &&
                !trusted.Contains((SecurityIdentifier)rule.IdentityReference)) throw new InvalidOperationException("Untrusted staging writer.");
        for (var parent = directory.Parent; parent is not null; parent = parent.Parent)
        {
            var parentAcl = parent.GetAccessControl();
            var parentOwner = parentAcl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            // TrustedInstaller can own system ancestors, as in the product profile guard.
            var trustedInstaller = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
            if (parentOwner is null || (!trusted.Contains(parentOwner) && parentOwner != trustedInstaller))
                throw new InvalidOperationException("Untrusted staging ancestor owner.");
            foreach (FileSystemAccessRule rule in parentAcl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow &&
                    (rule.FileSystemRights & (FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0 &&
                    !trusted.Contains((SecurityIdentifier)rule.IdentityReference) && (SecurityIdentifier)rule.IdentityReference != trustedInstaller)
                    throw new InvalidOperationException("Untrusted staging ancestor permissions.");
        }
    }

    private static void CheckPrivateFile(string path)
    {
        var file = new FileInfo(path);
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("Redirected journal.");
        var acl = file.GetAccessControl();
        var trusted = new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) };
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !trusted.Contains(owner))
            throw new InvalidOperationException("Untrusted journal owner.");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0 &&
                !trusted.Contains((SecurityIdentifier)rule.IdentityReference)) throw new InvalidOperationException("Untrusted journal writer.");
    }

    private static async Task SelfTest()
    {
        var lease = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60);
        var ip = IPAddress.Parse("192.0.2.10"); var server = IPAddress.Parse("192.0.2.1"); var dns = IPAddress.Parse("192.0.2.53");
        var good = new Sample(P0Tap, P0Mac, 6, true, ip.ToString(), 24, "Dhcp", ip.ToString(), server.ToString(), lease.ToUnixTimeSeconds(), lease.AddHours(1).ToUnixTimeSeconds(), [dns.ToString()],
            [new("192.0.2.0", "255.255.255.0", "0.0.0.0", 2)], "Up");
        RequireExpected(good, ip, 24, server, dns, lease, "Up");
        void Deny(Sample value) { try { RequireExpected(value, ip, 24, server, dns, lease, "Up"); } catch (InvalidOperationException) { return; } throw new Exception("Unexpected acceptance"); }
        Deny(good with { LeaseObtained = 999 }); Deny(good with { InterfaceId = Guid.NewGuid() });
        Deny(good with { Dns = ["192.0.2.54"] }); Deny(good with { Media = "Down" });
        Deny(good with { Origin = "Manual" }); Deny(good with { RegistryIp = "192.0.2.11" });
        Deny(good with { Routes = [new("0.0.0.0", "0.0.0.0", "192.0.2.1", 3)] });
        var ipv6 = new Route("fe80::", null, "::", 2);
        RequireExpected(good with { Routes = [.. good.Routes, ipv6] }, ip, 24, server, dns, lease, "Up");
        Deny(good with { Routes = [ipv6 with { NextHop = "fe80::1" }] });
        if (SameSignature(good, good with { Routes = [.. good.Routes, ipv6] })) throw new Exception("IPv6 route divergence ignored");
        if (SameSignature(good, good with { Server = "192.0.2.9" }) || !IsLeaseNetwork(good.Routes[0], ip, 24)) throw new Exception("Signature check failed");
        var before = good with { Media = "Down" };
        var after = good with { Ip = "", Prefix = 0, Origin = "", RegistryIp = "0.0.0.0", Dns = [], Routes = [] };
        var events = new List<string>(); int calls = 0; bool? uncertain = null;
        void RecordFixture(string stage, object detail)
        {
            events.Add(stage);
            if (stage == "media_down") uncertain = (bool?)detail.GetType().GetProperty("uncertain")?.GetValue(detail);
        }
        await Exercise(before, ip, 24, server, dns, lease, up => events.Add(up ? "up" : "down"),
            () => ++calls < 3 ? good : after,
            (_, _) => { events.Add("release"); return Task.FromResult(0u); }, RecordFixture);
        if (events.IndexOf("up") >= events.IndexOf("release") || events.IndexOf("release") >= events.IndexOf("down") ||
            !events.Contains("after_release") || events[^1] != "media_down" || uncertain != false) throw new Exception("Probe order differs");
        var goodWithV6 = good with { Routes = [.. good.Routes, ipv6] };
        var beforeWithV6 = goodWithV6 with { Media = "Down" };
        var afterWithV6 = after with { Routes = [ipv6] };
        calls = 0;
        await Exercise(beforeWithV6, ip, 24, server, dns, lease, _ => { },
            () => ++calls < 3 ? goodWithV6 : afterWithV6,
            (_, _) => Task.FromResult(0u), (_, _) => { });
        calls = 0;
        try
        {
            await Exercise(beforeWithV6, ip, 24, server, dns, lease, _ => { },
                () => ++calls < 3 ? goodWithV6 : after,
                (_, _) => Task.FromResult(0u), (_, _) => { });
            throw new Exception("IPv6 route loss accepted");
        }
        catch (InvalidOperationException) { }
        foreach (int failure in new[] { 0, 1, 2, 3 })
        {
            events.Clear(); calls = 0; uncertain = null; bool invoked = false;
            try
            {
                await Exercise(before, ip, 24, server, dns, lease, up => events.Add(up ? "up" : "down"),
                    () => { calls++; return failure == 0 || failure == 1 && calls == 2 ? good with { Server = "192.0.2.2" } : good; },
                    (_, _) => { invoked = true; return Task.FromResult(failure == 2 ? 5u : 0u); }, RecordFixture);
                throw new Exception("Probe failure accepted");
            }
            catch (InvalidOperationException) { }
            if (failure < 2 && invoked || failure >= 2 && !invoked || !events.Contains("down") || events[^1] != "media_down" || uncertain != true)
                throw new Exception("Probe refusal or final media-down failed");
        }
        events.Clear(); uncertain = null; bool failedReleaseInvoked = false;
        try
        {
            await Exercise(before, ip, 24, server, dns, lease, up => { events.Add(up ? "up" : "down"); if (up) throw new IOException("fixture media failure"); },
                () => good, (_, _) => { failedReleaseInvoked = true; return Task.FromResult(0u); }, RecordFixture);
            throw new Exception("Media failure accepted");
        }
        catch (IOException) { }
        if (failedReleaseInvoked || !events.Contains("down") || uncertain != true) throw new Exception("Media failure not closed safely");
        events.Clear(); uncertain = null;
        try
        {
            await Exercise(before, ip, 24, server, dns, lease, up => events.Add(up ? "up" : "down"), () => good,
                (_, _) => Task.FromException<uint>(new IOException("fixture WMI interruption")), RecordFixture);
            throw new Exception("Interrupted release accepted");
        }
        catch (IOException) { }
        if (!events.Contains("release_intent") || !events.Contains("down") || uncertain != true)
            throw new Exception("Interrupted release not retained as uncertain");
        Console.WriteLine("PASS: probe ordering, divergence, failed release and media-down (fixtures only)");
    }
}
