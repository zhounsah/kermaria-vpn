using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

// Only changes a verified Kermaria miniport which has no existing static configuration.
// Intent is durable before mutation; an ambiguous cleanup preserves the journal and fails closed.
internal sealed class ManagedEthernetNetwork : IAsyncDisposable
{
    private sealed record Intent(Guid InterfaceId, ulong Luid, string Instance, string Mac,
        string[] Addresses, string[] Routes, string[] Dns);
    private readonly Intent intent;
    private readonly string path;
    private ManagedEthernetNetwork(Intent intent, string path) { this.intent = intent; this.path = path; }
    private static string Journal(Guid id) => Path.Combine(MachineManifestLab.DirectoryPath, "managed-ethernet-network-" + id.ToString("N") + ".json");

    private NetworkInterface Verify()
    {
        var port = PilotMiniports.Discover().SingleOrDefault(item => item.InterfaceGuid == intent.InterfaceId &&
            item.Luid == intent.Luid && item.InstanceHex.Equals(intent.Instance, StringComparison.OrdinalIgnoreCase) &&
            item.MacHex.Equals(intent.Mac, StringComparison.OrdinalIgnoreCase));
        if (port is null) throw new InvalidOperationException("Identité du miniport statique modifiée ; intervention requise.");
        return NetworkInterface.GetAllNetworkInterfaces().Single(item => Guid.TryParse(item.Id, out var id) && id == intent.InterfaceId);
    }

    private static string[] Ipv4(NetworkInterface nic) => nic.GetIPProperties().UnicastAddresses
        .Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork && !item.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal))
        .Select(item => $"{item.Address}/{item.PrefixLength}").ToArray();
    private static string[] Dns(NetworkInterface nic) => nic.GetIPProperties().DnsAddresses
        .Where(item => item.AddressFamily == AddressFamily.InterNetwork).Select(item => item.ToString()).ToArray();

    internal static async Task RecoverAsync(PilotMiniport port, CancellationToken stop)
    {
        string path = Journal(port.InterfaceGuid);
        if (!File.Exists(path)) return;
        PilotProfilesLab.CheckDirectory(new DirectoryInfo(MachineManifestLab.DirectoryPath));
        var file = new FileInfo(path);
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0 || file.Length is <= 0 or > 65536)
            throw new InvalidDataException("Journal réseau Ethernet invalide.");
        PilotProfilesLab.CheckAcl(file.GetAccessControl());
        var intent = JsonSerializer.Deserialize<Intent>(await File.ReadAllBytesAsync(path, stop))
            ?? throw new InvalidDataException("Journal réseau Ethernet absent.");
        if (intent.InterfaceId != port.InterfaceGuid || intent.Addresses is not { Length: > 0 and <= 16 } ||
            intent.Routes is not { Length: <= 128 } || intent.Dns is not { Length: <= 16 })
            throw new InvalidDataException("Journal réseau Ethernet incohérent.");
        // Revalidate persisted strings before they can become native command arguments.
        foreach (string address in intent.Addresses)
        {
            var parts = address.Split('/');
            if (parts.Length != 2 || IPAddress.Parse(parts[0]).AddressFamily != AddressFamily.InterNetwork)
                throw new InvalidDataException("Adresse du journal Ethernet invalide.");
            _ = Mask(int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture));
        }
        if (intent.Routes.Any(route => IPNetwork.Parse(route).BaseAddress.AddressFamily != AddressFamily.InterNetwork) ||
            intent.Dns.Any(dns => IPAddress.Parse(dns).AddressFamily != AddressFamily.InterNetwork))
            throw new InvalidDataException("Journal réseau Ethernet IPv4 attendu.");
        await new ManagedEthernetNetwork(intent, path).DisposeAsync();
    }

    internal static async Task<ManagedEthernetNetwork> ApplyAsync(PilotMiniport port, NetworkSettings network, CancellationToken stop)
    {
        if (network.AddressMode != AddressMode.Static || network.Addresses.IsDefaultOrEmpty ||
            network.Addresses.Any(value => IPAddress.Parse(value.Split('/')[0]).AddressFamily != AddressFamily.InterNetwork) ||
            network.Routes.Any(value => IPNetwork.Parse(value).BaseAddress.AddressFamily != AddressFamily.InterNetwork) ||
            network.DnsServers.Any(value => IPAddress.Parse(value).AddressFamily != AddressFamily.InterNetwork))
            throw new InvalidDataException("Adressage statique Ethernet IPv4 requis.");
        await RecoverAsync(port, stop);
        var connected = ManagedSessionPolicy.NetworkPrefixes(network with { Routes = [] });
        var intent = new Intent(port.InterfaceGuid, port.Luid, port.InstanceHex, port.MacHex,
            network.Addresses.Select(value =>
            {
                string[] parts = value.Split('/');
                int length = int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture);
                _ = Mask(length);
                return $"{IPAddress.Parse(parts[0])}/{length}";
            }).ToArray(), network.Routes.Select(IPNetwork.Parse).Where(prefix => !connected.Contains(prefix))
                .Select(prefix => prefix.ToString()).ToArray(),
            network.DnsServers.Select(value => IPAddress.Parse(value).ToString()).ToArray());
        var lease = new ManagedEthernetNetwork(intent, Journal(port.InterfaceGuid));
        var nic = lease.Verify();
        var properties = nic.GetIPProperties();
        if (properties.GetIPv4Properties()?.IsDhcpEnabled != true || Ipv4(nic).Length != 0 || Dns(nic).Length != 0 ||
            properties.GatewayAddresses.Any(item => item.Address.AddressFamily == AddressFamily.InterNetwork))
            throw new InvalidOperationException("Le miniport porte une configuration étrangère ; elle ne sera pas écrasée.");
        uint index = checked((uint)properties.GetIPv4Properties()!.Index);
        var requested = network.Routes.Select(IPNetwork.Parse).ToArray();
        if (new WindowsRouteApi().List().Any(row => row.InterfaceIndex == index && requested.Any(prefix =>
            prefix.BaseAddress.Equals(new IPAddress(BitConverter.GetBytes(row.Destination))) &&
            prefix.PrefixLength == System.Numerics.BitOperations.PopCount(row.Mask))))
            throw new InvalidOperationException("Une route demandée préexiste sur le miniport.");
        MachineManifestLab.EnsureDirectory();
        string temporary = lease.path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { stream.Write(JsonSerializer.SerializeToUtf8Bytes(intent)); stream.Flush(true); }
            File.Move(temporary, lease.path, overwrite: false);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        try
        {
            for (int i = 0; i < intent.Addresses.Length; i++)
            {
                string[] parts = intent.Addresses[i].Split('/');
                var arguments = new List<string> { $"address={IPAddress.Parse(parts[0])}",
                    $"mask={Mask(int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture))}", "store=active" };
                if (i == 0) { arguments.Add("source=static"); arguments.Add("gateway=none"); }
                await lease.RunAsync(stop, i == 0 ? "set" : "add", "address", arguments.ToArray());
            }
            foreach (string route in intent.Routes)
                await lease.RunAsync(stop, "add", "route", $"prefix={IPNetwork.Parse(route)}", "nexthop=0.0.0.0", "store=active");
            for (int i = 0; i < intent.Dns.Length; i++)
                await lease.RunAsync(stop, i == 0 ? "set" : "add", "dnsservers", $"address={IPAddress.Parse(intent.Dns[i])}",
                    i == 0 ? "source=static" : $"index={i + 1}", "validate=no");
            return lease;
        }
        catch
        {
            await lease.DisposeAsync();
            throw;
        }
    }

    private static string Mask(int length)
    {
        if (length is < 1 or > 32) throw new InvalidDataException("Préfixe IPv4 invalide.");
        return string.Join(".", Enumerable.Range(0, 4).Select(i => (byte)(0xff << (8 - Math.Clamp(length - 8 * i, 0, 8)))));
    }

    private async Task RunAsync(CancellationToken stop, string verb, string noun, params string[] arguments)
    {
        var nic = Verify();
        int index = nic.GetIPProperties().GetIPv4Properties()?.Index ?? throw new InvalidOperationException("Index IPv4 absent.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string value in new[] { "interface", "ipv4", verb, noun, noun == "route" ? $"interface={index}" : $"name={index}" }.Concat(arguments))
            start.ArgumentList.Add(value);
        using var process = Process.Start(start) ?? throw new IOException("netsh indisponible.");
        var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var error = process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            _ = await output; _ = await error;
            if (process.ExitCode != 0) throw new Win32Exception(process.ExitCode, "Configuration Ethernet refusée.");
        }
        catch { if (!process.HasExited) process.Kill(entireProcessTree: true); throw; }
        _ = Verify();
    }

    public async ValueTask DisposeAsync()
    {
        if (!File.Exists(path)) return;
        var nic = Verify();
        var currentDns = Dns(nic);
        if (Ipv4(nic).Any(value => !intent.Addresses.Contains(value)) ||
            !currentDns.SequenceEqual(intent.Dns.Take(currentDns.Length)))
            throw new InvalidOperationException("Paramètres Ethernet modifiés ; nettoyage automatique refusé.");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        if (Dns(nic).Length != 0) await RunAsync(deadline.Token, "set", "dnsservers", "source=static", "address=none");
        foreach (string route in intent.Routes.Reverse())
        {
            var prefix = IPNetwork.Parse(route);
            uint index = checked((uint)Verify().GetIPProperties().GetIPv4Properties()!.Index);
            var rows = new WindowsRouteApi().List().Where(row => row.InterfaceIndex == index &&
                prefix.BaseAddress.Equals(new IPAddress(BitConverter.GetBytes(row.Destination))) &&
                prefix.PrefixLength == System.Numerics.BitOperations.PopCount(row.Mask)).ToArray();
            if (rows.Any(row => row.NextHop != 0) || rows.Length > 1) throw new InvalidOperationException("Route Ethernet ambiguë.");
            if (rows.Length != 0) await RunAsync(deadline.Token, "delete", "route", $"prefix={prefix}", "nexthop=0.0.0.0", "store=active");
        }
        foreach (string address in Ipv4(Verify()))
            await RunAsync(deadline.Token, "delete", "address", $"address={IPAddress.Parse(address.Split('/')[0])}", "store=active");
        await RunAsync(deadline.Token, "set", "address", "source=dhcp", "store=active");
        await RunAsync(deadline.Token, "set", "dnsservers", "source=dhcp");
        if (Verify().GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled != true)
            throw new IOException("Retour DHCP Ethernet non confirmé.");
        File.Delete(path);
    }
}
