using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Kermaria.Agent;

// The first active profile owns its newly created Wintun adapter. An active-store
// /30 address creates only the directly connected peer route; DNS is explicit and scoped to this adapter.
internal sealed class WintunIpConfigActive : IAsyncDisposable
{
    private readonly uint index;
    private readonly IPAddress local;
    private readonly string interfaceId;
    private readonly IPAddress[] dnsServers;
    private bool disposed;

    private WintunIpConfigActive(uint index, IPAddress local, string interfaceId, IPAddress[] dnsServers)
    { this.index = index; this.local = local; this.interfaceId = interfaceId; this.dnsServers = dnsServers; }

    internal static void ValidatePair(IPAddress local, IPAddress peer)
    {
        static bool Private(byte[] b) => b[0] == 10 ||
            (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
        if (local.AddressFamily != AddressFamily.InterNetwork || peer.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidDataException("Profil L3 : IPv4 requis");
        byte[] a = local.GetAddressBytes(), b = peer.GetAddressBytes();
        if (!Private(a) || !Private(b) || !a.AsSpan(0, 3).SequenceEqual(b.AsSpan(0, 3)) ||
            (a[3] & 0xfc) != (b[3] & 0xfc) || (a[3] & 3) is 0 or 3 || (b[3] & 3) is 0 or 3 ||
            a.AsSpan().SequenceEqual(b))
            throw new InvalidDataException("Profil L3 : paire privée /30 distincte et explicite requise");
    }

    internal static async Task<WintunIpConfigActive> ConfigureAsync(WintunDevice device, IPAddress local,
        IPAddress peer, CancellationToken stop, IPAddress[]? dnsServers = null)
    {
        ArgumentNullException.ThrowIfNull(device);
        ValidatePair(local, peer);
        IPAddress[] dns = dnsServers?.ToArray() ?? [];
        if (dns.Length > 8 || dns.Any(a => a is null || a.AddressFamily != AddressFamily.InterNetwork) ||
            dns.Distinct().Count() != dns.Length)
            throw new InvalidDataException("DNS Wintun : huit adresses IPv4 distinctes au maximum");
        uint index = device.GetInterfaceIndex();
        var iface = await WaitForInterface(index, stop).ConfigureAwait(false);
        if (iface.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(a.Address) && !a.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)) ||
            iface.GetIPProperties().GatewayAddresses.Any() ||
            iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork))
            throw new InvalidDataException("Interface Wintun non vierge ou dotée d'une passerelle/DNS");
        var lease = new WintunIpConfigActive(index, local, iface.Id, dns);
        int dnsAttempted = 0;
        bool ipAttempted = false;
        try
        {
            ipAttempted = true;
            await RunNetsh(index, "add", local, stop).ConfigureAwait(false);
            bool preferred = false;
            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(10))
            {
                iface = await lease.GetOwnedInterface(stop).ConfigureAwait(false);
                var address = iface.GetIPProperties().UnicastAddresses.FirstOrDefault(a => a.Address.Equals(local) && a.PrefixLength == 30);
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred) { preferred = true; break; }
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate)
                    throw new InvalidDataException("Adresse Wintun dupliquée");
                await Task.Delay(100, stop).ConfigureAwait(false);
            }
            if (!preferred ||
                iface.GetIPProperties().GatewayAddresses.Any() ||
                iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork) ||
                new WindowsRouteApi().List().Any(r => r.InterfaceIndex == index && r.Destination == 0 && r.Mask == 0))
                throw new InvalidDataException("Adresse Wintun Preferred ou absence de route/DNS non confirmée");
            for (int i = 0; i < dns.Length; i++)
            {
                dnsAttempted = i + 1;
                await RunDnsNetsh(index, i == 0 ? "set" : "add", dns[i], i + 1, stop).ConfigureAwait(false);
            }
            await lease.WaitForDns(dns, stop).ConfigureAwait(false);
            return lease;
        }
        catch (Exception preparationError)
        {
            try
            {
                if (ipAttempted) await lease.CleanupAsync(dnsAttempted, true).ConfigureAwait(false);
            }
            catch (Exception cleanupError)
            { throw new AggregateException("Préparation Wintun échouée ; nettoyage non confirmé", preparationError, cleanupError); }
            throw;
        }
    }

    private async Task<NetworkInterface> GetOwnedInterface(CancellationToken stop)
    {
        var iface = await WaitForInterface(index, stop).ConfigureAwait(false);
        if (!StringComparer.OrdinalIgnoreCase.Equals(iface.Id, interfaceId))
            throw new InvalidDataException("Identité de l'interface Wintun modifiée ; nettoyage refusé");
        return iface;
    }

    private static IPAddress[] CurrentDns(NetworkInterface iface) => iface.GetIPProperties().DnsAddresses
        .Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToArray();

    private async Task WaitForDns(IPAddress[] expected, CancellationToken stop)
    {
        for (int i = 0; i < 30; i++)
        {
            if (CurrentDns(await GetOwnedInterface(stop).ConfigureAwait(false)).SequenceEqual(expected)) return;
            await Task.Delay(100, stop).ConfigureAwait(false);
        }
        throw new InvalidDataException("Configuration DNS Wintun non confirmée");
    }

    private async Task CleanupAsync(int attempted, bool partial)
    {
        var current = CurrentDns(await GetOwnedInterface(CancellationToken.None).ConfigureAwait(false));
        bool owned = partial
            ? current.Length <= attempted && current.SequenceEqual(dnsServers.Take(current.Length))
            : current.SequenceEqual(dnsServers);
        if (!owned) throw new InvalidDataException("DNS Wintun modifié ou ambigu ; nettoyage refusé");
        if (current.Length != 0)
        {
            await RunDnsNetsh(index, "clear", null, 0, CancellationToken.None).ConfigureAwait(false);
            await WaitForDns([], CancellationToken.None).ConfigureAwait(false);
        }
        await RunNetsh(index, "delete", local, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task RunDnsNetsh(uint index, string operation, IPAddress? address, int position, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || index == 0 || operation is not ("set" or "add" or "clear"))
            throw new InvalidOperationException("Opération DNS Windows invalide");
        var args = new List<string> { "interface", "ipv4", operation == "add" ? "add" : "set", "dnsservers", $"name={index}" };
        if (operation == "set") args.Add("static");
        if (operation == "clear") args.Add("source=static");
        args.Add($"address={(operation == "clear" ? "none" : address!.ToString())}");
        if (operation == "add") args.Add($"index={position}");
        else args.Add("register=none");
        args.Add("validate=no");
        await RunNetshProcess(args, stop).ConfigureAwait(false);
    }

    private static async Task<NetworkInterface> WaitForInterface(uint index, CancellationToken stop)
    {
        for (int attempt = 0; attempt < 30; attempt++)
        {
            var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            {
                try { return n.GetIPProperties().GetIPv4Properties()?.Index == index; }
                catch (NetworkInformationException) { return false; }
            }).ToArray();
            if (matches.Length == 1) return matches[0];
            if (matches.Length > 1) throw new InvalidDataException("Index Wintun ambigu");
            await Task.Delay(100, stop).ConfigureAwait(false);
        }
        throw new IOException("Interface Wintun non visible dans Windows");
    }

    private static async Task RunNetsh(uint index, string verb, IPAddress address, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || verb is not ("add" or "delete") || index == 0)
            throw new InvalidOperationException("Opération IP Windows invalide");
        await RunNetshProcess(new[] { "interface", "ipv4", verb, "address", $"name={index}",
            $"address={address}" + (verb == "add" ? "/30" : ""), "store=active" }, stop).ConfigureAwait(false);
    }

    private static async Task RunNetshProcess(IEnumerable<string> args, CancellationToken stop)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string part in args) info.ArgumentList.Add(part);
        using var process = Process.Start(info) ?? throw new IOException("netsh.exe indisponible");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            _ = await output.ConfigureAwait(false); _ = await error.ConfigureAwait(false);
            if (process.ExitCode != 0) throw new Win32Exception(process.ExitCode, "Configuration IP Wintun refusée");
        }
        catch
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        await CleanupAsync(dnsServers.Length, false).ConfigureAwait(false);
        disposed = true;
    }
}
