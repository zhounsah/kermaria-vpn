using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Kermaria.Agent;

// The first active profile owns its newly created Wintun adapter. An active-store
// /30 address creates only the directly connected peer route; no gateway or DNS.
internal sealed class WintunIpConfigActive : IAsyncDisposable
{
    private readonly uint index;
    private readonly IPAddress local;
    private bool disposed;

    private WintunIpConfigActive(uint index, IPAddress local) { this.index = index; this.local = local; }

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
        IPAddress peer, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(device);
        ValidatePair(local, peer);
        uint index = device.GetInterfaceIndex();
        var iface = await WaitForInterface(index, stop).ConfigureAwait(false);
        if (iface.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(a.Address) && !a.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)) ||
            iface.GetIPProperties().GatewayAddresses.Any() ||
            iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork))
            throw new InvalidDataException("Interface Wintun non vierge ou dotée d'une passerelle/DNS");
        try
        {
            await RunNetsh(index, "add", local, stop).ConfigureAwait(false);
            bool present = false;
            for (int attempt = 0; attempt < 30; attempt++)
            {
                iface = await WaitForInterface(index, stop).ConfigureAwait(false);
                present = iface.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local) && a.PrefixLength == 30);
                if (present) break;
                await Task.Delay(100, stop).ConfigureAwait(false);
            }
            if (!present ||
                iface.GetIPProperties().GatewayAddresses.Any() ||
                iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork) ||
                new WindowsRouteApi().List().Any(r => r.InterfaceIndex == index && r.Destination == 0 && r.Mask == 0))
                throw new InvalidDataException("Adresse active Wintun ou absence de route/DNS non confirmée");
            return new WintunIpConfigActive(index, local);
        }
        catch
        {
            try { await RunNetsh(index, "delete", local, CancellationToken.None).ConfigureAwait(false); }
            catch { /* The owner must still close its newly created Wintun adapter. */ }
            throw;
        }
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
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string part in new[] { "interface", "ipv4", verb, "address", $"name={index}",
            $"address={address}" + (verb == "add" ? "/30" : ""), "store=active" }) info.ArgumentList.Add(part);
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
        disposed = true;
        await RunNetsh(index, "delete", local, CancellationToken.None).ConfigureAwait(false);
    }
}
