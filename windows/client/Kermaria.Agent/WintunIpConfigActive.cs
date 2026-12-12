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
    private readonly Guid interfaceId;
    private readonly IPAddress[] dnsServers;
    private WintunMtuLease? mtu;
    private bool disposed;

    private WintunIpConfigActive(uint index, IPAddress local, Guid interfaceId, IPAddress[] dnsServers)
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
        Guid interfaceId = device.GetInterfaceGuid();
        uint index = device.GetInterfaceIndex();
        var lease = new WintunIpConfigActive(index, local, interfaceId, dns);
        var iface = await lease.GetOwnedInterface(stop).ConfigureAwait(false);
        if (iface.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily == AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(a.Address) && !a.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)) ||
            iface.GetIPProperties().GatewayAddresses.Any() ||
            iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork))
            throw new InvalidDataException("Interface Wintun non vierge ou dotée d'une passerelle/DNS");
        int dnsAttempted = 0;
        bool ipAttempted = false;
        try
        {
            lease.mtu = await WintunMtuLease.AcquireAsync(async token => {
                _ = await lease.GetOwnedInterface(token).ConfigureAwait(false);
                int value = await ReadIpv4Mtu(index, token).ConfigureAwait(false);
                _ = await lease.GetOwnedInterface(token).ConfigureAwait(false);
                return value;
            }, async (value, token) => {
                _ = await lease.GetOwnedInterface(token).ConfigureAwait(false);
                await RunMtuNetsh(index, value, token).ConfigureAwait(false);
            }, stop).ConfigureAwait(false);
            _ = await lease.GetOwnedInterface(stop).ConfigureAwait(false);
            ipAttempted = true;
            await RunNetsh(index, "add", local, stop).ConfigureAwait(false);
            bool pairReady = false;
            uint source = ManagedNativeNetwork.Number(local);
            uint destination = ManagedNativeNetwork.Number(peer);
            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(10))
            {
                iface = await lease.GetOwnedInterface(stop).ConfigureAwait(false);
                var address = iface.GetIPProperties().UnicastAddresses.FirstOrDefault(a => a.Address.Equals(local) && a.PrefixLength == 30);
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate)
                    throw new InvalidDataException("Adresse Wintun dupliquée");
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred &&
                    ManagedNativeNetwork.GetBestRoute(destination, source, out var route) == 0 &&
                    IsOwnedPairRoute(route, index, source))
                {
                    pairReady = true;
                    break;
                }
                await Task.Delay(100, stop).ConfigureAwait(false);
            }
            if (!pairReady)
                throw new InvalidDataException("Adresse IPv4 Preferred ou route /30 vers le pair Wintun non confirmée");
            if (iface.GetIPProperties().GatewayAddresses.Any() ||
                iface.GetIPProperties().DnsAddresses.Any(a => a.AddressFamily == AddressFamily.InterNetwork) ||
                new WindowsRouteApi().List().Any(r => r.InterfaceIndex == index && r.Destination == 0 && r.Mask == 0))
                throw new InvalidDataException("Passerelle, DNS ou route par défaut inattendus sur Wintun");
            for (int i = 0; i < dns.Length; i++)
            {
                _ = await lease.GetOwnedInterface(stop).ConfigureAwait(false);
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
                await lease.CleanupAsync(dnsAttempted, true, ipAttempted).ConfigureAwait(false);
            }
            catch (Exception cleanupError)
            { throw new AggregateException("Préparation Wintun échouée ; nettoyage non confirmé", preparationError, cleanupError); }
            throw;
        }
    }

    private async Task<NetworkInterface> GetOwnedInterface(CancellationToken stop)
    {
        var iface = await WaitForInterface(index, stop).ConfigureAwait(false);
        RequireInterfaceId(interfaceId, iface.Id);
        return iface;
    }

    internal static void RequireInterfaceId(Guid expected, string actual)
    {
        if (expected == Guid.Empty || !Guid.TryParse(actual, out Guid observed) || observed != expected)
            throw new InvalidDataException("L’index IPv4 ne correspond plus au GUID de l’interface Wintun");
    }

    internal static bool IsOwnedPairRoute(NativeIpv4Route route, uint index, uint source)
    {
        const uint direct = 3;
        uint mask = ManagedNativeNetwork.Number(IPAddress.Parse("255.255.255.252"));
        return route.InterfaceIndex == index && route.Type == direct && route.Mask == mask &&
            route.Destination == (source & mask);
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

    private async Task CleanupAsync(int attempted, bool partial, bool ipAttempted = true)
    {
        Exception? cleanupError = null;
        try
        {
            if (ipAttempted)
            {
                var iface = await GetOwnedInterface(CancellationToken.None).ConfigureAwait(false);
                var current = CurrentDns(iface);
                RequireOwnedAddressPrefix(iface);
                bool owned = partial
                    ? current.Length <= attempted && current.SequenceEqual(dnsServers.Take(current.Length))
                    : current.SequenceEqual(dnsServers);
                if (!owned) throw new InvalidDataException("DNS Wintun modifié ou ambigu ; nettoyage refusé");
                if (current.Length != 0)
                {
                    await RunDnsNetsh(index, "clear", null, 0, CancellationToken.None).ConfigureAwait(false);
                    await WaitForDns([], CancellationToken.None).ConfigureAwait(false);
                }
                iface = await GetOwnedInterface(CancellationToken.None).ConfigureAwait(false);
                if (RequireOwnedAddressPrefix(iface))
                    await RunNetsh(index, "delete", local, CancellationToken.None).ConfigureAwait(false);
                for (int i = 0; ; i++)
                {
                    iface = await GetOwnedInterface(CancellationToken.None).ConfigureAwait(false);
                    if (!RequireOwnedAddressPrefix(iface)) break;
                    if (i == 29) throw new IOException("Retrait de l’adresse /30 Wintun non confirmé");
                    await Task.Delay(100).ConfigureAwait(false);
                }
            }
        }
        catch (Exception error) { cleanupError = error; }
        try { if (mtu is not null) await mtu.RestoreAsync().ConfigureAwait(false); }
        catch (Exception error) { cleanupError = cleanupError is null ? error : new AggregateException(cleanupError, error); }
        if (cleanupError is not null) throw new InvalidOperationException("Nettoyage Wintun non confirmé", cleanupError);
    }

    private bool RequireOwnedAddressPrefix(NetworkInterface iface)
    {
        var address = iface.GetIPProperties().UnicastAddresses.SingleOrDefault(a => a.Address.Equals(local));
        if (address is { PrefixLength: not 30 })
            throw new InvalidDataException("Préfixe de l’adresse Wintun modifié ; retrait refusé");
        return address is not null;
    }

    private static async Task RunMtuNetsh(uint index, int value, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || index == 0 || value is < 68 or > 65535)
            throw new InvalidOperationException("MTU IPv4 Windows invalide");
        await RunNetshProcess(new[] { "interface", "ipv4", "set", "subinterface", $"{index}", $"mtu={value}", "store=active" }, stop).ConfigureAwait(false);
    }

    private static async Task<int> ReadIpv4Mtu(uint index, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || index == 0) throw new InvalidOperationException("Lecture MTU IPv4 Windows invalide");
        // GetIPv4Properties().Mtu can reflect the adapter MTU instead of the
        // IPv4 interface NlMtu. Read the same IPv4 property configured by netsh.
        string executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        string script = "$ErrorActionPreference='Stop';$v=@(Get-NetIPInterface -InterfaceIndex " +
            index.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            " -AddressFamily IPv4 -ErrorAction Stop);if($v.Count -ne 1){exit 2};[Console]::Out.Write([string]$v[0].NlMtu)";
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script }) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Lecture MTU IPv4 indisponible");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            string result = await output.ConfigureAwait(false); _ = await error.ConfigureAwait(false);
            if (process.ExitCode != 0 || !int.TryParse(result, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out int mtu))
                throw new InvalidDataException("Lecture MTU IPv4 Wintun non confirmée");
            return mtu;
        }
        catch
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            throw;
        }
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
            await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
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

// Manages only a verified interface's IPv4 MTU; the delegates perform the
// identity check on every read and write, including rollback.
internal sealed class WintunMtuLease
{
    internal const int RequiredMtu = 1500;
    private readonly Func<CancellationToken, Task<int>> read;
    private readonly Func<int, CancellationToken, Task> write;
    private readonly int original;
    private bool changed;

    private WintunMtuLease(Func<CancellationToken, Task<int>> read, Func<int, CancellationToken, Task> write, int original)
    { this.read = read; this.write = write; this.original = original; }

    internal static async Task<WintunMtuLease> AcquireAsync(Func<CancellationToken, Task<int>> read,
        Func<int, CancellationToken, Task> write, CancellationToken stop)
    {
        int original = await WaitInitialAsync(read, stop).ConfigureAwait(false);
        var lease = new WintunMtuLease(read, write, original);
        if (original == RequiredMtu) return lease;
        lease.changed = true; // A failed or cancelled command may already have applied the change.
        try
        {
            await write(RequiredMtu, stop).ConfigureAwait(false);
            await WaitForAsync(read, RequiredMtu, original, stop).ConfigureAwait(false);
            return lease;
        }
        catch (Exception error)
        {
            try { await lease.RestoreAsync().ConfigureAwait(false); }
            catch (Exception rollback) { throw new AggregateException("Restauration MTU Wintun non confirmée", error, rollback); }
            throw;
        }
    }

    internal async Task RestoreAsync()
    {
        if (!changed) return;
        int current = await read(CancellationToken.None).ConfigureAwait(false);
        if (current != 0 && current != original && current != RequiredMtu)
            throw new InvalidDataException("MTU Wintun modifié ; restauration refusée");
        // Reassert even if the old value is visible: a preceding set might still
        // be converging, including when its process failed or was cancelled.
        await write(original, CancellationToken.None).ConfigureAwait(false);
        await WaitForAsync(read, original, RequiredMtu, CancellationToken.None).ConfigureAwait(false);
        changed = false;
    }

    private static async Task<int> WaitInitialAsync(Func<CancellationToken, Task<int>> read, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            while (true)
            {
                int value = await read(deadline.Token).ConfigureAwait(false);
                if (value is >= 68 and <= 65535) return value;
                if (value != 0) throw new InvalidDataException("MTU IPv4 Wintun initial invalide");
                await Task.Delay(100, deadline.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested)
        { throw new TimeoutException("MTU IPv4 Wintun initial indisponible ; aucune modification effectuée.", error); }
    }

    private static async Task WaitForAsync(Func<CancellationToken, Task<int>> read, int expected, int previous, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            while (true)
            {
                int value = await read(deadline.Token).ConfigureAwait(false);
                if (value == expected) return;
                if (value != 0 && value != previous) throw new InvalidDataException("MTU Wintun modifié pendant la convergence");
                await Task.Delay(100, deadline.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        { throw new InvalidDataException("MTU IPv4 Wintun non confirmé"); }
    }
}
