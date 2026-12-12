using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace Kermaria.Agent;

internal sealed record ManagedNativeInterface(uint Index, string Id, IPAddress Local)
{
    private TapWindows6Binding? ExpectedTap { get; init; }

    internal static ManagedNativeInterface CaptureOpenVpn(TapWindows6Binding expected, IPAddress local)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(expected);
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(item =>
            Guid.TryParse(item.Id, out var guid) && guid == expected.InterfaceId);
        uint index = checked((uint)(adapter.GetIPProperties().GetIPv4Properties()?.Index ?? 0));
        if (index == 0) throw new InvalidDataException("Index TAP OpenVPN absent.");
        var observed = new ManagedNativeInterface(index, adapter.Id, local) { ExpectedTap = expected };
        _ = observed.Check();
        return observed;
    }

    internal static ManagedNativeInterface Capture(uint index, IPAddress local)
    {
        var n = Find(index, local);
        if (!(n.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel || (int)n.NetworkInterfaceType == 53 && n.Name.StartsWith("Kermaria VPN ", StringComparison.Ordinal)) || !Guid.TryParse(n.Id, out _))
            throw new InvalidDataException("Interface native éphémère attendue");
        return new(index, n.Id, local);
    }
    private static NetworkInterface Find(uint index, IPAddress local) => NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
        n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties()?.Index == index &&
        n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local))) ?? throw new InvalidDataException("Interface native non observée");
    internal NetworkInterface Check()
    {
        var n = Find(Index, Local);
        if (ExpectedTap is { } tap)
        {
            TapWindows6NativeDevice.VerifyInstalledBinding(tap);
            var addresses = n.GetIPProperties().UnicastAddresses
                .Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork).ToArray();
            if (!Guid.TryParse(n.Id, out var id) || id != tap.InterfaceId || n.OperationalStatus != OperationalStatus.Up ||
                addresses.Length != 1 || !addresses[0].Address.Equals(Local) ||
                addresses[0].DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred)
                throw new InvalidDataException("Carte ou adresse OpenVPN remplacée.");
            return n;
        }
        if (!n.Id.Equals(Id, StringComparison.OrdinalIgnoreCase) || !(n.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel || (int)n.NetworkInterfaceType == 53 && n.Name.StartsWith("Kermaria VPN ", StringComparison.Ordinal)))
            throw new InvalidDataException("Identité de carte native modifiée");
        return n;
    }
}

internal static class ManagedNativeNetwork
{
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("iphlpapi.dll")] internal static extern uint GetBestRoute(uint destination, uint source, out NativeIpv4Route row);
    internal static void BindSocketToRoute(Socket socket, uint index, IPAddress source, IPAddress destination)
    {
        if (index == 0 || GetBestRoute(Number(destination), Number(source), out var route) != 0 ||
            route.InterfaceIndex != index)
            throw new AuthenticationException("Le transport est dirigé hors de l’interface autorisée.");

        BindSocketToInterface(socket, index);
    }

    internal static void BindSocketToInterface(Socket socket, uint index)
    {
        const SocketOptionName ipv4UnicastInterface = (SocketOptionName)31; // IP_UNICAST_IF
        socket.SetSocketOption(SocketOptionLevel.IP, ipv4UnicastInterface,
            IPAddress.HostToNetworkOrder(checked((int)index)));
        // Setsockopt takes network byte order. Getsockopt returns host byte order.
        if (socket.GetSocketOption(SocketOptionLevel.IP, ipv4UnicastInterface) is not int actual || actual != index)
            throw new AuthenticationException("La liaison Winsock à l’interface n’est pas confirmée.");
    }
    internal static IPAddress PhysicalSource(IPAddress destination)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Connect(new IPEndPoint(destination, 9)); // Route lookup only: no packet is sent.
        var source = ((IPEndPoint)socket.LocalEndPoint!).Address;
        uint error = GetBestRoute(Number(destination), Number(source), out var row);
        if (error != 0) throw new Win32Exception((int)error);
        var n = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => n.Supports(NetworkInterfaceComponent.IPv4) &&
            n.GetIPProperties().GetIPv4Properties()?.Index == row.InterfaceIndex && n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(source)));
        if (n is null || n.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel or NetworkInterfaceType.Loopback)
            throw new InvalidDataException("Route physique du serveur non disponible");
        return source;
    }
    internal static uint Number(IPAddress ip) => BitConverter.ToUInt32(ip.GetAddressBytes());
    internal static bool Same(NativeIpv4Route a, NativeIpv4Route b) => a.Destination == b.Destination && a.Mask == b.Mask && a.Policy == b.Policy &&
        a.NextHop == b.NextHop && a.InterfaceIndex == b.InterfaceIndex && a.Type == b.Type && a.Protocol == b.Protocol && a.NextHopAs == b.NextHopAs &&
        a.Metric1 == b.Metric1 && a.Metric2 == b.Metric2 && a.Metric3 == b.Metric3 && a.Metric4 == b.Metric4 && a.Metric5 == b.Metric5;

    internal static async Task RunNetsh(IReadOnlyList<string> args, CancellationToken token)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (string arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("netsh indisponible");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token); deadline.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token); var error = process.StandardError.ReadToEndAsync(deadline.Token);
            await process.WaitForExitAsync(deadline.Token); await Task.WhenAll(output, error);
            if (process.ExitCode != 0) throw new IOException("Configuration DNS native refusée par Windows");
        }
        catch { if (!process.HasExited) process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); throw; }
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("iphlpapi.dll", SetLastError = true)] private static extern IntPtr IcmpCreateFile();
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("iphlpapi.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IcmpCloseHandle(IntPtr handle);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("iphlpapi.dll", SetLastError = true)] private static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr ev, IntPtr callback, IntPtr context,
        uint source, uint destination, byte[] request, ushort length, IntPtr options, IntPtr reply, uint size, uint timeout);
    // Native pointer layout matches dotnet/runtime Interop.ICMP.cs; bounds are
    // checked before dereferencing the returned pointer.
    [StructLayout(LayoutKind.Sequential)] private struct EchoReply
    { internal uint Address, Status; internal uint RoundTripTime; internal ushort DataSize, Reserved; internal IntPtr Data; internal byte Ttl, Tos, Flags, OptionsSize; internal IntPtr OptionsData; }
    internal static Task<bool> ProbeAsync(ManagedNativeInterface iface, IPAddress peer, CancellationToken stop) => Task.Run(() =>
    {
        stop.ThrowIfCancellationRequested(); iface.Check();
        uint routeError = GetBestRoute(Number(peer), Number(iface.Local), out var route);
        if (routeError != 0) return false;
        if (route.InterfaceIndex != iface.Index) throw new InvalidDataException("Sonde native dirigée hors interface possédée");
        IntPtr handle = IcmpCreateFile(); if (handle == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        byte[] nonce = RandomNumberGenerator.GetBytes(32); const int size = 4096; IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            uint count = IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, Number(iface.Local), Number(peer), nonce, (ushort)nonce.Length, IntPtr.Zero, buffer, size, 1000);
            stop.ThrowIfCancellationRequested(); iface.Check(); if (count == 0) return false;
            return VerifyEcho(buffer, size, peer, nonce);
        }
        finally { Marshal.FreeHGlobal(buffer); IcmpCloseHandle(handle); }
    }, stop);
    internal static bool VerifyEcho(IntPtr buffer, int size, IPAddress peer, ReadOnlySpan<byte> nonce)
    {
        if (size < Marshal.SizeOf<EchoReply>()) return false;
        var reply = Marshal.PtrToStructure<EchoReply>(buffer);
        long offset = reply.Data.ToInt64() - buffer.ToInt64();
        if (reply.Status != 0 || reply.Address != Number(peer) || reply.DataSize != nonce.Length || offset < Marshal.SizeOf<EchoReply>() || offset + reply.DataSize > size) return false;
        byte[] echoed = new byte[reply.DataSize]; Marshal.Copy(reply.Data, echoed, 0, echoed.Length); return echoed.AsSpan().SequenceEqual(nonce);
    }
}

// The physical /32 belongs only to this process after Create succeeds. An externally
// deleted/recreated identical row cannot be distinguished (Windows has no generation token).
internal sealed class OwnEndpointRouteLease : IDisposable
{
    private readonly IWindowsRouteApi api = new WindowsRouteApi();
    private readonly NativeIpv4Route row;
    private readonly string interfaceId;
    private readonly IPAddress endpoint, source;
    private bool disposed;
    internal OwnEndpointRouteLease(IPAddress endpoint, Action grant)
    {
        grant(); this.endpoint = endpoint; source = ManagedNativeNetwork.PhysicalSource(endpoint);
        uint error = ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(endpoint), ManagedNativeNetwork.Number(source), out var physical);
        if (error != 0) throw new Win32Exception((int)error);
        interfaceId = NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties()?.Index == physical.InterfaceIndex).Id;
        physical.Destination = ManagedNativeNetwork.Number(endpoint); physical.Mask = uint.MaxValue; physical.Policy = 0; physical.Protocol = 3; physical.Age = 0;
        if (api.List().Any(r => r.Destination == physical.Destination && r.Mask == uint.MaxValue)) throw new InvalidDataException("Route hôte étrangère existante ; protection non acquise");
        grant(); api.Create(physical);
        // A successful Create followed by failed observation never permits blind Delete.
        var matches = api.List().Where(r => ManagedNativeNetwork.Same(r, physical)).ToArray();
        if (matches.Length != 1) throw new IOException("Création de la route physique non confirmée ; inspection nécessaire");
        row = matches[0];
    }
    internal void Check()
    {
        if (!NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Id == interfaceId && n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties()?.Index == row.InterfaceIndex) ||
            api.List().Count(r => ManagedNativeNetwork.Same(r, row)) != 1) throw new IOException("Protection physique du serveur modifiée");
        uint error = ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(endpoint), ManagedNativeNetwork.Number(source), out var best);
        if (error != 0 || best.InterfaceIndex != row.InterfaceIndex || best.NextHop != row.NextHop) throw new IOException("Le transport physique a été détourné");
    }
    public void Dispose()
    {
        if (disposed) return; Check(); api.Delete(row); disposed = true;
        if (api.List().Any(r => ManagedNativeNetwork.Same(r, row))) throw new IOException("Retrait de protection physique non confirmé");
    }
}

internal sealed class ManagedNativeRasRoutes
{
    private readonly WindowsRouteApi api = new();
    private readonly ManagedNativeInterface iface;
    private readonly List<NativeIpv4Route> created = [];
    internal ManagedNativeRasRoutes(ManagedNativeInterface iface, string[] prefixes, IPAddress peer, Action grant)
    {
        this.iface = iface;
        foreach (string prefix in prefixes.Append(peer + "/32").Distinct(StringComparer.Ordinal))
        {
            grant(); iface.Check(); var n = IPNetwork.Parse(prefix);
            uint mask = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(uint.MaxValue << (32 - n.PrefixLength));
            uint dest = ManagedNativeNetwork.Number(n.BaseAddress);
            var existing = api.List().Where(r => r.Destination == dest && r.Mask == mask && r.InterfaceIndex == iface.Index).ToArray();
            // The peer /32 can be an automatic route of this newly dialed interface.
            if (prefix == peer + "/32" && existing.Length == 1 && (existing[0].NextHop == 0 || existing[0].NextHop == ManagedNativeNetwork.Number(iface.Local) || existing[0].NextHop == ManagedNativeNetwork.Number(peer))) continue;
            if (existing.Length != 0) throw new InvalidDataException("Route déjà présente sur l'interface RAS possédée");
            var row = new NativeIpv4Route { Destination = dest, Mask = mask, InterfaceIndex = iface.Index, NextHop = 0, Type = 3, Protocol = 3,
                Metric1 = 1024, Metric2 = uint.MaxValue, Metric3 = uint.MaxValue, Metric4 = uint.MaxValue, Metric5 = uint.MaxValue };
            api.Create(row);
            var actual = api.List().Where(r => r.Destination == dest && r.Mask == mask && r.InterfaceIndex == iface.Index).ToArray();
            if (actual.Length != 1 || actual[0].Protocol != 3 || actual[0].NextHop != 0 && actual[0].NextHop != ManagedNativeNetwork.Number(iface.Local) && actual[0].NextHop != ManagedNativeNetwork.Number(peer))
                throw new IOException("Route RAS créée non confirmée");
            created.Add(actual[0]);
        }
    }
    internal void Check() { iface.Check(); var current = api.List(); if (created.Any(r => current.Count(c => ManagedNativeNetwork.Same(c, r)) != 1)) throw new IOException("Route RAS modifiée"); }
    internal void ConfirmRemoved() { if (api.List().Any(r => created.Any(c => ManagedNativeNetwork.Same(r, c)))) throw new IOException("Retrait des routes par fermeture RAS non confirmé"); }
}

internal sealed class ManagedNativeDns : IAsyncDisposable
{
    private readonly ManagedNativeInterface iface;
    private readonly IPAddress[] desired;
    private bool disposed;
    private bool inheritedDesired;
    private ManagedNativeDns(ManagedNativeInterface iface, string[] dns) { this.iface = iface; desired = dns.Select(IPAddress.Parse).ToArray(); }
    private IPAddress[] Current()
    {
        var properties=iface.Check().GetIPProperties();
        bool routableIpv6=properties.UnicastAddresses.Any(a=>a.Address.AddressFamily==AddressFamily.InterNetworkV6 && !a.Address.IsIPv6LinkLocal);
        return ConfiguredIpv4(properties.DnsAddresses,routableIpv6);
    }
    internal static IPAddress[] ConfiguredIpv4(IEnumerable<IPAddress> observed,bool routableIpv6)
    {
        var actual=observed.ToArray();
        // Windows enumerates these three legacy discovery placeholders when no
        // IPv6 resolver is configured. Preserve them in raw session telemetry;
        // they are not an IPv4 DNS configuration or authority. No other IPv6
        // resolver, or routable IPv6 address on this IPv4-only lease, is accepted.
        var defaults=new[]{IPAddress.Parse("fec0:0:0:ffff::1"),IPAddress.Parse("fec0:0:0:ffff::2"),IPAddress.Parse("fec0:0:0:ffff::3")};
        if(routableIpv6 || actual.Any(a=>a.AddressFamily!=AddressFamily.InterNetwork &&
            (a.AddressFamily!=AddressFamily.InterNetworkV6 || !defaults.Any(d=>d.GetAddressBytes().AsSpan().SequenceEqual(a.GetAddressBytes())))))
            throw new InvalidDataException("DNS ou adresse IPv6 hors profil natif IPv4");
        return actual.Where(a=>a.AddressFamily==AddressFamily.InterNetwork).ToArray();
    }
    internal static async Task<ManagedNativeDns> ApplyAsync(ManagedNativeInterface iface, string[] dns, Action grant, CancellationToken stop)
    {
        var lease = new ManagedNativeDns(iface, dns);
        // On an exclusively owned ephemeral adapter an unexpected existing value
        // is rejected rather than overwriting machine/GPO-provided state.
        var initial = lease.Current();
        if (initial.Length != 0)
        {
            if (!initial.SequenceEqual(lease.desired)) throw new InvalidDataException("DNS préexistants hors droits signés sur la carte native");
            lease.inheritedDesired = true; return lease;
        }
        int attempted = 0;
        try
        {
            for (int i = 0; i < lease.desired.Length; i++)
            { grant(); iface.Check(); attempted = i + 1; await lease.Set(i == 0 ? "set" : "add", lease.desired[i], i + 1, stop); }
            await lease.Wait(lease.desired, stop); return lease;
        }
        catch (Exception failure)
        {
            try { await lease.Cleanup(attempted, partial: true); }
            catch (Exception rollback) { throw new AggregateException("Configuration DNS et retour arrière en échec", failure, rollback); }
            throw;
        }
    }
    internal void Check() { if (!Current().SequenceEqual(desired)) throw new IOException("DNS natifs modifiés"); }
    private async Task Wait(IPAddress[] expected, CancellationToken stop)
    { for (int i = 0; i < 30; i++) { if (Current().SequenceEqual(expected)) return; await Task.Delay(100, stop); } throw new IOException("DNS natifs non confirmés"); }
    private Task Set(string operation, IPAddress? address, int position, CancellationToken stop)
    {
        var args = new List<string> { "interface", "ipv4", operation == "add" ? "add" : "set", "dnsservers", "name=" + iface.Index };
        args.Add(operation == "clear" ? "source=static" : operation == "set" ? "static" : "address=" + address);
        if (operation != "add") { args.Add("address=" + (operation == "clear" ? "none" : address)); args.Add("register=none"); }
        else args.Add("index=" + position);
        args.Add("validate=no"); return ManagedNativeNetwork.RunNetsh(args, stop);
    }
    private async Task Cleanup(int attempted, bool partial)
    {
        var actual = Current();
        if (inheritedDesired) { if (!actual.SequenceEqual(desired)) throw new IOException("DNS initiaux modifiés"); return; }
        if (partial ? actual.Length > attempted || !actual.SequenceEqual(desired.Take(actual.Length)) : !actual.SequenceEqual(desired))
            throw new IOException("DNS modifiés par un tiers ; retour arrière refusé");
        if (actual.Length > 0) { await Set("clear", null, 0, CancellationToken.None); await Wait([], CancellationToken.None); }
    }
    public async ValueTask DisposeAsync() { if (disposed) return; await Cleanup(desired.Length, false); disposed = true; }
}
