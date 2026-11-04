using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Kermaria.Agent;

[StructLayout(LayoutKind.Sequential)]
internal struct NativeIpv4Route
{
    internal uint Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age,
        NextHopAs, Metric1, Metric2, Metric3, Metric4, Metric5;
}

internal interface IWindowsRouteApi
{
    NativeIpv4Route[] List();
    void Create(NativeIpv4Route route);
}

internal sealed class WindowsRouteApi : IWindowsRouteApi
{
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetIpForwardTable(IntPtr table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order);
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint CreateIpForwardEntry(ref NativeIpv4Route row);

    public NativeIpv4Route[] List()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        uint size = 0;
        var result = GetIpForwardTable(IntPtr.Zero, ref size, false);
        if (result != 122 || size is < 4 or > 16 * 1024 * 1024) throw new Win32Exception((int)result);
        // A concurrent routing update can increase the required buffer size.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (size > 16 * 1024 * 1024) throw new InvalidDataException("Table de routage trop grande");
            IntPtr memory = Marshal.AllocHGlobal(checked((int)size));
            try
            {
                uint available = size;
                result = GetIpForwardTable(memory, ref available, false);
                if (result == 122) { size = available; continue; }
                if (result != 0) throw new Win32Exception((int)result);
                int count = Marshal.ReadInt32(memory);
                int rowSize = Marshal.SizeOf<NativeIpv4Route>();
                if (count < 0 || (long)count * rowSize + 4 > size) throw new InvalidDataException("Table de routage invalide");
                var routes = new NativeIpv4Route[count];
                for (int i = 0; i < count; i++) routes[i] = Marshal.PtrToStructure<NativeIpv4Route>(IntPtr.Add(memory, 4 + i * rowSize));
                return routes;
            }
            finally { Marshal.FreeHGlobal(memory); }
        }
        throw new IOException("Table de routage instable");
    }
    public void Create(NativeIpv4Route route)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        uint result = CreateIpForwardEntry(ref route);
        if (result != 0) throw new Win32Exception((int)result);
    }
}

internal sealed class WindowsIpv4RouteBackend(IWindowsRouteApi api, Action<string, int> verifyAdapter) : INetworkChangeBackend
{
    private readonly HashSet<Guid> createdInProcess = [];
    public void VerifyAdapter(string identity, int interfaceIndex) => verifyAdapter(identity, interfaceIndex);

    private static NativeIpv4Route Row(NetworkChangeSet set, NetworkOperation operation)
    {
        if (operation.Kind != "route" || set.InterfaceIndex <= 0) throw new InvalidDataException("Seules les routes IPv4 sont prises en charge");
        var parts = operation.Key.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var prefix) || prefix.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(parts[1], out int bits) || bits is < 1 or > 32 ||
            !IPAddress.TryParse(operation.Value, out var hop) || hop.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidDataException("Route IPv4 invalide");
        var maskBytes = new byte[4];
        for (int i = 0; i < bits; i++) maskBytes[i / 8] |= (byte)(0x80 >> (i % 8));
        var bytes = prefix.GetAddressBytes();
        if (bytes.Where((b, i) => (b & maskBytes[i]) != b).Any()) throw new InvalidDataException("Préfixe non canonique");
        return new NativeIpv4Route { Destination = BitConverter.ToUInt32(bytes), Mask = BitConverter.ToUInt32(maskBytes),
            NextHop = BitConverter.ToUInt32(hop.GetAddressBytes()), InterfaceIndex = checked((uint)set.InterfaceIndex),
            Protocol = 3, Metric1 = 256, Metric2 = uint.MaxValue, Metric3 = uint.MaxValue, Metric4 = uint.MaxValue, Metric5 = uint.MaxValue };
    }

    public NetworkObjectState Inspect(NetworkChangeSet set, NetworkOperation operation)
    {
        var expected = Row(set, operation);
        var matches = api.List().Where(r => r.Destination == expected.Destination && r.Mask == expected.Mask).ToArray();
        if (matches.Length == 0) return NetworkObjectState.Absent;
        if (matches.Length != 1 || matches[0].InterfaceIndex != expected.InterfaceIndex || matches[0].NextHop != expected.NextHop)
            return NetworkObjectState.Conflict;
        return createdInProcess.Contains(operation.Id) ? NetworkObjectState.Owned : NetworkObjectState.Ambiguous;
    }

    public void Create(NetworkChangeSet set, NetworkOperation operation)
    {
        var row = Row(set, operation);
        if (Inspect(set, operation) != NetworkObjectState.Absent) throw new InvalidOperationException("Route en conflit");
        api.Create(row);
        createdInProcess.Add(operation.Id);
    }

    public void DeleteOwned(NetworkChangeSet set, NetworkOperation operation)
    {
        // Windows has no route creation token; even an identical route may have
        // been deleted and recreated externally after the last observation.
        throw new InvalidOperationException("Propriété de route ambiguë : suppression automatique refusée");
    }
}
