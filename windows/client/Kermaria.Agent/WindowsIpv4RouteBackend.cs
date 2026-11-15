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
    void Delete(NativeIpv4Route route);
}

internal sealed class WindowsRouteApi : IWindowsRouteApi
{
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetIpForwardTable(IntPtr table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order);
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint CreateIpForwardEntry(ref NativeIpv4Route row);
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint DeleteIpForwardEntry(ref NativeIpv4Route row);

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
    public void Delete(NativeIpv4Route route)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        uint result = DeleteIpForwardEntry(ref route);
        if (result != 0) throw new Win32Exception((int)result);
    }
}

internal sealed class WindowsIpv4RouteBackend(IWindowsRouteApi api, Action<string, int> verifyAdapter) : INetworkChangeBackend
{
    private sealed record CreatedRoute(string ProfileId, Guid Generation, string AdapterIdentity,
        int InterfaceIndex, string Key, string Value, NativeIpv4Route Snapshot);
    private readonly Dictionary<Guid, CreatedRoute> createdInProcess = [];
    private readonly HashSet<Guid> uncertain = [];
    private readonly object gate = new();
    public void VerifyAdapter(string identity, int interfaceIndex) => verifyAdapter(identity, interfaceIndex);

    private static bool Private(byte[] bytes) => bytes[0] == 10 ||
        (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) || (bytes[0] == 192 && bytes[1] == 168);

    private static NativeIpv4Route Row(NetworkChangeSet set, NetworkOperation operation)
    {
        if (set is null || operation is null || operation.Id == Guid.Empty || operation.Kind != "route" ||
            string.IsNullOrWhiteSpace(set.ProfileId) || set.ProfileId.Length > 64 || set.SessionGeneration == Guid.Empty ||
            string.IsNullOrWhiteSpace(set.AdapterIdentity) || set.AdapterIdentity.Length > 256 || set.InterfaceIndex <= 0)
            throw new InvalidDataException("Paramètres de route invalides");
        var parts = operation.Key?.Split('/') ?? [];
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var prefix) || prefix.AddressFamily != AddressFamily.InterNetwork ||
            prefix.ToString() != parts[0] || !int.TryParse(parts[1], out int bits) || bits is < 1 or > 32 || bits.ToString() != parts[1] ||
            !IPAddress.TryParse(operation.Value, out var hop) || hop.AddressFamily != AddressFamily.InterNetwork ||
            hop.ToString() != operation.Value || !Private(hop.GetAddressBytes()))
            throw new InvalidDataException("Route IPv4 invalide");
        var maskBytes = new byte[4];
        for (int i = 0; i < bits; i++) maskBytes[i / 8] |= (byte)(0x80 >> (i % 8));
        var bytes = prefix.GetAddressBytes();
        var last = bytes.Select((b, i) => (byte)(b | (byte)~maskBytes[i])).ToArray();
        if (bytes.Where((b, i) => (b & maskBytes[i]) != b).Any() || !Private(bytes) || !Private(last))
            throw new InvalidDataException("Préfixe IPv4 non canonique ou non privé");
        return new NativeIpv4Route { Destination = BitConverter.ToUInt32(bytes), Mask = BitConverter.ToUInt32(maskBytes),
            NextHop = BitConverter.ToUInt32(hop.GetAddressBytes()), InterfaceIndex = checked((uint)set.InterfaceIndex),
            Type = 4, Protocol = 3, Metric1 = 256, Metric2 = uint.MaxValue, Metric3 = uint.MaxValue, Metric4 = uint.MaxValue, Metric5 = uint.MaxValue };
    }

    private static bool Bound(CreatedRoute claim, NetworkChangeSet set, NetworkOperation op) =>
        claim.ProfileId == set.ProfileId && claim.Generation == set.SessionGeneration &&
        claim.AdapterIdentity == set.AdapterIdentity && claim.InterfaceIndex == set.InterfaceIndex &&
        claim.Key == op.Key && claim.Value == op.Value;

    public NetworkObjectState Inspect(NetworkChangeSet set, NetworkOperation operation)
    {
        lock (gate) return InspectCore(set, operation);
    }

    private NetworkObjectState InspectCore(NetworkChangeSet set, NetworkOperation operation)
    {
        var expected = Row(set, operation);
        if (createdInProcess.TryGetValue(operation.Id, out var claim) && !Bound(claim, set, operation))
            return NetworkObjectState.Ambiguous;
        var matches = api.List().Where(r => r.Destination == expected.Destination && r.Mask == expected.Mask).ToArray();
        if (matches.Length == 0)
        {
            createdInProcess.Remove(operation.Id);
            uncertain.Remove(operation.Id);
            return NetworkObjectState.Absent;
        }
        if (matches.Length != 1 || matches[0].InterfaceIndex != expected.InterfaceIndex || matches[0].NextHop != expected.NextHop)
        {
            if (claim is not null) uncertain.Add(operation.Id);
            return NetworkObjectState.Conflict;
        }
        if (claim is null || uncertain.Contains(operation.Id)) return NetworkObjectState.Ambiguous;
        // Age is supplied by Windows and increases while the same route exists.
        // Every other captured field remains part of the ownership check.
        var captured = claim.Snapshot; captured.Age = 0;
        var observed = matches[0]; observed.Age = 0;
        if (!captured.Equals(observed))
        {
            uncertain.Add(operation.Id);
            return NetworkObjectState.Ambiguous;
        }
        return NetworkObjectState.Owned;
    }

    public void Create(NetworkChangeSet set, NetworkOperation operation)
    {
        lock (gate)
        {
            var row = Row(set, operation);
            if (InspectCore(set, operation) != NetworkObjectState.Absent) throw new InvalidOperationException("Route en conflit");
            // A failure from Create or from the following observation can occur after
            // mutation. Only a successful call and identifiable snapshot give a claim.
            uncertain.Add(operation.Id);
            api.Create(row);
            var matches = api.List().Where(r => r.Destination == row.Destination && r.Mask == row.Mask).ToArray();
            if (matches.Length != 1 || matches[0].InterfaceIndex != row.InterfaceIndex || matches[0].NextHop != row.NextHop ||
                matches[0].Protocol != row.Protocol || matches[0].Policy != row.Policy || matches[0].Metric1 != row.Metric1)
                throw new InvalidOperationException("Route créée non identifiable");
            createdInProcess.Add(operation.Id, new(set.ProfileId, set.SessionGeneration, set.AdapterIdentity,
                set.InterfaceIndex, operation.Key, operation.Value, matches[0]));
            uncertain.Remove(operation.Id);
        }
    }

    public void DeleteOwned(NetworkChangeSet set, NetworkOperation operation)
    {
        lock (gate)
        {
            if (InspectCore(set, operation) != NetworkObjectState.Owned || !createdInProcess.TryGetValue(operation.Id, out var created))
                throw new InvalidOperationException("Propriété de route ambiguë : suppression automatique refusée");
            // The OS offers no atomic compare-and-delete or unique ownership token.
            // An intervening identical replacement remains undetectable.
            createdInProcess.Remove(operation.Id);
            uncertain.Add(operation.Id);
            api.Delete(created.Snapshot);
            if (InspectCore(set, operation) != NetworkObjectState.Absent)
                throw new InvalidOperationException("Absence de route non confirmée");
        }
    }
}
