using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;

// Lecture seule de MIB_IPFORWARDROW pour comparer les routes stables avant,
// pendant et après le VPN. Age varie avec le temps et n'entre pas dans le diff.
[StructLayout(LayoutKind.Sequential)]
struct RouteRow
{
    public uint Destination, Mask, Policy, NextHop, InterfaceIndex, Type, Protocol, Age,
        NextHopAs, Metric1, Metric2, Metric3, Metric4, Metric5;
}

static class Native
{
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetIpForwardTable(IntPtr table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order);

    internal static RouteRow[] Read()
    {
        uint size = 0;
        var code = GetIpForwardTable(IntPtr.Zero, ref size, false);
        if (code != 122 || size is < 4 or > 16 * 1024 * 1024) throw new Win32Exception((int)code);
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(checked((int)size));
            try
            {
                uint available = size;
                code = GetIpForwardTable(buffer, ref available, false);
                if (code == 122) { size = available; continue; }
                if (code != 0) throw new Win32Exception((int)code);
                int count = Marshal.ReadInt32(buffer);
                int rowSize = Marshal.SizeOf<RouteRow>();
                if (count < 0 || (long)count * rowSize + 4 > available) throw new InvalidDataException("Table IPv4 incohérente");
                var rows = new RouteRow[count];
                for (int i = 0; i < count; i++) rows[i] = Marshal.PtrToStructure<RouteRow>(IntPtr.Add(buffer, 4 + i * rowSize));
                return rows;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidDataException("Table IPv4 instable");
    }
}

static class Program
{
    private static string Ip(uint value) => new IPAddress(BitConverter.GetBytes(value)).ToString();

    private static void Main(string[] args)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (args.Length != 0) throw new ArgumentException("Aucun argument accepté");
        var routes = Native.Read().Select(r => new {
            Destination = Ip(r.Destination), Mask = Ip(r.Mask), NextHop = Ip(r.NextHop),
            r.InterfaceIndex, r.Policy, r.Type, r.Protocol, r.NextHopAs,
            r.Metric1, r.Metric2, r.Metric3, r.Metric4, r.Metric5
        }).OrderBy(r => r.Destination, StringComparer.Ordinal)
          .ThenBy(r => r.Mask, StringComparer.Ordinal)
          .ThenBy(r => r.InterfaceIndex)
          .ThenBy(r => r.NextHop, StringComparer.Ordinal).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(new {
            Mode = "LAB_ONLY_READ_ONLY",
            Computer = Environment.MachineName,
            Utc = DateTimeOffset.UtcNow,
            Api = "GetIpForwardTable",
            Routes = routes
        }, new JsonSerializerOptions { WriteIndented = true }));
    }
}
