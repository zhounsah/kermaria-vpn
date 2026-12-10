using System.Buffers.Binary;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

internal static class BridgeInterfaceInventoryFixture
{
    private const BindingFlags InventoryFlags = BindingFlags.Static | BindingFlags.NonPublic;

    internal static void Run()
    {
        var fixture = new (Guid Id, string Alias, int Type, byte Flags, int State)[]
        {
            (Guid.NewGuid(), "z L2 Ethernet", 6, 0x05, 1),
            (Guid.NewGuid(), "Filter only", 6, 0x02, 1),
            (Guid.NewGuid(), "Hardware filter", 6, 0x03, 1),
            (Guid.NewGuid(), "a Ethernet gigabit", 117, 0, 2),
            (Guid.NewGuid(), "b Ethernet fibre", 69, 0, 5),
            (Guid.NewGuid(), "c Ethernet cuivre", 62, 0, 7),
            (Guid.NewGuid(), "Loopback", 24, 0, 1),
            (Guid.Empty, "No identity", 6, 0x05, 1),
        };
        // Encode the documented native layout independently of the product's interop declaration.
        const int rowSize = 1352;
        const int firstRowOffset = 8;
        var bytes = new byte[firstRowOffset + rowSize * fixture.Length];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, fixture.Length);
        for (int index = 0; index < fixture.Length; index++)
        {
            var (id, alias, type, flags, state) = fixture[index];
            Span<byte> row = bytes.AsSpan(firstRowOffset + rowSize * index, rowSize);
            id.TryWriteBytes(row[12..28]);
            Encoding.Unicode.GetBytes(alias, row[28..]);
            BinaryPrimitives.WriteInt32LittleEndian(row[1128..], type);
            row[1152] = flags;
            BinaryPrimitives.WriteInt32LittleEndian(row[1156..], state);
        }

        nint buffer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            var options = Invoke("ReadInterfaceTable", buffer);
            var expected = new[] { (3, "Down"), (4, "Dormant"), (5, "LowerLayerDown"), (0, "Up") };
            if (options.GetArrayLength() != expected.Length)
                throw new InvalidOperationException("Unexpected number of eligible bridge interfaces.");
            for (int index = 0; index < expected.Length; index++)
            {
                var (source, state) = expected[index];
                var entry = options[index];
                if (entry.GetProperty("InterfaceId").GetString() != fixture[source].Id.ToString("D") ||
                    entry.GetProperty("Name").GetString() != fixture[source].Alias ||
                    entry.GetProperty("State").GetString() != state)
                    throw new InvalidOperationException("The eligible interface identity, order, alias or state changed.");
            }

            Marshal.WriteInt32(buffer, 0);
            if (Invoke("ReadInterfaceTable", buffer).GetArrayLength() != 0)
                throw new InvalidOperationException("Empty native table returned interfaces.");

            Marshal.WriteInt32(buffer, -1); // The native row count is unsigned.
            try
            {
                Invoke("ReadInterfaceTable", buffer);
                throw new InvalidOperationException("An impossible native row count was accepted.");
            }
            catch (TargetInvocationException error) when (error.InnerException is NetworkInformationException { ErrorCode: 13 })
            {
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }

        Console.WriteLine("PASS bridge inventory fixture: L2 Ethernet, four Ethernet types, filter exclusion, row count, identity, status and order");

        if (OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            var options = Invoke("Interfaces");
            foreach (var option in options.EnumerateArray())
            {
                var id = option.GetProperty("InterfaceId").GetString()!;
                if (!CommercialBridgePolicy.InterfacePresent(id))
                    throw new InvalidOperationException("An interface listed by IP Helper failed the bridge presence check.");
            }
            Console.WriteLine($"PASS native IP Helper inventory and bridge presence check ({options.GetArrayLength()} eligible interfaces)");
        }
    }

    private static JsonElement Invoke(string method, params object[] arguments) =>
        JsonSerializer.SerializeToElement(typeof(CommercialBridgePolicy).GetMethod(method, InventoryFlags)!.Invoke(null, arguments));
}
