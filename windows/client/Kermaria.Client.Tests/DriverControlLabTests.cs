using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

internal static class DriverControlLabTests
{
    private sealed class FakeIo : IDriverControlIoLab
    {
        internal bool Disposed;
        internal int Mode;
        internal int Queries, Binds;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (Disposed) throw new ObjectDisposedException(nameof(FakeIo));
            if (code == DriverControlLab.CapsCode)
            {
                Check(input.AsSpan().SequenceEqual("KVQ1\u0001\0\0\0"u8) && output?.Length == 16, "caps request");
                "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!);
                if (Mode == 1) output![0] = (byte)'X';
                return Mode == 2 ? 15u : 16u;
            }
            if (code == DriverControlLab.QueryCode)
            {
                ++Queries;
                Check(input.Length == 16 && input.AsSpan(0, 8).SequenceEqual("KVI1\u0001\0\0\0"u8) &&
                    output?.Length == 24, "query request");
                "KVO1\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8),
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) + (Mode == 3 ? 1UL : 0UL));
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Mode == 4 ? 0UL : 0x1234UL);
                return 24;
            }
            if (code == DriverControlLab.BindCode)
            {
                ++Binds;
                Check(input.Length == 24 && input.AsSpan(0, 8).SequenceEqual("KVB1\u0001\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(16)) == 0x1234 && output is null,
                    "bind request");
                if (Mode == 5) throw new IOException("driver denied bind");
                return 999; // Windows does not define bytesReturned for a no-output IOCTL.
            }
            throw new Exception("Unexpected IOCTL");
        }
        public void Dispose() => Disposed = true;
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static void Reject<T>(Action action) where T : Exception
    {
        try { action(); } catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }
    internal static void Run()
    {
        Check(((DriverControlLab.BindCode >> 14) & 3) == 2, "BIND needs write access");
        var io = new FakeIo();
        using var control = new DriverControlLab(io);
        control.VerifyCapabilities();
        Check(control.QueryInstance(42) == new DriverInstanceLab(42, 0x1234), "query result");
        Check(control.BindInstance(42) == new DriverInstanceLab(42, 0x1234) &&
            io.Queries == 2 && io.Binds == 1, "bind must use fresh query");
        Reject<ArgumentOutOfRangeException>(() => control.QueryInstance(0));
        io.Mode = 1; Reject<InvalidDataException>(control.VerifyCapabilities);
        io.Mode = 2; Reject<InvalidDataException>(control.VerifyCapabilities);
        io.Mode = 3; Reject<InvalidDataException>(() => control.QueryInstance(42));
        io.Mode = 4; Reject<InvalidDataException>(() => control.BindInstance(42));
        io.Mode = 5; Reject<IOException>(() => control.BindInstance(42));
        control.Dispose();
        Check(io.Disposed, "handle not closed");
        Reject<ObjectDisposedException>(control.VerifyCapabilities);
        Console.WriteLine("OK: LAB_ONLY driver control vectors, stale/malformed responses and denied BIND (mock IOCTL)");
    }
}
