using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

internal static class DriverControlLabTests
{
    private sealed class FakeIo : IDriverControlIoLab
    {
        internal bool Disposed;
        internal int Mode;
        internal int Queries, IdentityQueries, Binds;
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
            if (code == DriverControlLab.IdentityCode)
            {
                ++IdentityQueries;
                Check(input.Length == 16 && input.AsSpan(0, 8).SequenceEqual("KVI2\u0002\0\0\0"u8) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(8)) == 42 && output?.Length == 48,
                    "identity request");
                var bytes = output!;
                "KVO2\u0002\0\0\0"u8.CopyTo(bytes);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(8), 42);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(16), Mode == 10 ? 0UL : 0x1234UL);
                for (var i = 0; i < 16; ++i) bytes[24 + i] = Mode == 7 ? (byte)0 : (byte)(i + 1);
                bytes[40] = Mode == 8 ? (byte)0 : (byte)2;
                bytes[45] = 1;
                if (Mode == 6) bytes[0] = (byte)'X';
                if (Mode == 9) bytes[47] = 1;
                return 48;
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
        var identityIo = new FakeIo();
        using var identityControl = new DriverControlLab(identityIo);
        var identity = identityControl.QueryIdentity(42);
        Check(identity.Luid == 42 && identity.Generation == 0x1234 &&
            identity.InstanceId.Span.SequenceEqual(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray()) &&
            identity.Mac.Span.SequenceEqual(new byte[] { 2, 0, 0, 0, 0, 1 }), "identity response");
        Check(identityControl.BindIdentity(42).Generation == 0x1234 &&
            identityIo.IdentityQueries == 2 && identityIo.Binds == 1, "identity bind needs fresh query");
        foreach (var mode in new[] { 6, 7, 8, 9, 10 })
        {
            identityIo.Mode = mode;
            Reject<InvalidDataException>(() => identityControl.QueryIdentity(42));
        }
        Check(((DriverControlLab.IdentityCode >> 14) & 3) == 1, "identity query needs read access");
        control.Dispose();
        Check(io.Disposed, "handle not closed");
        Reject<ObjectDisposedException>(control.VerifyCapabilities);
        Console.WriteLine("OK: LAB_ONLY KVI1/KVI2 identity, MAC, BIND and malformed responses (mock IOCTL)");
    }
}
