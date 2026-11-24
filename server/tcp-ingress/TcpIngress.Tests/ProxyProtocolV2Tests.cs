using System.Net;
using Kermaria.TcpIngress;

internal static class ProxyProtocolV2Tests
{
    internal static async Task RunAsync(CancellationToken ct)
    {
        await RoundTrip("192.0.2.1", 12345, "198.51.100.2", 443,
            "0D0A0D0A000D0A515549540A2111000CC0000201C6336402303901BB", ct);
        await RoundTrip("2001:db8::1", 0, "2001:db8::2", 65535,
            "0D0A0D0A000D0A515549540A2121002420010DB800000000000000000000000120010DB80000000000000000000000020000FFFF", ct);

        var valid = Convert.FromHexString("0D0A0D0A000D0A515549540A2111000CC0000201C6336402303901BB");
        foreach (var (index, value) in new (int, byte)[] { (0, 0), (12, 0x11), (12, 0x20), (13, 0x12), (13, 0x31), (15, 11), (15, 13) })
        {
            var bad = (byte[])valid.Clone();
            bad[index] = value;
            using var input = new MemoryStream(bad);
            await Throws<InvalidDataException>(() => ProxyProtocolV2.ReadAsync(input, ct).AsTask());
            Check(input.Position == 16, "invalid header consumed payload");
        }
        var oversized = (byte[])valid.Clone();
        oversized[14] = 1;
        oversized[15] = 0xF1; // 497 bytes, 513 including fixed header.
        using (var input = new MemoryStream(oversized))
        {
            await Throws<InvalidDataException>(() => ProxyProtocolV2.ReadAsync(input, ct).AsTask());
            Check(input.Position == 16, "oversized header consumed payload");
        }
        foreach (int length in new[] { 0, 15, 16, 27 })
        {
            using var input = new MemoryStream(valid[..length]);
            await Throws<EndOfStreamException>(() => ProxyProtocolV2.ReadAsync(input, ct).AsTask());
        }
        using (var canceled = new CancellationTokenSource())
        {
            canceled.Cancel();
            using var input = new MemoryStream(valid);
            await Throws<OperationCanceledException>(() => ProxyProtocolV2.ReadAsync(input, canceled.Token).AsTask());
            using var output = new MemoryStream();
            await Throws<OperationCanceledException>(() => ProxyProtocolV2.WriteAsync(output,
                new(new(IPAddress.Loopback, 1), new(IPAddress.Loopback, 2)), canceled.Token).AsTask());
            Check(output.Length == 0, "canceled write produced bytes");
        }
        using (var output = new MemoryStream())
            await Throws<ArgumentException>(() => ProxyProtocolV2.WriteAsync(output,
                new(new(IPAddress.Loopback, 1), new(IPAddress.IPv6Loopback, 2)), ct).AsTask());
        Console.WriteLine("PASS PROXY v2 IPv4/IPv6 vectors, bounded exact reads, rejection and cancellation");
    }

    private static async Task RoundTrip(string src, int srcPort, string dst, int dstPort, string hex, CancellationToken ct)
    {
        var endpoints = new ProxyProtocolV2Endpoints(new(IPAddress.Parse(src), srcPort), new(IPAddress.Parse(dst), dstPort));
        using var output = new MemoryStream();
        await ProxyProtocolV2.WriteAsync(output, endpoints, ct);
        var expected = Convert.FromHexString(hex);
        Check(output.ToArray().SequenceEqual(expected), "wire encoding differs from vector");
        using var input = new FragmentedStream(expected.Concat(new byte[] { 0xAB, 0xCD }).ToArray());
        var actual = await ProxyProtocolV2.ReadAsync(input, ct);
        Check(actual == endpoints, "round trip endpoints differ");
        Check(input.Position == expected.Length && input.ReadByte() == 0xAB, "read consumed application data");
    }

    private static async Task Throws<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T) { return; }
        throw new Exception($"Expected {typeof(T).Name}");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private sealed class FragmentedStream(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], cancellationToken);
    }
}
