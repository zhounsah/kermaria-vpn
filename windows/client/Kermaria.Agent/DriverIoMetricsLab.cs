using System.Buffers.Binary;
using System.Diagnostics;

namespace Kermaria.Agent;

internal interface IDriverIoMetricsLab
{
    DriverIoMetricsSnapshot CaptureIoMetrics();
}

internal sealed record DriverIoOperationSnapshot(string Operation, long Calls, long Successes,
    long Failures, long InputBytes, long OutputBytes, long ReportedFrames,
    long ElapsedTicks, long MaximumTicks, int LastError);
internal sealed record DriverIoMetricsSnapshot(long Frequency, DriverIoOperationSnapshot[] Operations);

// Mechanical observations of IOCTL completion, never a claim of remote delivery.
// Fixed storage on the hot path; snapshots alone allocate. No payload is retained.
internal sealed class DriverIoMetricsLab
{
    private const int FirstFunction = 0x800, LastFunction = 0x813;
    private sealed class Counter
    {
        internal long Calls, Successes, Failures, Input, Output, Frames, Ticks, Maximum;
        internal int Error;
    }
    private readonly Counter[] counters = Enumerable.Range(0, LastFunction - FirstFunction + 2)
        .Select(_ => new Counter()).ToArray();
    internal void Record(uint code, byte[] input, byte[]? output, uint written,
        bool success, int error, long elapsedTicks, int? actualInputLength = null)
    {
        int inputLength = actualInputLength ?? input.Length;
        if ((uint)inputLength > (uint)input.Length) throw new ArgumentOutOfRangeException(nameof(actualInputLength));
        int function = (int)((code >> 2) & 0xFFF);
        int index = function is >= FirstFunction and <= LastFunction ? function - FirstFunction : counters.Length - 1;
        var c = counters[index];
        Interlocked.Increment(ref c.Calls);
        Interlocked.Add(ref c.Input, inputLength);
        Interlocked.Add(ref c.Ticks, Math.Max(0, elapsedTicks));
        long old;
        while (elapsedTicks > (old = Volatile.Read(ref c.Maximum)) &&
            Interlocked.CompareExchange(ref c.Maximum, elapsedTicks, old) != old) { }
        if (!success)
        {
            Interlocked.Increment(ref c.Failures);
            Volatile.Write(ref c.Error, error);
            return;
        }
        Interlocked.Increment(ref c.Successes);
        Interlocked.Add(ref c.Output, written);
        long frames = 0;
        if (function == 0x800 && written != 0) frames = 1;
        else if (function == 0x801) frames = 1;
        else if (function is 0x810 or 0x811 && written >= 16 && output is { Length: >= 16 } &&
            written <= output.Length && output.AsSpan(0, 4).SequenceEqual("KVR2"u8))
        {
            uint count = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(8));
            if (count <= 64) frames = count;
        }
        Interlocked.Add(ref c.Frames, frames);
    }

    internal DriverIoMetricsSnapshot Snapshot() => new(Stopwatch.Frequency,
        counters.Select((c, i) => new DriverIoOperationSnapshot(Name(i), Volatile.Read(ref c.Calls),
            Volatile.Read(ref c.Successes), Volatile.Read(ref c.Failures), Volatile.Read(ref c.Input),
            Volatile.Read(ref c.Output), Volatile.Read(ref c.Frames), Volatile.Read(ref c.Ticks),
            Volatile.Read(ref c.Maximum), Volatile.Read(ref c.Error))).Where(c => c.Calls != 0).ToArray());

    private static string Name(int index) => index switch
    {
        0 => "TX_PULL", 1 => "RX_PUSH", 2 => "CAPS", 3 => "QUERY", 4 => "BIND", 5 => "IDENTITY",
        6 => "KVA1", 7 => "KVR1", 8 => "KVX1", 9 => "KVL1", 10 => "KVE1", 11 => "KVB2",
        12 => "KPR1", 13 => "KPC1", 14 => "KPH1", 15 => "DATA_CAPS",
        16 => "TX_BATCH", 17 => "RX_BATCH", 18 => "NOTIFY", 19 => "STATS", _ => "OTHER"
    };
}
