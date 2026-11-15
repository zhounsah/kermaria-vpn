using System.Buffers.Binary;
using Kermaria.Agent;

internal static class DriverIoMetricsLabTests
{
    internal static void Run()
    {
        const uint tx = 0x00226000, rx = 0x0022A004;
        var metrics = new DriverIoMetricsLab();
        Parallel.For(0, 20000, i => metrics.Record(tx, new byte[56], null, i % 2 == 0 ? 60u : 0u, true, 0, 7));
        metrics.Record(rx, new byte[116], null, 0, true, 0, 11);
        metrics.Record(rx, new byte[116], null, 0, false, 5, 13);
        var snapshot = metrics.Snapshot();
        var txRow = snapshot.Operations.Single(x => x.Operation == "TX_PULL");
        var rxRow = snapshot.Operations.Single(x => x.Operation == "RX_PUSH");
        Check(txRow.Calls == 20000 && txRow.Successes == 20000 && txRow.ReportedFrames == 10000 &&
            txRow.ElapsedTicks == 140000 && txRow.MaximumTicks == 7 && txRow.InputBytes == 1120000 &&
            txRow.OutputBytes == 600000, "parallel counters and empty reads");
        Check(rxRow.Calls == 2 && rxRow.ReportedFrames == 1 && rxRow.Failures == 1 && rxRow.LastError == 5,
            "security refusal is not counted as an accepted frame");
        var batch = new byte[16]; "KVR2"u8.CopyTo(batch); BinaryPrimitives.WriteUInt32LittleEndian(batch.AsSpan(8), 32);
        metrics.Record(0x00226040, new byte[64], batch, 16, true, 0, 1);
        metrics.Record(0x0022A044, new byte[131072], batch, 16, true, 0, 1, 97216);
        var before = metrics.Snapshot();
        Check(before.Operations.Single(x => x.Operation == "RX_BATCH").InputBytes == 97216, "pooled input must count wire length");
        Check(before.Operations.Single(x => x.Operation == "TX_BATCH").ReportedFrames == 32, "batch count");
        BinaryPrimitives.WriteUInt32LittleEndian(batch.AsSpan(8), uint.MaxValue);
        metrics.Record(0x00226040, new byte[64], batch, 16, true, 0, 1);
        metrics.Record(uint.MaxValue, [], [], uint.MaxValue, false, 87, -1);
        var after = metrics.Snapshot();
        Check(after.Operations.Single(x => x.Operation == "TX_BATCH").ReportedFrames == 32 &&
            before.Operations.Single(x => x.Operation == "TX_BATCH").Calls == 1, "bounds and independent snapshots");
        Check(after.Operations.Single(x => x.Operation == "OTHER").ElapsedTicks == 0, "negative duration does not wrap");
        Console.WriteLine("PASS compteurs IOCTL bornés : concurrence, trames rapportées, refus, lots et snapshots ; sans pilote.");
    }
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
}
