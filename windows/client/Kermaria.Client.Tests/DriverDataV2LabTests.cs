using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using Kermaria.Agent;

internal static class DriverDataV2LabTests
{
    private static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
    private static void Reject<T>(Action action) where T : Exception { try { action(); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static byte[] Capabilities(uint features, uint capacity)
    {
        var output = new byte[32]; "KDC2"u8.CopyTo(output); output[4] = 2; output[6] = 32;
        uint[] values = [features, 64, 1514, 97168, capacity, 0];
        for (int i = 0; i < values.Length; i++) BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8 + i * 4), values[i]);
        return output;
    }
    private sealed class Io(int error) : IDriverDataV2IoLab
    {
        public uint Call(uint code, byte[] input, byte[]? output) => throw new IOException("test", new Win32Exception(error));
        public void Dispose() { }
    }
    private sealed class CapsIo(uint features, uint capacity) : IDriverDataV2IoLab
    {
        internal int Calls;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(code == DriverDataV2Lab.CapsCode && input.AsSpan().SequenceEqual(DriverDataV2Lab.CapsRequest()), "caps IOCTL");
            Calls++; Capabilities(features, capacity).CopyTo(output!, 0);
            return 32;
        }
        public void Dispose() { }
    }
    private sealed class LegacyIo : IDriverControlIoLab
    {
        internal int Calls;
        public uint Call(uint code, byte[] input, byte[]? output) { Calls++; throw new Exception("Unexpected query"); }
        public void Dispose() { }
    }
    private sealed class NamespaceIo : IDriverControlIoLab
    {
        internal int Calls, Disposals;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(code == DriverControlLab.CapsCode, "only the requested control receives the query");
            Calls++; "KVC1\u0001\0\0\0"u8.CopyTo(output!); return 16;
        }
        public void Dispose() => Disposals++;
    }
    internal static void RunIdentityContract()
    {
        const string labPath = @"\\.\KermariaVpnLabControl", productionPath = @"\\.\KermariaVpnControl";
        var lab = new NamespaceIo(); var production = new NamespaceIo();
        var opened = new List<string>();
        IDriverControlIoLab OpenMock(string path)
        {
            opened.Add(path);
            return path switch { labPath => lab, productionPath => production, _ => throw new Exception("Unmapped device") };
        }
        using (var labControl = DriverControlLab.Open("LAB_ONLY", OpenMock))
        using (var productionControl = DriverControlLab.Open("PRODUCTION", OpenMock))
        {
            Check(opened.SequenceEqual(new[] { labPath, productionPath }), "coexisting driver namespaces are selected explicitly");
            productionControl.VerifyCapabilities();
            Check(production.Calls == 1 && lab.Calls == 0, "production control does not query lab driver");
            labControl.VerifyCapabilities();
            Check(production.Calls == 1 && lab.Calls == 1, "lab control does not query production driver");
        }
        Check(lab.Disposals == 1 && production.Disposals == 1, "independent handles are disposed once");
        foreach (var invalid in new string?[] { null, "", "production", "PRODUCTION ", "AUTO", productionPath })
            Reject<InvalidDataException>(() => DriverControlLab.Open(invalid!, OpenMock));
        Check(opened.Count == 2, "invalid identities are rejected before any device IO");
        int failedOpens = 0;
        Reject<IOException>(() => DriverControlLab.Open("PRODUCTION", path => {
            failedOpens++; Check(path == productionPath, "only production path attempted");
            throw new IOException("mock production unavailable");
        }));
        Check(failedOpens == 1 && lab.Calls == 1, "failed production open never falls back to lab");

        LabServiceSettings? Read(string? scope, string? identity, bool enabled = true)
        {
            // Isolated fixture inputs; no connection, certificate or native open.
            var values = new Dictionary<string, string?> {
                ["ENABLED"] = enabled ? "LAB_ONLY" : null,
                ["LOCAL_IP"] = scope == "PRODUCTION" ? "10.44.0.10" : "198.18.0.10",
                ["REMOTE_IP"] = scope == "PRODUCTION" ? "10.44.0.11" : "198.18.0.11",
                ["REMOTE_PORT"] = "443", ["LUID"] = "1", ["INSTANCE_ID"] = new string('1', 32),
                ["MAC"] = "020000000001", ["ORGANIZATION"] = "fixture", ["HUB"] = "fixture",
                ["PORT"] = "1", ["VLAN"] = "1", ["SERVER_NAME"] = "vpn.example.invalid",
                ["ROOT_SHA256"] = new string('A', 64), ["CLIENT_SHA256"] = new string('B', 64),
                ["DEPLOYMENT_SCOPE"] = scope, ["DRIVER_IDENTITY"] = identity
            };
            return LabServiceSettings.Read(key => key.StartsWith("KVPN_LAB_SESSION_", StringComparison.Ordinal)
                ? values.GetValueOrDefault(key[17..]) : null);
        }
        Check(Read(null, null) is { Scope: "LAB_ONLY", DriverIdentity: "LAB_ONLY" }, "legacy lab identity remains lab");
        Check(Read("LAB_ONLY", null) is { DriverIdentity: "LAB_ONLY" }, "explicit lab scope legacy identity");
        Check(Read("PRODUCTION", "PRODUCTION") is { DriverIdentity: "PRODUCTION" }, "provisioned production identity retained");
        Check(Read("PRODUCTION", "LAB_ONLY") is { Scope: "PRODUCTION", DriverIdentity: "LAB_ONLY" }, "driver identity independent of transport scope");
        var provisioned = Read("LAB_ONLY", "PRODUCTION")!;
        Check(provisioned.Scope == "LAB_ONLY" && provisioned.DriverIdentity == "PRODUCTION", "lab transport can explicitly select production package");
        using (var control = DriverControlLab.Open(provisioned.DriverIdentity, OpenMock))
            Check(opened[^1] == productionPath, "profile setting reaches actual open mapping");
        Reject<InvalidDataException>(() => Read("PRODUCTION", null));
        foreach (var invalid in new[] { "", "production", "PRODUCTION ", "AUTO" })
        {
            Reject<InvalidDataException>(() => Read("LAB_ONLY", invalid));
            Reject<InvalidDataException>(() => Read("PRODUCTION", invalid));
        }
        Reject<InvalidDataException>(() => Read("UNKNOWN", "LAB_ONLY"));
        Reject<InvalidDataException>(() => Read("", "PRODUCTION"));
        Reject<InvalidDataException>(() => Read(null, "PRODUCTION", enabled: false));
        Reject<InvalidDataException>(() => LabServiceSettings.Read(key => key == "KVPN_LAB_SESSION_DRIVER_IDENTITY" ? "PRODUCTION" : null));
        Check(LabServiceSettings.Read(_ => null) is null, "empty settings do not activate a session");
        Console.WriteLine("PASS driver identity: provisioned settings, independent namespaces, coexistence, no fallback; mock IO only");
    }
    private static void TestCapsBounds()
    {
        // Bit combinations are independently configurable in the driver build.
        for (uint features = 0; features <= 15; features++)
            foreach (uint capacity in new uint[] { 1, 8, 9, 64, 256, DriverDataV2Lab.MaxQueueFrames })
                Check(DriverDataV2Lab.ParseCaps(Capabilities(features, capacity), 32) == features, "known feature bits and bounded queue accepted");
        foreach (var (offset, value) in new (int, uint)[] {
            (8, 16), (8, 31), (8, 0x80000000), (8, uint.MaxValue),
            (12, 0), (12, 65), (12, uint.MaxValue),
            (16, 0), (16, 59), (16, 1500), (16, 1513), (16, 1515), (16, 1518), (16, uint.MaxValue),
            (20, 0), (20, 97167), (20, 97169), (20, uint.MaxValue),
            (24, 0), (24, DriverDataV2Lab.MaxQueueFrames + 1), (24, uint.MaxValue), (28, 1) })
        {
            var caps = Capabilities(15, 64); BinaryPrimitives.WriteUInt32LittleEndian(caps.AsSpan(offset), value);
            Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(caps, 32));
        }
        foreach (int offset in new[] { 0, 4, 5, 6, 7 })
        {
            var caps = Capabilities(15, 64); caps[offset] ^= 1;
            Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(caps, 32));
        }
        foreach (uint length in new uint[] { 0, 31, 33, uint.MaxValue })
            Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(Capabilities(15, 64), length));
        Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(new byte[31], 32));
    }
    internal static Task RunAsync()
    {
        RunIdentityContract();
        TestCapsBounds();
        var caps = new byte[32]; "KDC2"u8.CopyTo(caps); caps[4] = 2; caps[6] = 32;
        uint[] fields = [15, 64, 1514, 97168, 256, 0];
        for (int i = 0; i < fields.Length; i++) BinaryPrimitives.WriteUInt32LittleEndian(caps.AsSpan(8 + i * 4), fields[i]);
        DriverDataV2Lab.ParseCaps(caps, 32);
        Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(caps, 31));
        caps[28] = 1; Reject<InvalidDataException>(() => DriverDataV2Lab.ParseCaps(caps, 32)); caps[28] = 0;
        var oldMode = Environment.GetEnvironmentVariable("KVPN_L2_DATAPATH");
        var oldFrames = Environment.GetEnvironmentVariable("KVPN_L2_BATCH_FRAMES");
        try
        {
            Environment.SetEnvironmentVariable("KVPN_L2_DATAPATH", "auto"); Environment.SetEnvironmentVariable("KVPN_L2_BATCH_FRAMES", null);
            Check(!DriverDataV2Options.Negotiate(new Io(1)).Enabled && !DriverDataV2Options.Negotiate(new Io(50)).Enabled, "old driver fallback");
            Reject<IOException>(() => DriverDataV2Options.Negotiate(new Io(5)));
            var configurable = new CapsIo(15, 64);
            Check(DriverDataV2Options.Negotiate(configurable) is { Enabled: true, StatsSupported: true }, "configurable 64-frame queue");
            var baseline = new CapsIo(8, 8); var full = new CapsIo(15, 256);
            var autoBaseline = DriverDataV2Options.Negotiate(baseline);
            Check(!autoBaseline.Enabled && autoBaseline.StatsSupported && autoBaseline.BatchFrames == 32, "auto stats only");
            Check(DriverDataV2Options.Negotiate(full) is { Enabled: true, StatsSupported: true, BatchFrames: 32 }, "auto full");
            for (uint features = 0; features <= 15; features++)
            {
                var result = DriverDataV2Options.Negotiate(new CapsIo(features, 64));
                Check(result.Enabled == ((features & 7) == 7) && result.StatsSupported == ((features & 8) != 0), "known feature combinations negotiate independently");
            }
            Environment.SetEnvironmentVariable("KVPN_L2_DATAPATH", "legacy");
            Check(DriverDataV2Options.Negotiate(baseline) is { Enabled: false, StatsSupported: true } && baseline.Calls == 2, "legacy must query stats");
            Reject<IOException>(() => DriverDataV2Options.Negotiate(new Io(5)));
            var legacyIo = new LegacyIo();
            Check(!DriverDataV2Options.Negotiate(legacyIo).StatsSupported && legacyIo.Calls == 0, "legacy mock must not query");
            var legacyFull = new CapsIo(15, 64);
            Check(DriverDataV2Options.Negotiate(legacyFull) is { Enabled: false, StatsSupported: true } && legacyFull.Calls == 1, "legacy mode still queries v2 stats on configurable queue");
            Check(!DriverDataV2Options.Negotiate(new Io(1)).Enabled && !DriverDataV2Options.Negotiate(new Io(50)).Enabled, "legacy unsupported query remains compatible");
            foreach (var mode in new[] { "events", "batch" })
            {
                Environment.SetEnvironmentVariable("KVPN_L2_DATAPATH", mode);
                Reject<NotSupportedException>(() => DriverDataV2Options.Negotiate(baseline));
                Reject<NotSupportedException>(() => DriverDataV2Options.Negotiate(new Io(50)));
                var result = DriverDataV2Options.Negotiate(full);
                Check(result.Enabled && result.StatsSupported && result.BatchFrames == (mode == "events" ? 1 : 32), "explicit full");
            }
            var invalid = new CapsIo(16, 8); Reject<InvalidDataException>(() => DriverDataV2Options.Negotiate(invalid));
            invalid = new CapsIo(8, 0); Reject<InvalidDataException>(() => DriverDataV2Options.Negotiate(invalid));
        }
        finally { Environment.SetEnvironmentVariable("KVPN_L2_DATAPATH", oldMode); Environment.SetEnvironmentVariable("KVPN_L2_BATCH_FRAMES", oldFrames); }
        Console.WriteLine("PASS KVD2 capabilities: all known bits, queue 64, bounds/MTU rejection, legacy query behavior; mock IO only");
        var instance = Enumerable.Range(1, 16).Select(x => (byte)x).ToArray(); var org = Enumerable.Repeat((byte)4, 16).ToArray();
        var frame = new byte[60]; var request = DriverDataV2Lab.Request(2, instance, org, 9, 1, frames: new ReadOnlyMemory<byte>[] { frame });
        Check(request.Length == 128 && request.AsSpan(0, 4).SequenceEqual("KVD2"u8) && request.AsSpan(8, 16).SequenceEqual(instance) && BinaryPrimitives.ReadUInt64LittleEndian(request.AsSpan(40)) == 9 && BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(64)) == 60, "request bytes");
        frame[12] = 0x81; Reject<InvalidDataException>(() => DriverDataV2Lab.Request(2, instance, org, 9, 1, frames: new ReadOnlyMemory<byte>[] { frame }));
        var response = new byte[80]; "KVR2"u8.CopyTo(response); response[4] = 2; response[6] = 1; response[8] = 1; response[12] = 64; response[16] = 60;
        Check(DriverDataV2Lab.ParseReply(response, 80, 1, 1)[0].Length == 60, "TX decode");
        Reject<InvalidDataException>(() => DriverDataV2Lab.ParseReply(response, 79, 1, 1));
        response[6] = 2; response[12] = 0; Reject<InvalidDataException>(() => DriverDataV2Lab.ParseReply(response, 16, 2, 2));
        var stats = new byte[272]; "KVS2"u8.CopyTo(stats); stats[4] = 2; BinaryPrimitives.WriteUInt16LittleEndian(stats.AsSpan(6), 272); BinaryPrimitives.WriteUInt64LittleEndian(stats.AsSpan(8), 9); BinaryPrimitives.WriteUInt64LittleEndian(stats.AsSpan(264), 123);
        Check(DriverDataV2Lab.ParseStats(stats, 272, 9)[31] == 123, "stats");
        Reject<InvalidDataException>(() => DriverDataV2Lab.ParseStats(stats, 271, 9)); Reject<InvalidDataException>(() => DriverDataV2Lab.ParseStats(stats, 272, 10));
        return Task.CompletedTask;
    }
}
