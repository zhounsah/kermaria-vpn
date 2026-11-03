using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using Kermaria.Agent;

internal static class LabKernelControlProbeTests
{
    private sealed class Scenario
    {
        internal string? Fail;
        internal int OpenCount, Closed;
        internal readonly List<string> Calls = [];
        internal IDriverControlIoLab Open()
        {
            int index = ++OpenCount;
            if (Fail == (index == 1 ? "device_open" : "competitor_open")) throw new IOException("SECRET");
            return new FakeIo(this, index);
        }
    }
    private sealed class FakeIo(Scenario scenario, int index) : IDriverControlIoLab
    {
        private int identities;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            string call = code == DriverControlLab.CapsCode ? "capabilities" :
                code == DriverControlLab.IdentityCode ? (index == 1 && ++identities == 1 ? "identity_kvi2_kvo2" : "bind_identity") :
                code == DriverControlLab.BindCode ? (index == 1 ? "bind_kvb1" : "competitor_bind_denied") :
                code == DriverFrameEndpointLab.TxPullCode ? "tx_without_admission_denied" :
                code == DriverFrameEndpointLab.RxPushCode ? "rx_without_admission_denied" : throw new Exception("unknown");
            scenario.Calls.Add(call);
            if (scenario.Fail == "competitor_identity_denied" && index == 2 && call == "bind_identity")
                throw new IOException("SECRET", new Win32Exception(5));
            if (scenario.Fail == call && call is not ("competitor_bind_denied" or "tx_without_admission_denied" or "rx_without_admission_denied"))
                throw new IOException("SECRET: exception details");
            if (call is "competitor_bind_denied" or "tx_without_admission_denied" or "rx_without_admission_denied")
            {
                if (scenario.Fail == call) return 0; // unexpected success must fail closed
                if (scenario.Fail == call + "_io") throw new IOException("SECRET", new Win32Exception(6));
                throw new IOException("SECRET", new Win32Exception(5));
            }
            if (call == "capabilities") { "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!); return 16; }
            if (call is "identity_kvi2_kvo2" or "bind_identity")
            {
                "KVO2\u0002\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 42);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), scenario.Fail == "generation" && call == "bind_identity" && index == 1 ? 2UL : 1UL);
                output![24] = 1; output[40] = 2; output[45] = 1;
                return 48;
            }
            return 0;
        }
        public void Dispose() { scenario.Closed++; if (scenario.Fail == "cleanup" && index == 2) throw new IOException("SECRET"); }
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    internal static void Run()
    {
        static string? Setting(string name) => name switch { "KVPN_LAB_CONTROL_LUID" => "42", "KVPN_LAB_CONTROL_EXPECT_MAC" => "020000000001", _ => null };
        var stages = new[] { "config", "device_open", "capabilities", "identity_kvi2_kvo2", "bind_kvb1", "competitor_open", "competitor_bind_denied", "tx_without_admission_denied", "rx_without_admission_denied" };
        var success = new Scenario(); var events = new List<string>();
        Check(LabKernelControlProbe.Run(Setting, success.Open, events.Add), "simulated success failed");
        Check(events.SequenceEqual(stages.SelectMany(s => new[] { $"stage={s} status=start", $"stage={s} status=ok" }).Append("stage=complete status=ok")), "stage order");
        Check(success.OpenCount == 2 && success.Closed == 2, "handles not closed");
        foreach (var failed in new[] { "device_open", "capabilities", "identity_kvi2_kvo2", "bind_kvb1", "competitor_open", "competitor_bind_denied", "tx_without_admission_denied", "rx_without_admission_denied", "generation", "cleanup" })
        {
            var scenario = new Scenario { Fail = failed }; events.Clear();
            Check(!LabKernelControlProbe.Run(Setting, scenario.Open, events.Add), "failure accepted: " + failed);
            var expectedStage = failed == "generation" ? "bind_kvb1" : failed;
            string expectedCode = failed == "generation" ? "invalid_response" :
                failed is "competitor_bind_denied" or "tx_without_admission_denied" or "rx_without_admission_denied" ? "unexpected_acceptance" : "io_error";
            Check(events[^1] == $"stage={expectedStage} status=failed code={expectedCode}", "wrong diagnostic " + failed + ": " + events[^1]);
            Check(!events.Any(e => e.Contains("SECRET") || e.Contains("020000000001")), "sensitive detail leaked");
            Check(scenario.Closed == (scenario.OpenCount - (failed is "device_open" or "competitor_open" ? 1 : 0)), "close count " + failed);
        }
        foreach (var rejected in new[] { "competitor_bind_denied", "tx_without_admission_denied", "rx_without_admission_denied" })
        {
            var scenario = new Scenario { Fail = rejected + "_io" }; events.Clear();
            Check(!LabKernelControlProbe.Run(Setting, scenario.Open, events.Add) && events[^1] == $"stage={rejected} status=failed code=io_error", "wrong error accepted as access denied");
        }
        var deniedIdentity = new Scenario { Fail = "competitor_identity_denied" }; events.Clear();
        Check(!LabKernelControlProbe.Run(Setting, deniedIdentity.Open, events.Add) &&
            events[^1] == "stage=competitor_bind_denied status=failed code=access_denied", "identity denial mistaken for bind denial");
        foreach (var bad in new[] { "missing_luid", "bad_mac", "mismatch" })
        {
            var scenario = new Scenario(); events.Clear();
            string? InvalidSetting(string n) => bad == "missing_luid" && n == "KVPN_LAB_CONTROL_LUID" ? "0" :
                bad == "bad_mac" && n == "KVPN_LAB_CONTROL_EXPECT_MAC" ? "ZZZZZZZZZZZZ" :
                bad == "mismatch" && n == "KVPN_LAB_CONTROL_EXPECT_MAC" ? "020000000002" : Setting(n);
            Check(!LabKernelControlProbe.Run(InvalidSetting, scenario.Open, events.Add), "bad config accepted");
            Check(events[^1] == $"stage={(bad == "mismatch" ? "identity_kvi2_kvo2" : "config")} status=failed code=invalid_response", "bad config diagnostic");
            if (bad != "mismatch") Check(scenario.OpenCount == 0, "opened with invalid config");
        }
        Console.WriteLine("OK: simulated LAB_ONLY control probe steps, failures, closure and redaction (no native SCM/NDIS)");
    }
}
