using System.ComponentModel;
using System.IO;

namespace Kermaria.Agent;

// LAB_ONLY: SCM-token diagnostic; no admission or traffic is created.
internal static class LabKernelControlProbe
{
    internal static bool Run(Action<string> report) =>
        Run(Environment.GetEnvironmentVariable, () => WindowsDriverControlIoLab.Open(DriverControlIdentityLab.Lab), report);

    // The injected factory is for tests. The SCM entry point always uses the native factory above.
    internal static bool Run(Func<string, string?> setting, Func<IDriverControlIoLab> open, Action<string> report)
    {
        string stage = "config", failure = "";
        IDriverControlIoLab? primaryIo = null;
        DriverControlLab? primary = null, competitor = null;
        TrackedIo? competitorIo = null;
        void Step(string name, Action action)
        {
            stage = name;
            report($"stage={stage} status=start");
            action();
            report($"stage={stage} status=ok");
        }
        try
        {
            ulong luid = 0;
            string? expectedMac = null;
            Step("config", () => {
                if (!ulong.TryParse(setting("KVPN_LAB_CONTROL_LUID"), out luid) || luid == 0)
                    throw new InvalidDataException();
                expectedMac = setting("KVPN_LAB_CONTROL_EXPECT_MAC");
                if (expectedMac?.Length != 12 || !expectedMac.All(Uri.IsHexDigit))
                    throw new InvalidDataException();
            });
            Step("device_open", () => { primaryIo = open(); primary = new DriverControlLab(primaryIo); });
            Step("capabilities", () => primary!.VerifyCapabilities());
            DriverIdentityLab? identity = null;
            Step("identity_kvi2_kvo2", () => {
                identity = primary!.QueryIdentity(luid);
                if (!string.Equals(Convert.ToHexString(identity.Mac.Span), expectedMac, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
            });
            Step("bind_kvb1", () => {
                var bound = primary!.BindIdentity(luid);
                if (bound.Generation != identity!.Generation) throw new InvalidDataException();
            });
            Step("competitor_open", () => { competitorIo = new TrackedIo(open()); competitor = new DriverControlLab(competitorIo); });
            Step("competitor_bind_denied", () => {
                try { competitor!.BindIdentity(luid); }
                catch (IOException ex) when (IsAccessDenied(ex) && competitorIo!.LastCode == DriverControlLab.BindCode) { return; }
                throw new InvalidOperationException();
            });
            Step("tx_without_admission_denied", () => VerifyDenied(primaryIo!, DriverFrameEndpointLab.TxPullCode, new byte[64]));
            Step("rx_without_admission_denied", () => VerifyDenied(primaryIo!, DriverFrameEndpointLab.RxPushCode, null));
        }
        catch (Exception ex) { failure = Classify(ex); }
        finally
        {
            // Attempt both closures even if one fails. A close failure must not become a PASS.
            string? closeFailure = null;
            try { competitor?.Dispose(); } catch (Exception ex) { closeFailure = Classify(ex); }
            try { if (primary is not null) primary.Dispose(); else primaryIo?.Dispose(); }
            catch (Exception ex) { closeFailure ??= Classify(ex); }
            if (failure.Length == 0 && closeFailure is not null) { stage = "cleanup"; failure = closeFailure; }
        }
        if (failure.Length != 0)
        {
            report($"stage={stage} status=failed code={failure}");
            return false;
        }
        report("stage=complete status=ok");
        return true;
    }

    private sealed class TrackedIo(IDriverControlIoLab inner) : IDriverControlIoLab
    {
        internal uint LastCode { get; private set; }
        public uint Call(uint code, byte[] input, byte[]? output) { LastCode = code; return inner.Call(code, input, output); }
        public void Dispose() => inner.Dispose();
    }

    private static bool IsAccessDenied(IOException ex) => ex.InnerException is Win32Exception w && w.NativeErrorCode == 5;
    private static void VerifyDenied(IDriverControlIoLab io, uint code, byte[]? output)
    {
        try { _ = io.Call(code, new byte[56], output); }
        catch (IOException ex) when (IsAccessDenied(ex)) { return; }
        throw new InvalidOperationException();
    }
    private static string Classify(Exception ex) => ex switch
    {
        IOException io when IsAccessDenied(io) => "access_denied",
        IOException => "io_error",
        InvalidDataException => "invalid_response",
        InvalidOperationException => "unexpected_acceptance",
        _ => "unexpected_error"
    };
}
