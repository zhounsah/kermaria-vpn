using System.ComponentModel;
namespace Kermaria.Agent;

// LAB_ONLY: real SCM-token test of the loaded NDIS control device. No traffic.
internal static class LabKernelControlProbe
{
    internal static void Run(Action<string> report)
    {
        if (!ulong.TryParse(Environment.GetEnvironmentVariable("KVPN_LAB_CONTROL_LUID"), out var luid) || luid == 0)
            throw new InvalidDataException("Missing LAB_ONLY LUID");
        var expectedMac = Environment.GetEnvironmentVariable("KVPN_LAB_CONTROL_EXPECT_MAC");
        if (expectedMac?.Length != 12) throw new InvalidDataException("Missing expected MAC");
        using var control = DriverControlLab.Open();
        control.VerifyCapabilities();
        var identity = control.QueryIdentity(luid);
        if (!string.Equals(Convert.ToHexString(identity.Mac.Span), expectedMac, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Kernel MAC differs from the observed Windows adapter");
        var bound = control.BindIdentity(luid);
        if (bound.Generation != identity.Generation) throw new InvalidDataException("Generation changed during bind");
        using var competitor = DriverControlLab.Open();
        try { competitor.BindIdentity(luid); throw new InvalidDataException("Exclusive binding unexpectedly succeeded twice"); }
        catch (IOException ex) when (ex.InnerException is Win32Exception w && w.NativeErrorCode == 5) { }
        control.VerifyUnadmittedDataDeniedLab();
        report($"PASS luid={luid} generation={identity.Generation} mac={expectedMac} exclusive=True data=Denied");
    }
}
