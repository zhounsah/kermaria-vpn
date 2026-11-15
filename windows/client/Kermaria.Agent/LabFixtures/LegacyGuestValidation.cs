// Historical LAB fixture, excluded from commercial builds. Not a trust provider.
using System.Management;
namespace Kermaria.Agent;
internal static class LegacyGuestValidation
{
    // HypervisorPresent alone also holds on real Hyper-V hosts. Require the Hyper-V guest
    // manufacturer/model as well as the exact provisioned guest SMBIOS identity.
    internal static void ValidateGuest(Guid expected, string? machineName, string? manufacturer, string? model,
        bool? hypervisorPresent, string? smbiosUuid)
    {
        string host = (machineName ?? "").Split('.')[0];
        if (string.IsNullOrWhiteSpace(host) || host.Equals("RDC-07", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("SRV-01", StringComparison.OrdinalIgnoreCase) || host.StartsWith("KERMARIA", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(manufacturer?.Trim(), "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(model?.Trim(), "Virtual Machine", StringComparison.OrdinalIgnoreCase) || hypervisorPresent != true ||
            expected == Guid.Empty || expected == Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff") ||
            !Guid.TryParse(smbiosUuid, out var actual) || actual != expected)
            throw new InvalidDataException("VM Hyper-V LAB_ONLY et UUID SMBIOS attendus non confirmés");
    }

    internal static void ValidateCurrentGuest(Guid expected)
    {
        using var systems = new ManagementObjectSearcher("SELECT Manufacturer, Model, HypervisorPresent FROM Win32_ComputerSystem");
        using var products = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var systemResults = systems.Get();
        using var productResults = products.Get();
        var system = systemResults.Cast<ManagementBaseObject>().ToArray();
        var product = productResults.Cast<ManagementBaseObject>().ToArray();
        try
        {
            if (system.Length != 1 || product.Length != 1) throw new InvalidDataException("Inventaire VM ambigu");
            ValidateGuest(expected, Environment.MachineName, system[0]["Manufacturer"] as string,
                system[0]["Model"] as string, system[0]["HypervisorPresent"] as bool?, product[0]["UUID"] as string);
        }
        finally { foreach (var item in system) item.Dispose(); foreach (var item in product) item.Dispose(); }
    }

}
