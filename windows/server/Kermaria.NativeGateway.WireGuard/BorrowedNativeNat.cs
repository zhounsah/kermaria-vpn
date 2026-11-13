using System.Management;
using System.Net;

namespace Kermaria.NativeGateway.WireGuard;

public interface IBorrowedNativeNat { void EnsurePresent(); }

// Read-only borrowing: no create/delete, ownership transfer or reference count.
public sealed class WindowsBorrowedNativeNat(string expectedName, string expectedPrefix) : IBorrowedNativeNat
{
    public void EnsurePresent()
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(expectedName) ||
            !IPNetwork.TryParse(expectedPrefix, out var prefix) || prefix.ToString() != expectedPrefix)
            throw new InvalidOperationException("Référence NAT explicite invalide.");
        using var query = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Name,InternalIPInterfaceAddressPrefix,Active FROM MSFT_NetNat")
        { Options = new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(2), ReturnImmediately = true } };
        using var rows = query.Get();
        int found = 0;
        foreach (ManagementObject row in rows)
        using (row)
        {
            if (row["Name"] as string != expectedName) continue;
            if (row["InternalIPInterfaceAddressPrefix"] as string != expectedPrefix || row["Active"] is not true)
                throw new InvalidOperationException("Préfixe du NAT emprunté modifié.");
            found++;
        }
        if (found != 1) throw new InvalidOperationException("NAT emprunté absent ou ambigu.");
    }
}
