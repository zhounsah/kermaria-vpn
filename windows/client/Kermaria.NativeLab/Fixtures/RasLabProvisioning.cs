using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeVpn.Ras;

// Historical LAB fixture; compiled only in the non-distributed qualification tool.
// Draft provisioner only: it never dials or grants access. The final bytes must
// subsequently be hashed, protected and bound to a signed profile by the service.
public static class RasLabProvisioning
{
    public static unsafe void DisableImplicitReconnect(string path, string entryName, Guid entryId, Guid campaignId)
    {
        if (!OperatingSystem.IsWindows() || Environment.MachineName is not ("KVP-NATIVE-LAB" or "KVP-SPEED8-CLI") ||
            WindowsIdentity.GetCurrent().User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new UnauthorizedAccessException("Provisionnement réservé à SYSTEM dans la VM de laboratoire");
        string name = "KVPN-LAB-" + campaignId.ToString("N");
        string expected = Path.Combine(@"C:\LAB_ONLY\ras-profiles", name, name + ".pbk");
        if (entryId == Guid.Empty || campaignId == Guid.Empty || entryName != name ||
            !string.Equals(Path.GetFullPath(path), expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Cible de provisionnement RAS hors campagne");
        for (string? node = path; node is not null; node = Path.GetDirectoryName(node))
            if ((File.GetAttributes(node) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("Chemin de provisionnement RAS redirigé");
        const uint maximum = 65536;
        byte* memory = (byte*)NativeMemory.AllocZeroed(maximum);
        try
        {
            var entry = (RASENTRYW*)memory;
            entry->dwSize = (uint)sizeof(RASENTRYW);
            uint bytes = maximum;
            fixed (char* p = path)
            fixed (char* n = entryName)
            {
                uint error = PInvoke.RasGetEntryProperties(new PCWSTR(p), new PCWSTR(n), entry, &bytes, null, null);
                if (error != 0 || bytes < sizeof(RASENTRYW) || bytes > maximum || entry->guidId != entryId)
                    throw new InvalidOperationException($"Lecture du profil de campagne impossible ({error})");
                entry->dwRedialCount = 0;
                entry->dwRedialPause = 0;
                entry->dwfOptions2 &= ~PInvoke.RASEO2_ReconnectIfDropped;
                error = PInvoke.RasSetEntryProperties(new PCWSTR(p), new PCWSTR(n), entry, bytes, null, 0);
                if (error != 0) throw new InvalidOperationException($"Configuration du profil de campagne impossible ({error})");
            }
        }
        finally { CryptographicOperations.ZeroMemory(new Span<byte>(memory, (int)maximum)); NativeMemory.Free(memory); }
    }
}
