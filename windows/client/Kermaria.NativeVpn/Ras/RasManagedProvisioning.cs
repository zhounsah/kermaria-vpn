using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeVpn.Ras;

// Draft provisioner only: it never dials or grants access. The final bytes must
// subsequently be hashed, protected and bound to a signed profile by the service.
public static class RasManagedProvisioning
{
    public static unsafe void DisableImplicitReconnect(string path, string entryName, Guid entryId, Guid campaignId, INativeAuthorization authorization)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        authorization.Check();
        if (!OperatingSystem.IsWindows() || !WindowsIdentity.GetCurrent().IsSystem)
            throw new UnauthorizedAccessException("Provisionnement géré réservé à SYSTEM");
        string name = "KVPN-MANAGED-" + campaignId.ToString("N");
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "KermariaVpnNativeState", campaignId.ToString("N"), name + ".pbk");
        if (entryId == Guid.Empty || campaignId == Guid.Empty || entryName != name ||
            !string.Equals(Path.GetFullPath(path), expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Cible de provisionnement RAS hors bail géré");
        for (string? node = path; node is not null; node = Path.GetDirectoryName(node))
        {
            if ((File.GetAttributes(node) & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("Chemin de provisionnement RAS redirigé");
            bool file = node == path;
            FileSystemSecurity acl = file ? new FileInfo(node).GetAccessControl() : new DirectoryInfo(node).GetAccessControl();
            if (file && !acl.AreAccessRulesProtected || !RasProfileValidator.ProtectedDescriptor(
                new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0), new HashSet<string>(StringComparer.Ordinal) { "S-1-5-18", "S-1-5-32-544" }, file))
                throw new UnauthorizedAccessException("ACL du PBK géré non approuvée");
        }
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
                    throw new InvalidOperationException($"Lecture du profil géré impossible ({error})");
                authorization.Check();
                entry->dwRedialCount = 0;
                entry->dwRedialPause = 0;
                entry->dwfOptions2 &= ~PInvoke.RASEO2_ReconnectIfDropped;
                error = PInvoke.RasSetEntryProperties(new PCWSTR(p), new PCWSTR(n), entry, bytes, null, 0);
                if (error != 0) throw new InvalidOperationException($"Configuration du profil géré impossible ({error})");
            }
        }
        finally { CryptographicOperations.ZeroMemory(new Span<byte>(memory, (int)maximum)); NativeMemory.Free(memory); }
    }
}
