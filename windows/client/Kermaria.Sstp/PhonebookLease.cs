using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Kermaria.Sstp;

// Read-only, non-share-write/non-share-delete lease. No ACL or profile is ever changed here.
// Parent checks are path-based and are NOT a dial authorization (see README).
internal sealed class PhonebookLease : IDisposable
{
    private const long MaximumBytes = 1024 * 1024;
    private readonly FileStream stream;
    private readonly string path;
    private readonly byte[] expectedHash;

    private PhonebookLease(FileStream stream, string path, byte[] hash)
        => (this.stream, this.path, expectedHash) = (stream, path, hash);

    internal static PhonebookLease Open(string path, string hash)
    {
        CheckPath(path);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var lease = new PhonebookLease(stream, path, Convert.FromHexString(hash));
        try
        {
            if (!lease.StillMatches()) throw new SecurityException();
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }

    internal bool StillMatches()
    {
        CheckPath(path);
        if (stream.Length is <= 0 or > MaximumBytes) return false;
        var security = stream.GetAccessControl(); // ACL of the open file handle, not a second path lookup.
        using var identity = WindowsIdentity.GetCurrent();
        var trusted = new HashSet<string>(StringComparer.Ordinal)
        {
            identity.User?.Value ?? throw new SecurityException(),
            "S-1-5-18", "S-1-5-32-544"
        };
        if (!ProtectedFileAcl(security, trusted)) return false;
        stream.Position = 0;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), expectedHash);
    }

    internal static bool ProtectedFileAcl(FileSecurity security, ISet<string> trusted)
    {
        if (!security.AreAccessRulesProtected || security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !trusted.Contains(owner.Value)) return false;
        // Empty/null DACL is refused as well. Unknown/object ACEs cannot be silently ignored.
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (raw.DiscretionaryAcl is not { Count: > 0 } acl) return false;
        foreach (GenericAce ace in acl)
        {
            if (ace is not CommonAce common || common.IsCallback ||
                common.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied)) return false;
            if (common.AceQualifier == AceQualifier.AccessAllowed && !trusted.Contains(common.SecurityIdentifier.Value)) return false;
        }
        return true;
    }

    private static void CheckPath(string path)
    {
        if (new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed) throw new SecurityException();
        for (string? component = path; component is not null; component = Path.GetDirectoryName(component))
        {
            if ((File.GetAttributes(component) & FileAttributes.ReparsePoint) != 0) throw new SecurityException();
            if (component == Path.GetPathRoot(path)) break;
        }
        // We intentionally do not assert that parents are protected/locked across the RAS reopen.
    }

    public void Dispose() => stream.Dispose();
}
