using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Kermaria.QuicActive;

[SupportedOSPlatform("windows")]
internal static class Protection
{
    private const FileSystemRights Writes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    private static bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);

    private static void Check(FileSystemSecurity acl, bool ancestor, bool secret)
    {
        if (new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !(Trusted(owner) || (ancestor && owner.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")))
            throw new InvalidDataException("Propriétaire ou DACL non fiable.");
        var rights = ancestor ? FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership : Writes;
        if (secret) rights |= FileSystemRights.ReadData | FileSystemRights.ReadExtendedAttributes;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & rights) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference))
                if (!(ancestor && ((SecurityIdentifier)rule.IdentityReference).Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")) throw new InvalidDataException("ACL non fiable.");
    }
    internal static void Directory(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed) throw new InvalidDataException("Disque local fixe requis.");
        var dir = new DirectoryInfo(path);
        for (var current = dir; current != null; current = current.Parent)
        {
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Répertoire absent ou redirigé.");
            Check(current.GetAccessControl(), current != dir, current == dir);
        }
    }
    internal static void File(string path, bool secret = false)
    {
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier absent ou redirigé.");
        Check(file.GetAccessControl(), false, secret);
    }
}
