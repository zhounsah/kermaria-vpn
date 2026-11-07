using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.Versioning;

namespace Kermaria.Update;

// The directory is provisioned by an administrator, never implicitly created by the worker.
internal static class ProtectedDirectory
{
    [SupportedOSPlatform("windows")]
    private const FileSystemRights Writes = FileSystemRights.WriteData | FileSystemRights.AppendData |
        FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    [SupportedOSPlatform("windows")]
    private static bool Trusted(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller owns Windows Installer payloads.

    [SupportedOSPlatform("windows")]
    private static void CheckAcl(FileSystemSecurity acl, bool ancestor)
    {
        if (new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null)
            throw new InvalidDataException("DACL absente");
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner))
            throw new InvalidDataException("Propriétaire non fiable");
        var sensitive = ancestor ? FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership : Writes;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & sensitive) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference))
                throw new InvalidDataException("ACL non fiable");
    }

    internal static void Check(string path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Stockage non local");
        var directory = new DirectoryInfo(Path.GetFullPath(path));
        for (var item = directory; item is not null; item = item.Parent)
        {
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Chemin absent ou redirigé");
            CheckAcl(item.GetAccessControl(), item != directory);
        }
    }

    internal static void CheckFile(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier absent ou redirigé");
        CheckAcl(file.GetAccessControl(), false);
    }
}
