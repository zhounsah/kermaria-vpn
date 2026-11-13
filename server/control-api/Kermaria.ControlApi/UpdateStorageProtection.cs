using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

internal static class UpdateStorageProtection
{
    [SupportedOSPlatform("windows")]
    private const FileSystemRights Writes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes |
        FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    [SupportedOSPlatform("windows")]
    private static bool Trusted(SecurityIdentifier sid, bool ancestor) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
        sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        (ancestor && sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    [SupportedOSPlatform("windows")]
    private static void CheckAcl(FileSystemSecurity acl, bool ancestor)
    {
        if (new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null ||
            acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner, ancestor))
            throw new InvalidDataException("Propriétaire ou DACL non fiable.");
        var rights = ancestor ? FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership : Writes;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if ((!ancestor || (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0) && rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & rights) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference, ancestor))
                throw new InvalidDataException("ACL de stockage non fiable.");
    }

    internal static void CheckDirectory(string path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Stockage Windows local fixe requis.");
        var directory = new DirectoryInfo(Path.GetFullPath(path));
        for (var item = directory; item is not null; item = item.Parent)
        {
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Chemin absent ou redirigé.");
            CheckAcl(item.GetAccessControl(), item != directory);
        }
    }
    internal static void CheckFile(string path)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier absent ou redirigé.");
        CheckAcl(file.GetAccessControl(), false);
    }
}
