using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Kermaria.NativeGateway.Host;

internal static class HostStateSecurity
{
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    internal static void PrivatePath(string path, bool directory)
    {
        string full = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(path) || full.StartsWith(@"\\", StringComparison.Ordinal)) throw new UnauthorizedAccessException("Chemin local absolu requis.");
        for (FileSystemInfo? current = directory ? new DirectoryInfo(full) : new FileInfo(full); current is not null; current = current is DirectoryInfo d ? d.Parent : ((FileInfo)current).Directory)
        {
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException("Chemin absent ou reparse refusé.");
            var security = current is DirectoryInfo dir ? (FileSystemSecurity)dir.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access) : ((FileInfo)current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            bool leaf = current.FullName.Equals(full, StringComparison.OrdinalIgnoreCase);
            RequirePrivateAcl(security, leaf);
        }
    }
    internal static void RequirePrivateAcl(FileSystemSecurity security, bool leaf)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier)) ?? throw new UnauthorizedAccessException("Propriétaire absent.");
        if (leaf && !SystemSid.Equals(owner) && !AdminSid.Equals(owner)) throw new UnauthorizedAccessException("Propriétaire d'état non privé.");
        if(!leaf && !SystemSid.Equals(owner) && !AdminSid.Equals(owner) && owner.Value != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") throw new UnauthorizedAccessException("Propriétaire d'ancêtre non fiable.");
        const FileSystemRights dangerous = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
        foreach (FileSystemAccessRule ace in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if(!leaf && (ace.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            if (ace.AccessControlType != AccessControlType.Allow || SystemSid.Equals(ace.IdentityReference) || AdminSid.Equals(ace.IdentityReference) || !leaf && ace.IdentityReference.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") continue;
            if (leaf ? ace.FileSystemRights != 0 : (ace.FileSystemRights & dangerous) != 0) throw new UnauthorizedAccessException("ACL d'état ou d'ancêtre non privée.");
        }
    }
    internal static void AtomicWrite(string path, byte[] bytes)
    {
        string parent = Path.GetDirectoryName(path) ?? throw new ArgumentException("Parent absent.");
        PrivatePath(parent, true);
        if (File.Exists(path)) PrivatePath(path, false);
        string temporary = Path.Combine(parent, ".host-write-" + Guid.NewGuid().ToString("N"));
        using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { file.Write(bytes); file.Flush(true); }
        if (!MoveFileExW(temporary, path, 0x1 | 0x8)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool MoveFileExW(string existing, string replacement, uint flags);
}

