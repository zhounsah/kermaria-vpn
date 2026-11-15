using System.Security.AccessControl;
using System.Security.Principal;

namespace Kermaria.Configuration;

public static class StorageSecurity
{
    public static void EnsurePrivateDirectory(string path)
    {
        if(!Path.IsPathFullyQualified(path))throw new InvalidDataException("Absolute owned storage required");
        bool existed=Directory.Exists(path);Directory.CreateDirectory(path);
        if(!existed)
        {
            if(OperatingSystem.IsWindows())
            {
                var current=WindowsIdentity.GetCurrent().User??throw new InvalidDataException("Storage owner unavailable");
                var acl=new DirectorySecurity();acl.SetOwner(current);acl.SetAccessRuleProtection(true,false);
                foreach(var sid in new[]{current,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                new DirectoryInfo(path).SetAccessControl(acl);
            }
            else File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
        }
        Verify(path,false);
    }
    public static void VerifyFileIfPresent(string path,bool confidential=false){if(File.Exists(path))Verify(path,confidential);}
    public static void Verify(string path,bool confidential)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\"))throw new InvalidDataException("Local absolute storage required");
        FileSystemInfo? item=Directory.Exists(path)?new DirectoryInfo(path):new FileInfo(path);bool first=true;
        string? current=OperatingSystem.IsWindows()?WindowsIdentity.GetCurrent().User?.Value:null;
        while(item is not null)
        {
            if(!item.Exists||(item.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Storage absent or redirected");
            if(OperatingSystem.IsWindows())
            {
                bool Trusted(SecurityIdentifier sid)=>sid.Value==current||sid.IsWellKnown(WellKnownSidType.LocalSystemSid)||sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||!first&&sid.Value=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
                FileSystemSecurity acl=item is DirectoryInfo dir?dir.GetAccessControl():((FileInfo)item).GetAccessControl();
                if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!Trusted(owner)||new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0).DiscretionaryAcl is null)throw new InvalidDataException("Untrusted storage ownership");
                var denied=FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership;
                if(first)denied|=FileSystemRights.Write;if(first&&confidential)denied|=FileSystemRights.ReadData;
                foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&(rule.FileSystemRights&denied)!=0&&!Trusted((SecurityIdentifier)rule.IdentityReference))throw new InvalidDataException("Untrusted access to storage/credential");
            }
            else if(first)
            {
                var mode=File.GetUnixFileMode(item.FullName);var denied=UnixFileMode.GroupWrite|UnixFileMode.OtherWrite;
                if(confidential)denied|=UnixFileMode.GroupRead|UnixFileMode.OtherRead;
                if((mode&denied)!=0)throw new InvalidDataException("Unsafe Unix storage permissions");
            }
            item=item is DirectoryInfo directory?directory.Parent:((FileInfo)item).Directory;first=false;
        }
    }
}
