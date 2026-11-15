using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;

[assembly: InternalsVisibleTo("Kermaria.Configuration.Tests")]

namespace Kermaria.Configuration;

public static class StorageSecurity
{
    // A fresh machine-owned store must have the same trusted principals when
    // provisioned by an elevated administrator and when read by LocalSystem.
    public static DirectorySecurity CreateMachineDirectorySecurity()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var administrators=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var acl=new DirectorySecurity();acl.SetOwner(administrators);acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{system,administrators})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        return acl;
    }
    public static FileSecurity CreateMachineCredentialSecurity()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var administrators=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var acl=new FileSecurity();acl.SetOwner(administrators);acl.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{system,administrators})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
        return acl;
    }
    public static void EnsurePrivateDirectory(string path,bool machineOwned=false)
    {
        if(!Path.IsPathFullyQualified(path))throw new InvalidDataException("Absolute owned storage required");
        bool existed=Directory.Exists(path);
        if(!existed)
        {
            if(OperatingSystem.IsWindows())
            {
                using var identity=WindowsIdentity.GetCurrent();
                var current=identity.User??throw new InvalidDataException("Storage owner unavailable");
                if(machineOwned)
                {
                    if(!current.IsWellKnown(WellKnownSidType.LocalSystemSid)&&!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))throw new InvalidDataException("Fresh machine storage requires an elevated administrator or LocalSystem");
                    new DirectoryInfo(path).Create(CreateMachineDirectorySecurity());
                }
                else
                {
                    var acl=new DirectorySecurity();acl.SetOwner(current);acl.SetAccessRuleProtection(true,false);
                    foreach(var sid in new[]{current,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                    new DirectoryInfo(path).Create(acl);
                }
            }
            else {Directory.CreateDirectory(path);File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);}
        }
        Verify(path,false);
        if(machineOwned&&OperatingSystem.IsWindows())
        {
            var owner=new DirectoryInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if(owner is null||!owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)&&!owner.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new InvalidDataException("Existing machine storage requires a trusted common owner; migration is not automatic");
        }
    }
    internal static bool HasCommonMachineOwner(string path)
    {
        if(!OperatingSystem.IsWindows())return false;
        FileSystemSecurity acl=Directory.Exists(path)?new DirectoryInfo(path).GetAccessControl():new FileInfo(path).GetAccessControl();
        var owner=acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        return owner is not null&&(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
    }
    internal static void RequireCommonMachineFileOwnerIfPresent(string path)
    {
        if(File.Exists(path)&&!HasCommonMachineOwner(path))throw new InvalidDataException("Existing machine store file requires a trusted common owner; migration is not automatic");
    }
    [SupportedOSPlatform("windows")]
    internal static void VerifyWindowsAcl(FileSystemSecurity acl,string? current,bool first,bool confidential)
    {
        bool Trusted(SecurityIdentifier sid)=>sid.Value==current||sid.IsWellKnown(WellKnownSidType.LocalSystemSid)||sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||!first&&sid.Value=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!Trusted(owner)||new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0).DiscretionaryAcl is null)throw new InvalidDataException("Untrusted storage ownership");
        var denied=FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership;
        if(first)denied|=FileSystemRights.Write;if(first&&confidential)denied|=FileSystemRights.ReadData;
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&(rule.FileSystemRights&denied)!=0&&!Trusted((SecurityIdentifier)rule.IdentityReference))throw new InvalidDataException("Untrusted access to storage/credential");
    }
    public static void VerifyFileIfPresent(string path,bool confidential=false){if(File.Exists(path))Verify(path,confidential);}
    public static void Verify(string path,bool confidential)=>VerifyAs(path,confidential,OperatingSystem.IsWindows()?WindowsIdentity.GetCurrent().User?.Value:null);
    internal static void VerifyAs(string path,bool confidential,string? identitySid)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\"))throw new InvalidDataException("Local absolute storage required");
        FileSystemInfo? item=Directory.Exists(path)?new DirectoryInfo(path):new FileInfo(path);bool first=true;
        string? current=identitySid;
        while(item is not null)
        {
            if(!item.Exists||(item.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Storage absent or redirected");
            if(OperatingSystem.IsWindows())
            {
                FileSystemSecurity acl=item is DirectoryInfo dir?dir.GetAccessControl():((FileInfo)item).GetAccessControl();
                VerifyWindowsAcl(acl,current,first,confidential);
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
