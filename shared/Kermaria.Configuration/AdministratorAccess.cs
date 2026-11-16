using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace Kermaria.Configuration;

public sealed record AdministratorAccess(string AdministratorId,string ManagementUrl,string Salt,string PasswordHash,int Iterations)
{
    private const int WorkFactor=600000;
    private static void RequireMachineAcl(string path,bool directory)
    {
        if(!OperatingSystem.IsWindows())return;
        FileSystemSecurity acl=directory?new DirectoryInfo(path).GetAccessControl():new FileInfo(path).GetAccessControl();
        static bool Trusted(SecurityIdentifier sid)=>sid.IsWellKnown(WellKnownSidType.LocalSystemSid)||sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        if(!acl.AreAccessRulesProtected||acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!Trusted(owner))throw new InvalidDataException("Machine credential ACL must be restricted to SYSTEM and administrators");
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
            if(rule.AccessControlType==AccessControlType.Allow&&!Trusted((SecurityIdentifier)rule.IdentityReference))throw new InvalidDataException("Machine credential ACL must be restricted to SYSTEM and administrators");
    }
    public static AdministratorAccess? Load(string dir)
    {
        if(!Path.IsPathFullyQualified(dir))throw new InvalidDataException("Absolute data directory required");
        string path=Path.Combine(dir,"administrator-access.json");
        if(!File.Exists(path))return null;
        StorageSecurity.EnsurePrivateDirectory(dir,machineOwned:true);
        RequireMachineAcl(dir,true);
        StorageSecurity.Verify(path,true);
        RequireMachineAcl(path,false);
        StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is < 2 or > 4096)throw new InvalidDataException("Invalid administrator access file");
        byte[] contents=new byte[(int)file.Length];file.ReadExactly(contents);
        if(file.ReadByte()!=-1)throw new InvalidDataException("Invalid administrator access file");
        var access=JsonSerializer.Deserialize<AdministratorAccess>(contents)??throw new InvalidDataException("Invalid administrator access file");
        try
        {
            if(!ProductConfiguration.Id(access.AdministratorId)||access.Iterations!=WorkFactor||
                !Uri.TryCreate(access.ManagementUrl,UriKind.Absolute,out var uri)||uri.Scheme!="http"||uri.Host!="127.0.0.1"||uri.Port is <1 or >65535||access.ManagementUrl!=$"http://127.0.0.1:{uri.Port}"||
                Convert.FromBase64String(access.Salt).Length!=32||Convert.FromBase64String(access.PasswordHash).Length!=32)
                throw new InvalidDataException("Invalid administrator access file");
        }
        catch(Exception e) when(e is FormatException or ArgumentNullException){throw new InvalidDataException("Invalid administrator access file",e);}
        return access;
    }
    public static void Provision(string dir,string user,string password,int port,bool replaceExisting)
    {
        if(!Path.IsPathFullyQualified(dir)||!ProductConfiguration.Id(user)||password is null||password.Length is <12 or >128||port is <1 or >65535)
            throw new InvalidDataException("Valid administrator identity, password and management port required");
        StorageSecurity.EnsurePrivateDirectory(dir,machineOwned:true);
        RequireMachineAcl(dir,true);
        string path=Path.Combine(dir,"administrator-access.json");
        if(!replaceExisting&&(File.Exists(path)||File.Exists(Path.Combine(dir,"administrator.token"))||File.Exists(Path.Combine(dir,"administrator.json"))))
            throw new InvalidOperationException("Existing administrator access requires explicit replacement confirmation");
        if(File.Exists(path)){StorageSecurity.Verify(path,true);RequireMachineAcl(path,false);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);}
        byte[] salt=RandomNumberGenerator.GetBytes(32);
        byte[] hash=Rfc2898DeriveBytes.Pbkdf2(password,salt,WorkFactor,HashAlgorithmName.SHA256,32);
        string temporary=Path.Combine(dir,".administrator-access-"+Guid.NewGuid().ToString("N")+".tmp");
        try
        {
            var access=new AdministratorAccess(user,$"http://127.0.0.1:{port}",Convert.ToBase64String(salt),Convert.ToBase64String(hash),WorkFactor);
            using(var file=OperatingSystem.IsWindows()?new FileInfo(temporary).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity()):new FileStream(temporary,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite}))
            {JsonSerializer.Serialize(file,access);file.Flush(true);}
            File.Move(temporary,path,replaceExisting);
        }
        finally{CryptographicOperations.ZeroMemory(hash);if(File.Exists(temporary))File.Delete(temporary);}
    }
}
