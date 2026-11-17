using System.Security.AccessControl;
using System.Net;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace Kermaria.Configuration;

public sealed record AdministratorAccess(string AdministratorId,string ManagementUrl,string Salt,string PasswordHash,int Iterations,
    [property: JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? ServerCertificateSha256=null,
    [property: JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string[]? AllowedRemoteNetworks=null)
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
                !ValidEndpoint(access.ManagementUrl,access.ServerCertificateSha256,access.AllowedRemoteNetworks)||
                Convert.FromBase64String(access.Salt).Length!=32||Convert.FromBase64String(access.PasswordHash).Length!=32)
                throw new InvalidDataException("Invalid administrator access file");
        }
        catch(Exception e) when(e is FormatException or ArgumentNullException){throw new InvalidDataException("Invalid administrator access file",e);}
        return access;
    }
    public static bool ValidEndpoint(string? url,string? pin,string[]? networks)
    {
        if(!Uri.TryCreate(url,UriKind.Absolute,out var uri)||uri.Port is <1 or >65535||
            !string.IsNullOrEmpty(uri.UserInfo)||!string.IsNullOrEmpty(uri.Query)||!string.IsNullOrEmpty(uri.Fragment)||
            uri.AbsolutePath!="/"||url!=uri.GetLeftPart(UriPartial.Authority))return false;
        if(networks is not null&&(networks.Length>128||networks.Any(x=>!TryNetwork(x,out _))))return false;
        if(uri.Scheme=="http")return uri.Host=="127.0.0.1"&&url==$"http://127.0.0.1:{uri.Port}"&&pin is null&&networks is null;
        return uri.Scheme=="https"&&uri.HostNameType==UriHostNameType.Dns&&pin is {Length:64}&&pin.All(Uri.IsHexDigit)&&
            (uri.IsLoopback||networks is {Length:>0});
    }
    public static bool TryNetwork(string? text,out IPNetwork network)
    {
        network=default;
        if(string.IsNullOrEmpty(text)||!IPNetwork.TryParse(text,out var parsed)||parsed.BaseAddress.IsIPv4MappedToIPv6||
            text!=parsed.ToString())return false;
        network=parsed;return true;
    }
    public static bool RemoteAllowed(IPAddress? address,string[]? networks)
    {
        if(address is null)return false;
        if(address.IsIPv4MappedToIPv6)address=address.MapToIPv4();
        return IPAddress.IsLoopback(address)||(networks?.Any(x=>TryNetwork(x,out var n)&&n.Contains(address))??false);
    }
    private static FileStream PrivateFile(string path,FileMode mode=FileMode.CreateNew)=>OperatingSystem.IsWindows()?
        new FileInfo(path).Create(mode,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity()):
        new FileStream(path,new FileStreamOptions{Mode=mode,Access=FileAccess.ReadWrite,Share=FileShare.None,Options=FileOptions.WriteThrough,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
    private static FileStream Lock(string dir)
    {
        string path=Path.Combine(dir,"administrator-access.lock");
        if(File.Exists(path)){StorageSecurity.Verify(path,true);RequireMachineAcl(path,false);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);return PrivateFile(path,FileMode.Open);}
        return PrivateFile(path);
    }
    public static void ConfigureManagement(string dir,string url,string pin,string expectedCurrentUrl,string reason,string[]? networks,string actor)
    {
        if(!Path.IsPathFullyQualified(dir)||!Directory.Exists(dir)||!ValidEndpoint(url,pin,networks)||
            string.IsNullOrWhiteSpace(expectedCurrentUrl)||string.IsNullOrWhiteSpace(reason)||reason.Length>1024||reason.Any(char.IsControl)||string.IsNullOrWhiteSpace(actor))
            throw new InvalidDataException("Valid management configuration, expected URL and audit reason required");
        StorageSecurity.EnsurePrivateDirectory(dir,machineOwned:true);RequireMachineAcl(dir,true);
        using var gate=Lock(dir);
        var current=Load(dir)??throw new InvalidOperationException("Existing administrator access required");
        if(!string.Equals(current.ManagementUrl,expectedCurrentUrl,StringComparison.Ordinal))throw new InvalidOperationException("Management URL changed; expected URL mismatch");
        var next=current with{ManagementUrl=url,ServerCertificateSha256=pin,AllowedRemoteNetworks=networks};
        string id=Guid.NewGuid().ToString("N"),path=Path.Combine(dir,"administrator-access.json"),temp=Path.Combine(dir,".administrator-access-"+id+".tmp"),backup=Path.Combine(dir,"administrator-access-backup-"+id+".json");
        void Audit(string phase)
        {
            string audit=Path.Combine(dir,"administrator-management-"+id+"-"+phase+".json");
            using var output=PrivateFile(audit);
            JsonSerializer.Serialize(output,new{phase,at=DateTimeOffset.UtcNow,actor,reason,previousUrl=current.ManagementUrl,url,serverCertificateSha256=pin,allowedRemoteNetworks=networks,backup=Path.GetFileName(backup)});output.Flush(true);
        }
        bool replaced=false;
        try
        {
            using(var output=PrivateFile(temp)){JsonSerializer.Serialize(output,next);output.Flush(true);}
            Audit("intent");
            File.Replace(temp,path,backup);replaced=true;
            StorageSecurity.Verify(path,true);RequireMachineAcl(path,false);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);
            StorageSecurity.Verify(backup,true);RequireMachineAcl(backup,false);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(backup);
            Audit("applied");
        }
        catch
        {
            if(replaced){File.Replace(backup,path,null);try{Audit("rolled-back");}catch{}}
            throw;
        }
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
    public static void Provision(string dir,string user,string password,int port,bool replaceExisting)
    {
        if(!Path.IsPathFullyQualified(dir)||!ProductConfiguration.Id(user)||password is null||password.Length is <12 or >128||port is <1 or >65535)
            throw new InvalidDataException("Valid administrator identity, password and management port required");
        StorageSecurity.EnsurePrivateDirectory(dir,machineOwned:true);
        RequireMachineAcl(dir,true);
        using var gate=Lock(dir);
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
