using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record DirectoryAuthentication(ulong Revision,string OrganizationId,bool Enabled,string Host,int Port,string Domain,string SearchBase)
{
    public static DirectoryAuthentication Empty(string org)=>new(0,org,false,"",0,"","");
    public static void Validate(DirectoryAuthentication value)
    {
        static bool Text(string? text,int max)=>text is not null&&text.Length<=max&&!text.Any(char.IsControl);
        if(!ProductConfiguration.Id(value.OrganizationId)||!Text(value.Host,253)||!Text(value.Domain,253)||!Text(value.SearchBase,1024)||value.Port is <0 or >65535)throw new InvalidDataException("Invalid directory configuration");
        if(value.Enabled&&(Uri.CheckHostName(value.Host)!=UriHostNameType.Dns||Uri.CheckHostName(value.Domain)!=UriHostNameType.Dns||value.Host.Contains(':')||value.Port==0||string.IsNullOrWhiteSpace(value.SearchBase)))throw new InvalidDataException("Explicit AD DNS host, LDAPS port, domain and search base required");
    }
}

// Configuration only; never joins a domain, creates accounts or stores passwords.
public sealed class DirectoryAuthenticationStore
{
    readonly string root;
    static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,WriteIndented=true};
    public DirectoryAuthenticationStore(string root){if(!Path.IsPathFullyQualified(root))throw new InvalidDataException();this.root=Path.GetFullPath(root);StorageSecurity.EnsurePrivateDirectory(this.root);}
    string PathFor(string org){if(!ProductConfiguration.Id(org))throw new InvalidDataException("Invalid organization");return Path.Combine(root,"directory-auth-"+org+".json");}
    public DirectoryAuthentication Read(string org)
    {
        string path=PathFor(org);if(!File.Exists(path))return DirectoryAuthentication.Empty(org);
        StorageSecurity.Verify(path,true);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        if(file.Length>8192)throw new InvalidDataException("Directory configuration too large");
        using var bytes=new MemoryStream();file.CopyTo(bytes);if(bytes.Length>8192)throw new InvalidDataException();
        using var doc=JsonDocument.Parse(bytes.ToArray());ConfigurationStore.Unique(doc.RootElement);
        var value=doc.Deserialize<DirectoryAuthentication>(Json)??throw new InvalidDataException();DirectoryAuthentication.Validate(value);
        if(value.OrganizationId!=org)throw new InvalidDataException("Directory scope mismatch");return value;
    }
    public DirectoryAuthentication Commit(DirectoryAuthentication next,ulong expected,string actor,string reason)
    {
        DirectoryAuthentication.Validate(next);
        if(next.Revision!=expected||string.IsNullOrWhiteSpace(actor)||actor.Length>256||string.IsNullOrWhiteSpace(reason)||reason.Length>1024||actor.Any(char.IsControl)||reason.Any(char.IsControl))throw new InvalidDataException("Explicit actor/reason/revision required");
        string path=PathFor(next.OrganizationId),lockPath=path+".lock";
        StorageSecurity.VerifyFileIfPresent(lockPath,true);
        using var gate=File.Exists(lockPath)?new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None):PrivateFile(lockPath);
        if(Read(next.OrganizationId).Revision!=expected)throw new InvalidOperationException("Directory revision conflict");
        next=next with{Revision=checked(expected+1)};
        string operation=Path.Combine(root,"directory-auth-"+next.OrganizationId+"-"+Guid.NewGuid().ToString("N"));
        Write(operation+".intent.json",new{actor,reason,at=DateTimeOffset.UtcNow,expected,configuration=next});
        string temp=operation+".pending";Write(temp,next);File.Move(temp,path,true);
        Write(operation+".applied.json",new{revision=next.Revision,at=DateTimeOffset.UtcNow});return next;
    }
    public static FileStream PrivateFile(string path)
    {
        if(OperatingSystem.IsWindows())
        {
            using var identity=WindowsIdentity.GetCurrent();var sid=identity.User??throw new InvalidDataException();
            var acl=new FileSecurity();acl.SetAccessRuleProtection(true,false);
            bool common=StorageSecurity.HasCommonMachineOwner(Path.GetDirectoryName(path)!);
            if(common)acl=StorageSecurity.CreateMachineCredentialSecurity();
            else {acl.SetOwner(sid);foreach(var trusted in new[]{sid,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})acl.AddAccessRule(new FileSystemAccessRule(trusted,FileSystemRights.FullControl,AccessControlType.Allow));}
            return new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,acl);
        }
        return new FileStream(path,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.ReadWrite,Share=FileShare.None,Options=FileOptions.WriteThrough,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
    }
    static void Write(string path,object value){using(var file=PrivateFile(path)){JsonSerializer.Serialize(file,value,Json);file.Flush(true);}StorageSecurity.Verify(path,true);}
}
