using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

// The commercial service is owned only when its protected operation record,
// configuration hashes and exact SCM identity all still agree.
public static partial class EngineProvisionApi
{
    private const string ServiceName="KermariaVpnServerEngine";
    private static readonly SemaphoreSlim Gate=new(1,1);
    private sealed record Input(string? EngineConfigPath,string? Reason,bool StartImmediately=false,string? OrganizationId=null,
        bool AcceptAutomaticRenewalRestart=false, bool RecoverAfterExpiry=false);
    private sealed record Owned(string OperationId,string Command,string HostConfigSha256,string EngineConfigSha256,string? TokenSha256,string? PipeConfigSha256);
    private sealed record Payload(string Host,string Engine,string Manifest,string Signer,string HostHash,string EngineHash,string ManifestHash,
        string Management,string ManagementHash);
    private sealed class Refusal(string code):Exception(code);
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern IntPtr OpenSCManager(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern IntPtr CreateService(IntPtr manager,string name,string display,uint access,uint type,uint start,uint error,string binary,string? group,IntPtr tag,string? dependencies,string? account,string? password);
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern IntPtr OpenService(IntPtr manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]private static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll",SetLastError=true)]private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern bool QueryServiceConfig(IntPtr service,IntPtr buffer,uint size,out uint needed);
    [StructLayout(LayoutKind.Sequential)]private struct ServiceConfig{public uint Type,Start,Error;public IntPtr Binary,Group;public uint Tag;public IntPtr Dependencies,Account,Display;}
    private static string Hash(byte[] b)=>Convert.ToHexString(SHA256.HashData(b));
    private static bool Equal(string a,string b)=>string.Equals(a,b,StringComparison.OrdinalIgnoreCase);
    private static bool Local(string? p)=>p is {Length:>3}&&Path.IsPathFullyQualified(p)&&!p.StartsWith(@"\\")&&p.AsSpan(2).IndexOf(':')<0&&Equal(Path.GetFullPath(p),p);
    private static string Dir(string root)=>Path.Combine(root,"engine-provision");
    private static string EngineConfig(string root)=>Path.Combine(Dir(root),"engine.json");
    private static string HostConfig(string root)=>Path.Combine(Dir(root),"host.json");
    private static string Marker(string root)=>Path.Combine(Dir(root),"ownership.json");
    private static string Token(string root)=>Path.Combine(root,"engine-authentication.token");
    private static string PipeConfig(string root)=>Path.Combine(root,"engine-authentication-pipe.json");
    internal static bool HasEngineProvisioning(string root) =>
        Directory.Exists(Dir(root)) || File.Exists(Token(root)) || File.Exists(PipeConfig(root)) ||
        Directory.EnumerateDirectories(root, "engine-preparation-*").Any() || Exists();
    private static string PipeSuffix(string fullName)
    {
        const string prefix=@"\\.\pipe\";
        if(!fullName.StartsWith(prefix,StringComparison.Ordinal))throw new Refusal("invalid_broker_pipe");
        string suffix=fullName[prefix.Length..];
        if(suffix.Length is <1 or >120||suffix.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not ('-' or '_' or '.')))throw new Refusal("invalid_broker_pipe");
        return suffix;
    }
    private static byte[] Read(string path,int max,bool secret)
    {
        if(!Local(path))throw new Refusal("invalid_path");
        StorageSecurity.Verify(path,secret);
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(f.Length is <1 || f.Length>max)throw new Refusal("invalid_file_size");
        var bytes=new byte[(int)f.Length];f.ReadExactly(bytes);return bytes;
    }
    private static void Write(string path,byte[] bytes)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        StorageSecurity.Verify(Path.GetDirectoryName(path)!,false);
        bool created=false;
        try{
            using var f=new FileInfo(path).Create(FileMode.CreateNew,System.Security.AccessControl.FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity());
            created=true;f.Write(bytes);f.Flush(true);
        }catch{if(created){try{File.Delete(path);}catch(IOException){}catch(UnauthorizedAccessException){}}throw;}
    }
    private static string Command(string host,string config)=>"\""+host+"\" --service --config \""+config+"\"";
    private static void Audit(string root,string op,string phase,string actor,string reason)
    {
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||actor.Any(char.IsControl))throw new Refusal("invalid_actor");
        Write(Path.Combine(root,"engine-provision-"+op+"-"+phase+".json"),JsonSerializer.SerializeToUtf8Bytes(new{operationId=op,phase,actor,reason,at=DateTimeOffset.UtcNow}));
    }
    internal static void AuditConfigurationAuthority(string root,Guid op,string phase,string actor,string reason)=>
        Audit(root,op.ToString("N"),"configuration-ha-"+phase,actor,reason);
    internal static void AuditHaCoordination(string root, Guid id, string phase, object record)
    {
        if (phase is not ("observed" or "prepared" or "outcome")) throw new ArgumentException("Invalid coordination audit phase.", nameof(phase));
        string path = Path.Combine(root, $"configuration-ha-coordination-{id:N}-{phase}.json");
        WriteAuditRecord(path, record);
    }

    internal static void AuditExternalExclusion(string root, Guid id, string phase, object record)
    {
        if (phase is not ("prepared" or "verified" or "outcome"))
            throw new ArgumentException("Invalid external exclusion audit phase.", nameof(phase));
        WriteAuditRecord(Path.Combine(root, $"configuration-ha-external-{id:N}-{phase}.json"),
            new { operationId = id, phase, at = DateTimeOffset.UtcNow, record });
    }

    private static void WriteAuditRecord(string path, object record)
    {
        string pending = path + $".{Guid.NewGuid():N}.pending";
        try
        {
            Write(pending, JsonSerializer.SerializeToUtf8Bytes(record, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            File.Move(pending, path);
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
    }
    private static string Reason(Input input)
    {
        if(string.IsNullOrWhiteSpace(input.Reason)||input.Reason.Length>1024||input.Reason.Any(char.IsControl))throw new Refusal("reason_required");
        return input.Reason;
    }
    private static async Task<Input> InputFrom(HttpContext c)
    {
        if(!c.Request.HasJsonContentType()||c.Request.ContentLength is null or <1 or >8192)throw new Refusal("invalid_request");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(c.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(5));
        using var ms=new MemoryStream();byte[] buffer=new byte[1024];int n;
        while((n=await c.Request.Body.ReadAsync(buffer,deadline.Token))!=0){if(ms.Length+n>8192)throw new Refusal("invalid_request");ms.Write(buffer,0,n);}
        using var doc=JsonDocument.Parse(ms.ToArray());ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<Input>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow})??throw new Refusal("invalid_request");
    }
    private static bool ExplicitUnicast(IPAddress address) =>
        !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any) && !address.IsIPv6Multicast &&
        (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || address.GetAddressBytes()[0] is not (>= 224 and <= 239));
    internal static bool UsesDirectoryBroker(string? authentication) => authentication is "directory_broker" or "mixed";

    private static byte[] EngineSource(string path,string root)
    {
        byte[] bytes=Read(path,65536,true);using var doc=JsonDocument.Parse(bytes);ConfigurationStore.Unique(doc.RootElement);
        var r=doc.RootElement;
        string[] required={"mode","bind_ip","port","allowed_peers","server_certificate_der","server_certificate_sha256","policy_document","policy_signature","policy_public_key","policy_organization","production_authority","policy_state","policy_journal_key","listeners_file","identity_directory","administration","authentication"};
        if(r.ValueKind!=JsonValueKind.Object||required.Any(n=>!r.TryGetProperty(n,out _))||
           r.EnumerateObject().Any(p=>!required.Contains(p.Name,StringComparer.Ordinal)&&p.Name is not
              ("client_pki" or "optional_directory_client_certificate" or "proxy_protocol_v2" or "ingress_probe_key_file" or "certificate_bind_ip" or "certificate_port" or "startup_checkpoint_custodian"))||
           r.GetProperty("mode").GetString()!="COMMERCIAL")throw new Refusal("invalid_commercial_schema");
        if(!IPAddress.TryParse(r.GetProperty("bind_ip").GetString(),out var bindAddress)||!r.GetProperty("port").TryGetInt32(out int port)||port is <1 or >65535 ||
           r.GetProperty("allowed_peers").ValueKind!=JsonValueKind.Array||r.GetProperty("allowed_peers").GetArrayLength()>32||
           r.GetProperty("allowed_peers").EnumerateArray().Any(x=>x.ValueKind!=JsonValueKind.String||!IPAddress.TryParse(x.GetString(),out _)))throw new Refusal("invalid_listener");
        if (r.TryGetProperty("proxy_protocol_v2", out var proxyProtocol))
        {
            if (proxyProtocol.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new Refusal("invalid_proxy_listener");
            if (proxyProtocol.GetBoolean())
            {
                var peers = r.GetProperty("allowed_peers").EnumerateArray().Select(peer => IPAddress.Parse(peer.GetString()!)).ToArray();
                if (peers.Length == 0 || peers.Distinct().Count() != peers.Length || !ExplicitUnicast(bindAddress) ||
                    peers.Any(peer => peer.AddressFamily != bindAddress.AddressFamily || !ExplicitUnicast(peer)))
                    throw new Refusal("invalid_proxy_listener");
            }
        }
        string org=r.GetProperty("policy_organization").GetString()??"";
        if(org.Length is <1 or >128||org.Any(x=>!char.IsAsciiLetterOrDigit(x)&&x is not ('-' or '_' or '.')))throw new Refusal("invalid_policy_organization");
        string FileField(JsonElement element,string name,bool secret)
        {
            string p=element.GetProperty(name).GetString()??"";
            if(!Local(p))throw new Refusal("invalid_material_path");
            StorageSecurity.Verify(p,secret);
            if(!File.Exists(p))throw new Refusal("material_unavailable");
            return p;
        }
        string cert=FileField(r,"server_certificate_der",false);
        string certHash=r.GetProperty("server_certificate_sha256").GetString()??"";
        if(certHash.Length!=64||!certHash.All(Uri.IsHexDigit)||!Equal(Hash(Read(cert,1048576,false)),certHash))throw new Refusal("server_certificate_mismatch");
        if(r.TryGetProperty("client_pki",out var clientPki)&&clientPki.ValueKind!=JsonValueKind.Null){
            if(clientPki.ValueKind!=JsonValueKind.Object||clientPki.EnumerateObject().Count()!=2||
               !clientPki.TryGetProperty("ca_der",out _)||!clientPki.TryGetProperty("base_crl_der",out _))throw new Refusal("invalid_client_pki");
            string ca=FileField(clientPki,"ca_der",false),crl=FileField(clientPki,"base_crl_der",false);
            using var authorityCertificate=X509CertificateLoader.LoadCertificate(Read(ca,1048576,false));
            _=CertificateRevocationListBuilder.Load(Read(crl,1048576,false),out _);
        }
        foreach(string name in new[]{"policy_document","policy_signature","policy_public_key","listeners_file"})_=FileField(r,name,false);
        foreach(string name in new[]{"policy_state","policy_journal_key"})_=FileField(r,name,true);
        if(r.GetProperty("identity_directory").ValueKind!=JsonValueKind.Null)_=FileField(r,"identity_directory",true);
        var authority=r.GetProperty("production_authority");
        if(authority.ValueKind!=JsonValueKind.Object||
            new[]{"history","trust_anchor","checkpoint","trust_anchor_sha256","profile_sha256"}.Any(field=>!authority.TryGetProperty(field,out _))||
            authority.EnumerateObject().Any(field=>field.Name is not
            ("history" or "trust_anchor" or "checkpoint" or "trust_anchor_sha256" or "profile_sha256" or "publication_directory")))
            throw new Refusal("invalid_authority");
        if(authority.TryGetProperty("publication_directory",out var publicationDirectory))
        {
            string directory=publicationDirectory.ValueKind==JsonValueKind.String?publicationDirectory.GetString()??"":"";
            if(!Local(directory)||!Directory.Exists(directory))throw new Refusal("invalid_publication_directory");
            StorageSecurity.Verify(directory,false);
            string fullDirectory=Path.GetFullPath(directory);
            string prefix=Path.EndsInDirectorySeparator(fullDirectory)?fullDirectory:fullDirectory+Path.DirectorySeparatorChar;
            string anchor=Path.GetFullPath(FileField(authority,"trust_anchor",false));
            string checkpoint=Path.GetFullPath(FileField(authority,"checkpoint",false));
            if(anchor.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)||
                checkpoint.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)||
                string.Equals(Path.GetDirectoryName(anchor),Path.GetDirectoryName(checkpoint),StringComparison.OrdinalIgnoreCase))
                throw new Refusal("independent_checkpoint_storage_required");
        }
        foreach(string name in new[]{"history","trust_anchor","checkpoint"})_=FileField(authority,name,false);
        foreach(string name in new[]{"trust_anchor_sha256","profile_sha256"}){string hash=authority.GetProperty(name).GetString()??"";if(hash.Length!=64||!hash.All(Uri.IsHexDigit))throw new Refusal("invalid_authority");}
        if(!Equal(Hash(Read(authority.GetProperty("trust_anchor").GetString()??"",65536,false)),authority.GetProperty("trust_anchor_sha256").GetString()??""))throw new Refusal("authority_anchor_mismatch");
        if(r.TryGetProperty("startup_checkpoint_custodian",out var startupCustodian))
        {
            string[] expected={"host","port","server_certificate_sha256","server_ca_der","server_crl_der","client_certificate_der","client_certificate_sha256"};
            if(!authority.TryGetProperty("publication_directory",out _)||startupCustodian.ValueKind!=JsonValueKind.Object||
                startupCustodian.EnumerateObject().Count()!=expected.Length||
                expected.Any(field=>!startupCustodian.TryGetProperty(field,out _)))
                throw new Refusal("invalid_startup_checkpoint_custodian");
            string host=startupCustodian.GetProperty("host").GetString()??"";
            string serverPin=startupCustodian.GetProperty("server_certificate_sha256").GetString()??"";
            string clientPin=startupCustodian.GetProperty("client_certificate_sha256").GetString()??"";
            if(host.Length is <1 or >253||host.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not('.' or '-' or ':'))||
                Uri.CheckHostName(host)==UriHostNameType.Unknown||
                !startupCustodian.GetProperty("port").TryGetInt32(out int checkpointPort)||checkpointPort is <1 or >65535||
                serverPin.Length!=64||clientPin.Length!=64||!serverPin.All(Uri.IsHexDigit)||!clientPin.All(Uri.IsHexDigit)||
                Equal(serverPin,clientPin))
                throw new Refusal("invalid_startup_checkpoint_custodian");
            foreach(string name in new[]{"server_ca_der","server_crl_der","client_certificate_der"})_=FileField(startupCustodian,name,false);
        }
        var admin=r.GetProperty("administration");
        if(admin.ValueKind!=JsonValueKind.Object||admin.EnumerateObject().Count()!=4||!admin.GetProperty("port").TryGetInt32(out int adminPort)||adminPort is <1 or >65535||adminPort==port)throw new Refusal("invalid_administration");
        foreach(string name in new[]{"read_token_file","control_token_file","journal_file"})_=FileField(admin,name,true);
        if (r.TryGetProperty("ingress_probe_key_file", out var probeKey) && probeKey.ValueKind != JsonValueKind.Null)
        {
            if (!ExplicitUnicast(bindAddress) || probeKey.ValueKind != JsonValueKind.String)
                throw new Refusal("invalid_ingress_observation");
            _ = FileField(r, "ingress_probe_key_file", true);
        }
        var a=r.GetProperty("authentication");if(a.ValueKind!=JsonValueKind.Object)throw new Refusal("invalid_authentication");
        string kind=a.GetProperty("type").GetString()??"";
        if(r.TryGetProperty("optional_directory_client_certificate",out var optionalCertificate)&&
            (optionalCertificate.ValueKind is not(JsonValueKind.True or JsonValueKind.False) ||
             optionalCertificate.GetBoolean()&&(!UsesDirectoryBroker(kind)||clientPki.ValueKind!=JsonValueKind.Object)))
            throw new Refusal("optional_directory_client_certificate_invalid");
        bool hasCertificatePort=r.TryGetProperty("certificate_port",out var certificatePort);
        bool hasCertificateBind=r.TryGetProperty("certificate_bind_ip",out var certificateBind);
        if(kind=="mixed")
        {
            if(!r.TryGetProperty("client_pki",out var pki)||pki.ValueKind!=JsonValueKind.Object)
                throw new Refusal("client_pki_required_for_certificate_authentication");
            if(!hasCertificatePort || !certificatePort.TryGetInt32(out int separatePort) ||
                separatePort is <1 or >65535 || separatePort==port || separatePort==adminPort ||
                hasCertificateBind && (certificateBind.ValueKind!=JsonValueKind.String ||
                    !IPAddress.TryParse(certificateBind.GetString(),out var separateAddress) || separateAddress.IsIPv6Multicast ||
                    separateAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        separateAddress.GetAddressBytes()[0] is >= 224 and <= 239))
                throw new Refusal("invalid_certificate_listener");
        }
        else if(hasCertificatePort || hasCertificateBind) throw new Refusal("invalid_certificate_listener");
        if(kind=="certificate"){
            if(a.EnumerateObject().Count()!=1||!r.TryGetProperty("client_pki",out var pki)||pki.ValueKind!=JsonValueKind.Object)throw new Refusal("client_pki_required_for_certificate_authentication");
        }else if(UsesDirectoryBroker(kind)){
            if(a.EnumerateObject().Count()!=5||!Equal(a.GetProperty("token_file").GetString()??"",Token(root)))throw new Refusal("invalid_broker");
            string pipe=a.GetProperty("pipe_name").GetString()??"";
            string executable=a.GetProperty("broker_executable").GetString()??"";
            string digest=a.GetProperty("broker_executable_sha256").GetString()??"";
            _=PipeSuffix(pipe);
            if(!Equal(executable,Environment.ProcessPath??"")||digest.Length!=64||!digest.All(Uri.IsHexDigit)||!Equal(Hash(Read(executable,268435456,false)),digest))throw new Refusal("invalid_broker");
        }else throw new Refusal("unsupported_authentication");
        return bytes;
    }
    private static Payload VerifyPayload()
    {
        string process=Environment.ProcessPath??throw new Refusal("management_executable_unavailable");
        string release=Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))??throw new Refusal("release_unavailable");
        string host=Path.Combine(release,"host","Kermaria.ServerProduction.Host.exe"),engine=Path.Combine(release,"engine","kvp-server-production.exe"),manifest=Path.Combine(release,"manifest.json");
        byte[] m=Read(manifest,67108864,false),s=Read(Path.Combine(release,"manifest.p7s"),1048576,false);
#pragma warning disable SYSLIB0057
        using var signerCert=X509Certificate.CreateFromSignedFile(process);
#pragma warning restore SYSLIB0057
        string signer=signerCert.GetCertHashString(HashAlgorithmName.SHA256);
        var cms=new SignedCms(new ContentInfo(m),true);cms.Decode(s);cms.CheckSignature(true);
        if(cms.SignerInfos.Count!=1||cms.SignerInfos[0].Certificate is not X509Certificate2 cert||!Equal(cert.GetCertHashString(HashAlgorithmName.SHA256),signer))throw new Refusal("manifest_signer_invalid");
        using(var chain=new X509Chain()){chain.ChainPolicy.RevocationMode=X509RevocationMode.Online;chain.ChainPolicy.RevocationFlag=X509RevocationFlag.ExcludeRoot;chain.ChainPolicy.UrlRetrievalTimeout=TimeSpan.FromSeconds(5);chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));if(!chain.Build(cert))throw new Refusal("manifest_chain_invalid");}
        using var document=JsonDocument.Parse(m);var doc=document.RootElement;ConfigurationStore.Unique(doc);
        if(doc.GetProperty("schema").GetString()!="kermaria-server-production-candidate-v1"||doc.GetProperty("scope").GetString()!="PRODUCTION_TARGET_CANDIDATE")throw new Refusal("manifest_invalid");
        string Verify(string path,string relative)
        {
            StorageSecurity.Verify(path,false);
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            UpdatePackageAuthenticode.Verify(path,file,signer);file.Position=0;string hash=Convert.ToHexString(SHA256.HashData(file));
            var entries=doc.GetProperty("files").EnumerateArray().Where(x=>x.GetProperty("path").GetString()==relative).ToArray();
            if(entries.Length!=1||!Equal(entries[0].GetProperty("sha256").GetString()??"",hash))throw new Refusal("manifest_binding_invalid");
            return hash;
        }
        string managementHash=Verify(process,"api/Kermaria.ControlApi.exe");
        string hh=Verify(host,"host/Kermaria.ServerProduction.Host.exe"),eh=Verify(engine,"engine/kvp-server-production.exe");
        return new(host,engine,manifest,signer,hh,eh,Hash(m),process,managementHash);
    }
    private static IntPtr Manager(){var m=OpenSCManager(null,null,0x0001|0x0002);if(m==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());return m;}
    private static bool Exists(string name=ServiceName)
    {
        IntPtr m=Manager();try{var s=OpenService(m,name,0x0001);if(s!=IntPtr.Zero){CloseServiceHandle(s);return true;}int e=Marshal.GetLastWin32Error();if(e==1060)return false;throw new Win32Exception(e);}finally{CloseServiceHandle(m);}
    }
    private static void Create(string command,string name=ServiceName,string display="Kermaria VPN Server Engine")
    {
        IntPtr m=Manager();try{var s=CreateService(m,name,display,0x0001|0x0004|0x0010|0x0020|0x10000,0x10,3,1,command,null,IntPtr.Zero,null,"LocalSystem",null);if(s==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());CloseServiceHandle(s);}finally{CloseServiceHandle(m);}
    }
    private static void AssertService(string expected,string name=ServiceName,bool exact=false)
    {
        IntPtr m=Manager(),s=IntPtr.Zero;try{s=OpenService(m,name,0x0001);if(s==IntPtr.Zero)throw new Refusal("owned_service_missing");
            QueryServiceConfig(s,IntPtr.Zero,0,out uint size);if(size<Marshal.SizeOf<ServiceConfig>()||size>65536)throw new Refusal("service_identity_changed");
            IntPtr p=Marshal.AllocHGlobal((int)size);try{if(!QueryServiceConfig(s,p,size,out _))throw new Win32Exception(Marshal.GetLastWin32Error());var c=Marshal.PtrToStructure<ServiceConfig>(p);
                string actual=Marshal.PtrToStringUni(c.Binary)??"";
                if(c.Type!=0x10||c.Start!=3||!Equal(Marshal.PtrToStringUni(c.Account)??"","LocalSystem")||
                   !string.Equals(actual,expected,exact?StringComparison.Ordinal:StringComparison.OrdinalIgnoreCase))throw new Refusal("service_identity_changed");
            }finally{Marshal.FreeHGlobal(p);}
        }finally{if(s!=IntPtr.Zero)CloseServiceHandle(s);CloseServiceHandle(m);}
    }
    private static void Delete(string expected,string name=ServiceName,bool exact=false)
    {
        AssertService(expected,name,exact);IntPtr m=Manager(),s=IntPtr.Zero;try{s=OpenService(m,name,0x10000);if(s==IntPtr.Zero||!DeleteService(s))throw new Win32Exception(Marshal.GetLastWin32Error());}finally{if(s!=IntPtr.Zero)CloseServiceHandle(s);CloseServiceHandle(m);}
    }
    private static Owned ServiceIdentityForStop(string root)
    {
        var o=JsonSerializer.Deserialize<Owned>(Read(Marker(root),8192,true))??throw new Refusal("ownership_missing");
        var payload=VerifyPayload();
        if(!Equal(o.Command,Command(payload.Host,HostConfig(root))))throw new Refusal("service_identity_changed");
        AssertService(o.Command);return o;
    }
    private static Owned Owner(string root)
    {
        var o=JsonSerializer.Deserialize<Owned>(Read(Marker(root),8192,true))??throw new Refusal("ownership_missing");
        if(o.OperationId.Length!=32||!o.OperationId.All(Uri.IsHexDigit)||!Equal(Hash(Read(HostConfig(root),16384,true)),o.HostConfigSha256)||!Equal(Hash(Read(EngineConfig(root),65536,true)),o.EngineConfigSha256)||o.TokenSha256 is not null&&!Equal(Hash(Read(Token(root),256,true)),o.TokenSha256)||o.PipeConfigSha256 is not null&&!Equal(Hash(Read(PipeConfig(root),8192,true)),o.PipeConfigSha256))throw new Refusal("owned_files_changed");
        using(var config=JsonDocument.Parse(Read(EngineConfig(root),65536,true))){
            bool directory=UsesDirectoryBroker(config.RootElement.GetProperty("authentication").GetProperty("type").GetString());
            if(directory&&(o.TokenSha256 is null||o.PipeConfigSha256 is null)||!directory&&(o.TokenSha256 is not null||o.PipeConfigSha256 is not null))throw new Refusal("ownership_authentication_mismatch");
        }
        AssertService(o.Command);return o;
    }
    internal static void VerifyOwnedInstallation(string root)
    {
        try{
            var owner=Owner(root);var payload=VerifyPayload();
            if(!Equal(owner.Command,Command(payload.Host,HostConfig(root))))throw new Refusal("service_identity_changed");
        }catch(Refusal e){throw new InvalidDataException("Commercial installation unavailable",e);}
    }
    private static Task Check(Payload payload,string config, bool allowExpiredListeners = false) =>
        CheckEngineConfiguration(payload, config, allowExpiredListeners ? "--check-listener-config" : "--check-config");

    // Only stable, explicitly recognized classes leave this boundary. Paths,
    // tokens and arbitrary child output are never returned or logged.
    internal static string ClassifyEngineCheckDiagnostic(ReadOnlySpan<byte> output, bool truncated)
    {
        if (truncated || output.IsEmpty) return "engine_config_rejected";
        while (!output.IsEmpty && (output[^1] == (byte)'\r' || output[^1] == (byte)'\n')) output = output[..^1];
        ReadOnlySpan<byte> prefix = "Kermaria VPN startup refused: "u8;
        if (!output.StartsWith(prefix)) return "engine_config_rejected";
        var message = output[prefix.Length..];
        if (message.Contains((byte)'\r') || message.Contains((byte)'\n')) return "engine_config_rejected";
        if (message.EndsWith(" (os error 32)"u8) || message.EndsWith(" (os error 33)"u8)) return "engine_check_sharing_violation";
        if (message.EndsWith(" (os error 5)"u8)) return "engine_check_access_denied";
        if (message.SequenceEqual("expired or future document; ordinary renewal requires a current base"u8)) return "engine_check_policy_time_invalid";
        if (message.SequenceEqual("checkpoint, revision or chain replay/equivocation"u8)) return "engine_check_policy_chain_invalid";
        if (message.SequenceEqual("production signature invalid"u8)) return "engine_check_policy_signature_invalid";
        return "engine_config_rejected";
    }

    internal static async Task<string> CaptureEngineCheckDiagnostic(Stream stream)
    {
        byte[] chunk = new byte[4096], captured = new byte[8192];
        int count = 0; bool truncated = false;
        try
        {
            int read;
            while ((read = await stream.ReadAsync(chunk)) != 0)
            {
                int copy = Math.Min(read, captured.Length - count);
                chunk.AsSpan(0, copy).CopyTo(captured.AsSpan(count)); count += copy;
                if (copy != read) truncated = true;
            }
            return ClassifyEngineCheckDiagnostic(captured.AsSpan(0, count), truncated);
        }
        finally { CryptographicOperations.ZeroMemory(chunk); CryptographicOperations.ZeroMemory(captured); }
    }

    private static async Task CheckEngineConfiguration(Payload payload, string config, string command)
    {
        var p=new ProcessStartInfo(payload.Engine){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Path.GetDirectoryName(config)!};
        foreach(string key in p.Environment.Keys.Where(k=>k.StartsWith("KVPN_",StringComparison.OrdinalIgnoreCase)).ToArray())p.Environment.Remove(key);
        p.ArgumentList.Add(command);p.ArgumentList.Add(config);using var child=Process.Start(p)??throw new Refusal("engine_check_unavailable");
        static async Task Drain(Stream stream){byte[] buffer=new byte[4096];while(await stream.ReadAsync(buffer)!=0){}}
        var stdout=Drain(child.StandardOutput.BaseStream);var stderr=CaptureEngineCheckDiagnostic(child.StandardError.BaseStream);
        try{await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));await Task.WhenAll(stdout,stderr).WaitAsync(TimeSpan.FromSeconds(2));}
        catch{try{child.Kill(true);}catch{}throw new Refusal("engine_check_timeout");}
        if(child.ExitCode!=0)throw new Refusal(await stderr);
    }
    private static async Task Wait(ServiceController service,ServiceControllerStatus status)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var end=DateTime.UtcNow.AddSeconds(30);do{service.Refresh();if(service.Status==status)return;await Task.Delay(250);}while(DateTime.UtcNow<end);throw new Refusal("service_transition_timeout");
    }
    private sealed record EngineObservationScope(string Organization, int Port, string ControlTokenFile, string ReadTokenFile, IPEndPoint[] Listeners, ulong ListenerRevision, IReadOnlySet<int> WssPorts);

    private static EngineObservationScope ReadEngineObservationScope(string root)
    {
        using var engine = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
        return ReadEngineObservationScope(engine.RootElement);
    }

    internal static int? ReadReservedStatusPort(string root)
    {
        string path = Path.GetFullPath(EngineConfig(root));
        if (!Local(path)) throw new InvalidDataException("Local engine configuration required.");
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        using var engine = JsonDocument.Parse(Read(path, 65536, true));
        ConfigurationStore.Unique(engine.RootElement);
        var administration = engine.RootElement.GetProperty("administration");
        ConfigurationStore.Unique(administration);
        int port = administration.GetProperty("port").GetInt32();
        return port is > 0 and <= 65535 ? port : throw new InvalidDataException("Invalid engine status port.");
    }

    private static EngineObservationScope ReadEngineObservationScope(JsonElement config)
    {
        var admin = config.GetProperty("administration");
        var listeners = ReadCommercialListenerConfiguration(config);
        return new(config.GetProperty("policy_organization").GetString()!, admin.GetProperty("port").GetInt32(),
            admin.GetProperty("control_token_file").GetString()!, admin.GetProperty("read_token_file").GetString()!,
            listeners.Listeners.Select(listener => new IPEndPoint(IPAddress.Parse(listener.Bind), listener.Port)).ToArray(), listeners.Revision,
            listeners.Listeners.Where(x => x.Type == "wss_data").Select(x => x.Port).ToHashSet());
    }

    internal static async Task<CommercialSessionsApi.ExpiredEngineStatus?> ObserveInstalledPolicyExpiry(
        string root, string organization, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var service = new ServiceController(ServiceName);
            if (service.Status != ServiceControllerStatus.Running) return null;
            var installed = ReadOwnedEngineConfiguration(root);
            using var document = JsonDocument.Parse(installed.Engine);
            var profile = document.RootElement;
            if (profile.GetProperty("policy_organization").GetString() != organization) return null;
            var admin = profile.GetProperty("administration");
            return await CommercialSessionsApi.ReadExpiredStatus(organization, admin.GetProperty("port").GetInt32(),
                admin.GetProperty("read_token_file").GetString()!, stop);
        }
        catch (Exception error) when (Known(error)) { return null; }
    }

    private static async Task<bool> VerifyRunningEngine(string root, string actor, string reason, string? expectedPolicySha256)
    {
        try
        {
            _ = Owner(root);
            var scope = ReadEngineObservationScope(root);
            if (expectedPolicySha256 is null)
                return await CommercialSessionsApi.ProbeAndSaveConnection(root, scope.Organization, scope.Port, scope.ControlTokenFile,
                    actor, reason, CancellationToken.None);

            using var observation = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            while (!observation.IsCancellationRequested)
            {
                var policy = await CommercialSessionsApi.ReadBoundLocalPolicy(scope.Organization, scope.Port, scope.ControlTokenFile, observation.Token);
                if (policy?.PolicySha256 == expectedPolicySha256 && ulong.TryParse(policy.PolicyRevision, out ulong revision) &&
                    await CommercialSessionsApi.ObserveBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile, scope.Listeners, scope.WssPorts, observation.Token) &&
                    await CommercialSessionsApi.ProbeAndSaveConnection(root, scope.Organization, scope.Port, scope.ControlTokenFile,
                        actor, reason, observation.Token, revision, expectedPolicySha256)) return true;
                await Task.Delay(250, observation.Token);
            }
        }
        catch (Exception failure) when (Known(failure)) { }
        return false;
    }
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static async Task<(bool EngineVerified, bool PackageRefreshed)> StartOwnedEngine(string root, Owned owner,
        ServiceController service, string id, string actor, string reason, string? expectedPolicySha256 = null)
    {
        RequireConfirmedLocalRightsStart(root,owner);
        if(service.Status!=ServiceControllerStatus.Stopped)throw new Refusal("service_not_stopped");
        bool packageRefreshed=await RefreshInstalledPackage(root,owner,VerifyPayload(),service,id,actor,reason);
        await PrepareWindowsHaAddress(root);
        service.Start();await Wait(service,ServiceControllerStatus.Running);
        return (await VerifyRunningEngine(root, actor, reason, expectedPolicySha256), packageRefreshed);
    }
    private static bool Known(Exception e)=>e is Refusal or IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or Win32Exception or JsonException or ArgumentException or System.Security.SecurityException or KeyNotFoundException or CryptographicException or OperationCanceledException;
    public static async Task<byte[]> RunPolicyAuthority(byte[] input,CancellationToken stop)
    {
        try{
            var payload=VerifyPayload();
            string tool=Path.Combine(Path.GetDirectoryName(payload.Engine)!,"kvp-commercial-authority.exe");
            byte[] bytes=Read(payload.Manifest,67108864,false);using var manifest=JsonDocument.Parse(bytes);
            var entries=manifest.RootElement.GetProperty("files").EnumerateArray().Where(f=>f.GetProperty("path").GetString()=="engine/kvp-commercial-authority.exe").ToArray();
            if(entries.Length!=1)throw new InvalidDataException("Commercial policy authority is not installed");
            string hash=entries[0].GetProperty("sha256").GetString()??throw new InvalidDataException();
            return await CommercialPolicyAuthoringApi.RunVerified(tool,hash,payload.Signer,input,stop);
        }catch(Exception e)when(Known(e)){throw new InvalidDataException("Commercial policy authority unavailable or untrusted",e);}
    }
    public static void Map(WebApplication app,ConfigurationStore store,string root,Func<string> actor)
    {
        MapIngressProvisioning(app,root,actor);
        MapEngineRestart(app,store,root,actor);
        MapEngineCertificateActivation(app,store,root,actor);
        MapEngineListeners(app,store,root,actor);
        MapEngineAutomaticStartup(app,store,root,actor);
        app.MapGet("/api/v1/engine-setup/provision/info",async(HttpContext context)=>{
            bool? installed=null;bool owned=false;string state="Unverifiable";string? configPath=null;
            CommercialSessionsApi.ExpiredEngineStatus? policyStatus=null;
            if(OperatingSystem.IsWindows()){
                try{
                    installed=Exists();
                    if(installed==false)state="Absent";
                    else{
                        try{using var service=new ServiceController(ServiceName);service.Refresh();state=service.Status.ToString();}
                        catch(Exception e)when(Known(e)){state="Unverifiable";}
                        try{_=Owner(root);owned=true;configPath=EngineConfig(root);}
                        catch(Exception e)when(Known(e)){owned=false;}
                        if(owned&&state=="Running")
                        {
                            try
                            {
                                using var config=JsonDocument.Parse(Read(configPath!,65536,true));
                                var profile=config.RootElement;
                                var admin=profile.GetProperty("administration");
                                policyStatus=await CommercialSessionsApi.ReadExpiredStatus(profile.GetProperty("policy_organization").GetString()!,
                                    admin.GetProperty("port").GetInt32(),admin.GetProperty("read_token_file").GetString()!,context.RequestAborted);
                            }
                            catch(Exception e)when(Known(e)){}
                        }
                    }
                }catch(Exception e)when(Known(e)){installed=null;state="Unverifiable";}
            }
            return Results.Json(new{ok=true,serviceName=ServiceName,serviceInstalled=installed,owned,serviceState=state,policyStatus,engineConfigPath=configPath,engineConfigPathRequired=true,installationStartsService=false,brokerTokenPath=Token(root),pipeNamePrefix=@"\\.\pipe\",pipeNameSuffixMaxLength=120});
        });
        app.MapPost("/api/v1/engine-setup/provision/validate",async(HttpContext c)=>{
            try{if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");var input=await InputFrom(c);_=Reason(input);_=EngineSource(input.EngineConfigPath??"",root);_=VerifyPayload();
                return Results.Json(new{ok=true,syntaxChecked=false,reason="static_preflight_only"});}
            catch(Exception e)when(Known(e)){return Results.Json(new{ok=false,reason=e is Refusal?e.Message:"validation_failed"},statusCode:409);}
        });
        app.MapPost("/api/v1/engine-setup/provision/install",async(HttpContext c)=>{
            if(!await Gate.WaitAsync(0))return Results.Conflict(new{ok=false,reason="operation_in_progress"});
            var created=new List<string>();string? command=null;bool serviceCreated=false;bool installed=false;string op=Guid.NewGuid().ToString("N");
            bool requestRenewal=false,renewalChanged=false;
            try{if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");var input=await InputFrom(c);string reason=Reason(input),who=actor();
                requestRenewal=input.AcceptAutomaticRenewalRestart;
                if(input.RecoverAfterExpiry&&!requestRenewal)throw new Refusal("automatic_recovery_requires_renewal");
                if(requestRenewal)
                {
                    _=SessionBinding(c,who);
                    if(!input.StartImmediately)throw new Refusal("automatic_renewal_requires_verified_start");
                }
                byte[] source=EngineSource(input.EngineConfigPath??"",root);var payload=VerifyPayload();
                if(Exists()||File.Exists(HostConfig(root))||File.Exists(EngineConfig(root))||File.Exists(Marker(root))||File.Exists(Token(root))||File.Exists(PipeConfig(root)))throw new Refusal("existing_service_or_runtime_files");
                using var engineDoc=JsonDocument.Parse(source);
                string? expectedPolicySha256=null;
                ulong? expectedRevision=null;
                if(input.StartImmediately)
                {
                    if(!ulong.TryParse(c.Request.Headers.IfMatch.ToString(),out ulong revision)||revision!=store.Read().Revision||
                        input.OrganizationId!=engineDoc.RootElement.GetProperty("policy_organization").GetString())
                        throw new Refusal("configuration_revision_conflict");
                    string preparation=Path.GetDirectoryName(input.EngineConfigPath!)!;
                    const string prefix="engine-preparation-";
                    string name=Path.GetFileName(preparation);
                    if(!Equal(Path.GetDirectoryName(preparation)??"",Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)))||
                        !Equal(Path.GetFileName(input.EngineConfigPath!),"engine.json")||
                        !name.StartsWith(prefix,StringComparison.Ordinal)||!Guid.TryParseExact(name[prefix.Length..],"N",out _))
                        throw new Refusal("managed_preparation_required");
                    using var receipt=JsonDocument.Parse(Read(Path.Combine(preparation,"READY.json"),4096,true));
                    var prepared=receipt.RootElement;
                    if(prepared.GetProperty("revision").GetUInt64()!=revision||prepared.GetProperty("actor").GetString()!=who||
                        !Equal(prepared.GetProperty("engineConfigSha256").GetString()??"",Hash(source)))
                        throw new Refusal("preparation_changed");
                    if(requestRenewal&&(!prepared.TryGetProperty("managedProtection",out var protection)||
                        protection.GetString() is not ("initial_local" or "existing")))
                        throw new Refusal("automatic_renewal_requires_managed_custody");
                    expectedRevision=revision;
                    EnsureNoPendingPolicyTransition(root);
                    expectedPolicySha256=Hash(Read(engineDoc.RootElement.GetProperty("policy_document").GetString()!,16*1024*1024,false)).ToLowerInvariant();
                }
                Audit(root,op,"prepared",who,reason);StorageSecurity.EnsurePrivateDirectory(Dir(root),machineOwned:true);
                bool directoryMode=UsesDirectoryBroker(engineDoc.RootElement.GetProperty("authentication").GetProperty("type").GetString());
                string? tokenHash=null,pipeHash=null;
                if(directoryMode){
                    byte[] token=Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
                    try{Write(Token(root),token);created.Add(Token(root));tokenHash=Hash(token);}finally{CryptographicOperations.ZeroMemory(token);}
                }
                Write(EngineConfig(root),source);created.Add(EngineConfig(root));
                await Check(payload,EngineConfig(root));
                if(directoryMode){
                    string pipeName=PipeSuffix(engineDoc.RootElement.GetProperty("authentication").GetProperty("pipe_name").GetString()!);
                    byte[] pipeBytes=JsonSerializer.SerializeToUtf8Bytes(new{pipeName,enginePath=payload.Engine,engineSha256=payload.EngineHash});
                    Write(PipeConfig(root),pipeBytes);created.Add(PipeConfig(root));pipeHash=Hash(pipeBytes);
                }
                var host=new{schema="kermaria-commercial-engine-host-v1",enginePath=payload.Engine,engineSha256=payload.EngineHash,engineConfig=EngineConfig(root),engineConfigSha256=Hash(source),signerSha256=payload.Signer,manifestPath=payload.Manifest,manifestSha256=payload.ManifestHash,logDirectory=Dir(root)};
                byte[] hostBytes=JsonSerializer.SerializeToUtf8Bytes(host);Write(HostConfig(root),hostBytes);created.Add(HostConfig(root));
                command=Command(payload.Host,HostConfig(root));var owned=new Owned(op,command,Hash(hostBytes),Hash(source),tokenHash,pipeHash);
                Write(Marker(root),JsonSerializer.SerializeToUtf8Bytes(owned));created.Add(Marker(root));
                // Reverify immediately before SCM creation; never replace an existing service.
                var current=VerifyPayload();if(current!=payload)throw new Refusal("payload_changed");
                if(expectedRevision is ulong checkedRevision&&store.Read().Revision!=checkedRevision)throw new Refusal("configuration_revision_conflict");
                Create(command);serviceCreated=true;AssertService(command);Audit(root,op,"installed",who,reason);
                installed=true;
                if(input.StartImmediately)
                {
                    using var service=new ServiceController(ServiceName);
                    Audit(root,op,"starting",who,reason);
                    var started=await StartOwnedEngine(root,Owner(root),service,op,who,reason,expectedPolicySha256);
                    service.Refresh();
                    string state=service.Status.ToString();
                    bool verified=started.EngineVerified&&service.Status==ServiceControllerStatus.Running;
                    Audit(root,op,verified?"start-verified":"start-unverified",who,reason);
                    string renewalState=requestRenewal?"unconfirmed":"not_requested";
                    if(verified&&requestRenewal)
                    {
                        try
                        {
                            string organization=input.OrganizationId!;
                            string authority=InstalledCatalogAuthority(root,organization)??throw new Refusal("automatic_renewal_requires_managed_custody");
                            using var renewalDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
                            var settings=await ConfigureAutomaticRenewal(root,store,new(organization,authority,true,
                                AcceptServiceRestart:true,RecoverAfterExpiry:input.RecoverAfterExpiry),
                                who,reason,()=>renewalChanged=true,renewalDeadline.Token);
                            if(settings is { Enabled:true, LocalCustody:true })renewalState="scheduled";
                        }
                        catch(Exception error)when(Known(error)||error is FormatException)
                        {
                            app.Logger.LogWarning("VPN engine installation could not confirm automatic policy renewal ({FailureType}).",error.GetType().Name);
                        }
                    }
                    return Results.Json(new{ok=true,operationId=op,serviceState=state,engineVerified=verified,
                        renewalState,reason=verified?null:"engine_observation_unavailable",vpnConnected=false});
                }
                return Results.Json(new{ok=true,operationId=op,serviceState="Stopped",vpnConnected=false});
            }catch(Exception e)when(Known(e)){
                if(installed)
                {
                    string state="Unverifiable";
                    try{_=Owner(root);using var service=new ServiceController(ServiceName);state=service.Status.ToString();}
                    catch(Exception failure)when(Known(failure)){}
                    try{Audit(root,op,"start-failed",actor(),e is Refusal?e.Message:"service_start_failed");}
                    catch(Exception failure)when(Known(failure)){}
                    return Results.Json(new{ok=true,operationId=op,serviceState=state,engineVerified=false,
                        renewalState=requestRenewal?"unconfirmed":"not_requested",reason=e is Refusal?e.Message:"service_start_failed",vpnConnected=false});
                }
                if(serviceCreated&&command is not null){try{Delete(command);serviceCreated=false;}catch(Exception failure)when(Known(failure)){}}
                if(!serviceCreated){foreach(string path in created.AsEnumerable().Reverse())try{File.Delete(path);}catch(IOException){}catch(UnauthorizedAccessException){}}
                return Results.Json(new{ok=false,operationId=op,reason=e is Refusal?e.Message:"installation_failed",cleanupIncomplete=serviceCreated},statusCode:409);
            }finally{
                Gate.Release();
                if(renewalChanged)app.Services.GetService<CommercialAutomaticRenewalService>()?.RequestRun();
            }
        });
        foreach(string action in new[]{"start","stop","rollback"}){string operation=action;
            app.MapPost("/api/v1/engine-setup/provision/"+operation,async(HttpContext c)=>{
                if(!await Gate.WaitAsync(0))return Results.Conflict(new{ok=false,reason="operation_in_progress"});
                try{if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");var input=await InputFrom(c);string reason=Reason(input),who=actor();if(operation!="stop")EnsureNoPendingPolicyTransition(root,allowIndexedPolicyChange:operation=="start");var owner=operation=="stop"?ServiceIdentityForStop(root):Owner(root);
                    string id=Guid.NewGuid().ToString("N");Audit(root,id,"prepared",who,reason);using var service=new ServiceController(ServiceName);service.Refresh();
                    bool engineVerified=false;
                    bool packageRefreshed=false;
                    if(operation=="start"){
                        (engineVerified,packageRefreshed)=await StartOwnedEngine(root,owner,service,id,who,reason);
                    }
                    else if(operation=="stop"){if(service.Status!=ServiceControllerStatus.Running)throw new Refusal("service_not_running");service.Stop();await Wait(service,ServiceControllerStatus.Stopped);RecordBootStop(root,removing:false);}
                    else {if(service.Status!=ServiceControllerStatus.Stopped)throw new Refusal("service_not_stopped");RecordBootStop(root,removing:true);Delete(owner.Command);service.Dispose();foreach(string f in new[]{Marker(root),HostConfig(root),EngineConfig(root)})File.Delete(f);if(owner.PipeConfigSha256 is not null)File.Delete(PipeConfig(root));if(owner.TokenSha256 is not null)File.Delete(Token(root));}
                    Audit(root,id,"completed",who,reason);return Results.Json(new{ok=true,operationId=id,serviceState=operation=="rollback"?"Removed":operation=="start"?"Running":"Stopped",engineVerified,packageRefreshed,reason=operation=="start"&&!engineVerified?"engine_probe_unavailable":null,vpnConnected=false});
                }catch(Exception e)when(Known(e)){return Results.Json(new{ok=false,reason=e is Refusal?e.Message:"service_operation_failed"},statusCode:409);}
                finally{Gate.Release();}
            });
        }
    }
}
