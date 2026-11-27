using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

// No arbitrary service, executable, policy or production authorization can be supplied.
public static class CommercialEngineSetupApi
{
    private const string ServiceName="KermariaVpnServerEngine";
    private static readonly SemaphoreSlim Gate=new(1,1);
    private sealed record Input(string? OrganizationId,string? ExpectedConfigSha256,string? Reason,bool Restart);
    private sealed record Target(string Organization,string State,string Command,string HostPath,string HostHash,string ConfigPath,byte[] Config,int Port,string TokenFile,bool Linked,bool Commercial);
    private sealed record CertificateProfile(string Subject, string Issuer, string Sha256, string SerialNumber,
        DateTime NotBefore, DateTime NotAfter, bool DateValid)
    {
        public bool Available => true;
    }
    private sealed class Refusal(string reason):Exception(reason);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig { public uint Type,Start,Error; public IntPtr Binary,Group;public uint Tag;public IntPtr Dependencies,Account,Display; }
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern bool QueryServiceConfig(IntPtr service,IntPtr buffer,uint size,out uint needed);
    [DllImport("shell32.dll",SetLastError=true,CharSet=CharSet.Unicode)]private static extern IntPtr CommandLineToArgvW(string command,out int count);
    [DllImport("kernel32.dll")]private static extern IntPtr LocalFree(IntPtr memory);

    public static void MapCommercialEngineSetupApi(WebApplication app,ConfigurationStore store,string dataDirectory,Func<string> actor)
    {
        app.MapPost("/api/v1/engine-setup/security",async(HttpContext context)=>{
            try{
                var input=await ReadInput(context);var target=Inspect(input.OrganizationId,store,dataDirectory);
                using var document=JsonDocument.Parse(target.Config);var config=document.RootElement;
                CertificateProfile? Certificate(string field){
                    try{
                        string? path=config.TryGetProperty(field,out var direct)?direct.GetString():field=="client_ca_der"&&config.TryGetProperty("client_pki",out var pki)&&pki.ValueKind==JsonValueKind.Object?pki.GetProperty("ca_der").GetString():null;
                        byte[] bytes=ReadProtected(path??"",1048576,false);
                        using var certificate=X509CertificateLoader.LoadCertificate(bytes);
                        var notBefore=certificate.NotBefore.ToUniversalTime();
                        var notAfter=certificate.NotAfter.ToUniversalTime();
                        var now=DateTime.UtcNow;
                        return new(certificate.Subject,certificate.Issuer,certificate.GetCertHashString(HashAlgorithmName.SHA256),
                            certificate.SerialNumber,notBefore,notAfter,notBefore<=now&&notAfter>now);
                    }catch(Exception e)when(Known(e)){return null;}
                }
                object Crl(string field){
                    JsonElement path;
                    if(!config.TryGetProperty(field,out path)){
                        if(field=="client_base_crl_der"&&config.TryGetProperty("client_pki",out var pki)&&pki.ValueKind==JsonValueKind.Object)path=pki.GetProperty("base_crl_der");
                        else return new{configured=false,available=false};
                    }
                    if(path.ValueKind==JsonValueKind.Null)return new{configured=false,available=false};
                    try{
                        byte[] bytes=ReadProtected(path.GetString()??"",1048576,false);
                        _=CertificateRevocationListBuilder.Load(bytes,out _);
                        return new{configured=true,available=true,sha256=Hash(bytes),bytes=bytes.Length};
                    }catch(Exception e)when(Known(e)){return new{configured=true,available=false};}
                }
                var serverCertificate=Certificate("server_certificate_der");
                string? loadedCertificate=null;
                if (target.Commercial && target.State == "Running" && config.GetProperty("administration").TryGetProperty("read_token_file",out var readToken) &&
                    readToken.ValueKind == JsonValueKind.String && readToken.GetString() is { } readTokenFile)
                    loadedCertificate=await CommercialSessionsApi.ReadBoundServerCertificate(target.Organization,target.Port,readTokenFile,context.RequestAborted);
                var certificateObservation=loadedCertificate is null ? null : new
                {
                    sha256=loadedCertificate,
                    matchesSaved=serverCertificate is null ? (bool?)null : serverCertificate.Sha256.Equals(loadedCertificate,StringComparison.OrdinalIgnoreCase),
                    observedAt=DateTimeOffset.UtcNow
                };
                return Results.Json(new{available=true,organizationId=target.Organization,serviceState=target.State,
                    identityDirectoryLinked=target.Linked,serverCertificate=(object?)serverCertificate??new{available=false},
                    clientAuthority=(object?)Certificate("client_ca_der")??new{available=false},
                    serverCertificateObservation=certificateObservation,baseCrl=Crl("client_base_crl_der"),deltaCrl=Crl("client_delta_crl_der"),
                    source="configured_engine_profile",chainValidationPerformed=false,configurationEditable=false});
            }catch(Exception e)when(Known(e)){return Results.Json(new{available=false,reason=Reason(e)});}
        });
        app.MapPost("/api/v1/engine-setup/inspect",async(HttpContext context)=>{
            try{var input=await ReadInput(context);var t=Inspect(input.OrganizationId,store,dataDirectory);
                return Results.Json(new{available=true,organizationId=t.Organization,serviceState=t.State,engineConfigSha256=Hash(t.Config),linked=t.Linked,port=t.Port,commercial=t.Commercial});
            }catch(Exception e)when(Known(e)){return Results.Json(new{available=false,reason=Reason(e)});}
        });
        app.MapPost("/api/v1/engine-setup/apply",async(HttpContext context)=>{
            bool applied=false;
            bool stoppedByOperation=false;
            Target? original=null;
            if(!await Gate.WaitAsync(0))return Results.Conflict(new{applied=false,engineVerified=false,reason="setup_in_progress"});
            try{
                if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");
                var input=await ReadInput(context);string who=actor();
                if(string.IsNullOrWhiteSpace(who)||who.Length>256||string.IsNullOrWhiteSpace(input.Reason)||input.Reason.Length>1024||input.Reason.Any(char.IsControl)||input.ExpectedConfigSha256 is not{Length:64}||!input.ExpectedConfigSha256.All(Uri.IsHexDigit))throw new Refusal("invalid_request");
                var target=Inspect(input.OrganizationId,store,dataDirectory);
                if(target.Commercial)throw new Refusal("commercial_use_provision_api");
                original=target;
                if(!Hash(target.Config).Equals(input.ExpectedConfigSha256,StringComparison.OrdinalIgnoreCase))throw new Refusal("configuration_changed");
                using var service=new ServiceController(ServiceName);
                if(service.Status is not(ServiceControllerStatus.Running or ServiceControllerStatus.Stopped))throw new Refusal("service_transition_in_progress");
                if(service.Status==ServiceControllerStatus.Running&&!input.Restart&&!target.Linked)throw new Refusal("restart_required");
                var identities=new HubIdentityDirectory(dataDirectory);string directoryPath=Path.Combine(dataDirectory,"hub-identities.json");
                if(!File.Exists(directoryPath)){var empty=identities.Read();identities.Commit(empty,empty.Revision,who,input.Reason,store);}
                var document=JsonNode.Parse(target.Config)!.AsObject();document["identity_directory"]=directoryPath;
                byte[] next=JsonSerializer.SerializeToUtf8Bytes(document,new JsonSerializerOptions{WriteIndented=true});
                if(next.Length>65536)throw new Refusal("configuration_too_large");
                // Durable audit plus preserved configuration before touching the service.
                string operation=Guid.NewGuid().ToString("N");
                WritePrivate(Path.Combine(dataDirectory,"engine-setup-"+operation+".json"),JsonSerializer.SerializeToUtf8Bytes(new{phase="prepared",actor=who,reason=input.Reason,at=DateTimeOffset.UtcNow,organization=target.Organization,oldConfigSha256=Hash(target.Config),newConfigSha256=Hash(next),restart=input.Restart}));
                WritePrivate(Path.Combine(dataDirectory,"engine-setup-"+operation+".previous.json"),target.Config);
                // After this point browser cancellation does not abandon the bounded operation.
                if(service.Status==ServiceControllerStatus.Running&&input.Restart){service.Stop();stoppedByOperation=true;await Wait(service,ServiceControllerStatus.Stopped,25);}
                var current=Inspect(input.OrganizationId,store,dataDirectory);
                if(current.Command!=target.Command||current.HostHash!=target.HostHash||Hash(current.Config)!=Hash(target.Config))throw new Refusal("configuration_changed");
                if(!target.Linked){service.Refresh();if(service.Status!=ServiceControllerStatus.Stopped)throw new Refusal("restart_required");
                    ReplaceLockedConfig(target.ConfigPath,target.Config,next);}
                applied=true;
                if(input.Restart){service.Refresh();if(service.Status==ServiceControllerStatus.Stopped)service.Start();await Wait(service,ServiceControllerStatus.Running,30);}
                bool verified=service.Status==ServiceControllerStatus.Running&&await CommercialSessionsApi.ProbeAndSaveConnection(dataDirectory,target.Organization,target.Port,target.TokenFile,who,input.Reason,CancellationToken.None);
                WritePrivate(Path.Combine(dataDirectory,"engine-setup-"+operation+".result.json"),JsonSerializer.SerializeToUtf8Bytes(new{phase="applied",at=DateTimeOffset.UtcNow,engineVerified=verified,organization=target.Organization,configSha256=Hash(ReadProtected(target.ConfigPath,65536))}));
                return Results.Json(new{applied=true,engineVerified=verified,reason=verified?"engine_linked":"configuration_applied_engine_not_verified"});
            }catch(Exception e)when(Known(e)){
                bool restored=false;
                // Restore only the previous running state if the configuration
                // is still byte-for-byte the one inspected before our stop.
                if(!applied&&stoppedByOperation&&original is not null&&OperatingSystem.IsWindows()){
                    try{var current=Inspect(original.Organization,store,dataDirectory);
                        if(current.Command==original.Command&&current.HostHash==original.HostHash&&Hash(current.Config)==Hash(original.Config)){
                            using var recovery=new ServiceController(ServiceName);recovery.Refresh();
                            if(recovery.Status==ServiceControllerStatus.Stopped)recovery.Start();
                            await Wait(recovery,ServiceControllerStatus.Running,30);restored=true;
                        }
                    }catch(Exception failure)when(Known(failure)){ }
                }
                return Results.Json(new{applied,engineVerified=false,previousServiceRestored=restored,reason=Reason(e)},statusCode:applied?200:409);
            }
            finally{Gate.Release();}
        });
    }
    private static async Task<Input> ReadInput(HttpContext context)
    {
        if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1 or >8192)throw new Refusal("invalid_request");
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(5));
        using var memory=new MemoryStream();var buffer=new byte[1024];int n;
        while((n=await context.Request.Body.ReadAsync(buffer,deadline.Token))!=0){if(memory.Length+n>8192)throw new Refusal("invalid_request");memory.Write(buffer,0,n);}
        using var document=JsonDocument.Parse(memory.ToArray());ConfigurationStore.Unique(document.RootElement);
        return document.Deserialize<Input>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow})??throw new Refusal("invalid_request");
    }
    private static Target Inspect(string? organization,ConfigurationStore store,string dataDirectory)
    {
        if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");
        if(!ProductConfiguration.Id(organization)||!store.Read().Organizations.Any(o=>o.Id==organization))throw new Refusal("invalid_organization");
        using var service=new ServiceController(ServiceName);string state=service.Status.ToString();
        QueryServiceConfig(service.ServiceHandle.DangerousGetHandle(),IntPtr.Zero,0,out uint size);
        if(size<Marshal.SizeOf<ServiceConfig>()||size>65536)throw new Refusal("invalid_service_identity");
        IntPtr memory=Marshal.AllocHGlobal((int)size);string command;
        try{if(!QueryServiceConfig(service.ServiceHandle.DangerousGetHandle(),memory,size,out _))throw new Win32Exception(Marshal.GetLastWin32Error());
            var config=Marshal.PtrToStructure<ServiceConfig>(memory);
            if(config.Type!=0x10||Marshal.PtrToStringUni(config.Account)!="LocalSystem")throw new Refusal("invalid_service_identity");
            command=Marshal.PtrToStringUni(config.Binary)??throw new Refusal("invalid_service_identity");
        }finally{Marshal.FreeHGlobal(memory);}
        IntPtr argv=CommandLineToArgvW(command,out int count);if(argv==IntPtr.Zero)throw new Refusal("invalid_service_identity");string[] args;
        try{if(count!=4)throw new Refusal("invalid_service_identity");args=Enumerable.Range(0,count).Select(i=>Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv,i*IntPtr.Size))??"").ToArray();}finally{LocalFree(argv);}
        string release=Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))!;
        string host=Path.Combine(release,"host","Kermaria.ServerProduction.Host.exe");
        if(!Same(args[0],host)||args[1]!="--service"||args[2]!="--config")throw new Refusal("invalid_service_identity");
        byte[] hostBytes=ReadProtected(args[3],16384);using var hostDocument=JsonDocument.Parse(hostBytes);ConfigurationStore.Unique(hostDocument.RootElement);var h=hostDocument.RootElement;
        string Field(string name)=>h.GetProperty(name).GetString()??throw new Refusal("invalid_configuration");
        bool commercial=Field("schema")=="kermaria-commercial-engine-host-v1";
        if(!Same(Field("enginePath"),Path.Combine(release,"engine","kvp-server-production.exe"))||!Same(Field("manifestPath"),Path.Combine(release,"manifest.json")))throw new Refusal("invalid_configuration");
        if(commercial){
            if(!Same(args[3],Path.Combine(dataDirectory,"engine-provision","host.json")))throw new Refusal("invalid_configuration");
            EngineProvisionApi.VerifyOwnedInstallation(dataDirectory);
        }else{
            if(Field("schema")!="kermaria-production-engine-host-v1"||Field("scope")!="PRODUCTION_TARGET_CANDIDATE")throw new Refusal("invalid_configuration");
            if(h.GetProperty("expiresUtc").GetDateTimeOffset()<=DateTimeOffset.UtcNow)throw new Refusal("engine_authorization_expired");
        }
        string enginePath=Field("engineConfig");byte[] bytes=ReadProtected(enginePath,65536);
        if(enginePath.StartsWith(release.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase))throw new Refusal("invalid_configuration");
        using var engine=JsonDocument.Parse(bytes);ConfigurationStore.Unique(engine.RootElement);var e=engine.RootElement;
        if(e.GetProperty("mode").GetString()!=(commercial?"COMMERCIAL":"ACTIVE_CANDIDATE")||e.GetProperty("policy_organization").GetString()!=organization)throw new Refusal("engine_organization_mismatch");
        var admin=e.GetProperty("administration");int port=admin.GetProperty("port").GetInt32();string token=admin.GetProperty("control_token_file").GetString()??"";
        if(port is <1 or >65535)throw new Refusal("invalid_configuration");CommercialSessionsApi.ValidateWizardToken(token);
        StorageSecurity.Verify(host,false);
        // X509CertificateLoader loads certificate encodings, not signed PE files.
        // This only extracts the pin; WinVerifyTrust below verifies the signature.
#pragma warning disable SYSLIB0057
        using var signed=X509Certificate.CreateFromSignedFile(commercial?(Environment.ProcessPath??throw new Refusal("release_signer_mismatch")):typeof(CommercialEngineSetupApi).Assembly.Location);
#pragma warning restore SYSLIB0057
        string signer=signed.GetCertHashString(HashAlgorithmName.SHA256);
        if(!signer.Equals(Field("signerSha256"),StringComparison.OrdinalIgnoreCase))throw new Refusal("release_signer_mismatch");
        using(var locked=new FileStream(host,FileMode.Open,FileAccess.Read,FileShare.Read))UpdatePackageAuthenticode.Verify(host,locked,signer);
        bool linked=e.TryGetProperty("identity_directory",out var path)&&path.ValueKind==JsonValueKind.String&&Same(path.GetString()??"",Path.Combine(dataDirectory,"hub-identities.json"));
        return new(organization!,state,command,args[3],Hash(hostBytes),enginePath,bytes,port,token,linked,commercial);
    }
    private static bool Same(string a,string b)=>Path.IsPathFullyQualified(a)&&Path.GetFullPath(a).Equals(Path.GetFullPath(b),StringComparison.OrdinalIgnoreCase);
    private static string Hash(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    private static byte[] ReadProtected(string path,int maximum,bool confidential=true)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\")||path.AsSpan(2).IndexOf(':')>=0)throw new Refusal("invalid_configuration");StorageSecurity.Verify(path,confidential);
        if(OperatingSystem.IsWindows()){var owner=new FileInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if(owner is null||!owner.IsWellKnown(WellKnownSidType.LocalSystemSid)&&!owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))throw new Refusal("invalid_configuration_permissions");}
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);if(file.Length is <2||file.Length>maximum)throw new Refusal("invalid_configuration");var bytes=new byte[(int)file.Length];file.ReadExactly(bytes);return bytes;
    }
    private static void WritePrivate(string path,byte[] bytes)
    {
        StorageSecurity.Verify(Path.GetDirectoryName(path)!,false);if(File.Exists(path))throw new Refusal("setup_operation_conflict");if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");
        using var file=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity());file.Write(bytes);file.Flush(true);
    }
    private static void ReplaceLockedConfig(string path,byte[] expected,byte[] next)
    {
        // Exclusive access covers both comparison and write. A durable previous
        // copy already exists; interrupted writes cannot pass engine validation.
        StorageSecurity.Verify(path,true);
        using var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough);
        if(file.Length!=expected.Length)throw new Refusal("configuration_changed");
        var current=new byte[expected.Length];file.ReadExactly(current);
        if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(current),SHA256.HashData(expected)))throw new Refusal("configuration_changed");
        try{file.Position=0;file.Write(next);file.SetLength(next.Length);file.Flush(true);}
        catch(IOException){
            try{file.Position=0;file.Write(expected);file.SetLength(expected.Length);file.Flush(true);}
            catch(IOException){throw new Refusal("configuration_write_incomplete_engine_stopped");}
            throw;
        }
    }
    private static async Task Wait(ServiceController service,ServiceControllerStatus expected,int seconds)
    {
        if(!OperatingSystem.IsWindows())throw new Refusal("windows_required");
        var end=DateTime.UtcNow.AddSeconds(seconds);do{service.Refresh();if(service.Status==expected)return;await Task.Delay(250);}while(DateTime.UtcNow<end);
        throw new Refusal(expected==ServiceControllerStatus.Stopped?"engine_stop_timeout":"engine_start_timeout");
    }
    private static bool Known(Exception e)=>e is Refusal or IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException or Win32Exception or JsonException or ArgumentException or System.Security.SecurityException or KeyNotFoundException or CryptographicException or OperationCanceledException;
    private static string Reason(Exception e)=>e is Refusal?e.Message:e is InvalidOperationException {InnerException:Win32Exception{NativeErrorCode:1060}}?"engine_service_absent":"engine_configuration_or_service_unavailable";
}
