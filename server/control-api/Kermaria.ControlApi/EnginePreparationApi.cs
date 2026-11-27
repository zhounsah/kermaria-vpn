using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

// Prepares administrator-selected endpoints, material and protection before service creation.
public static class EnginePreparationApi
{
    sealed record Input(string OperationId,string OrganizationId,string BindAddress,int Port,string[] AllowedPeers,string ServerCertificatePath,string Reason,ClientPki? ClientPki=null,string AuthenticationType="directory_broker",string? AuthorityId=null,
        int? CertificatePort=null, string? CertificateBindAddress=null, string? PipeName=null, int? ControlPort=null, IndexedCustody? IndexedCustody=null,
        bool OptionalDirectoryClientCertificate=false, Dictionary<string,string>? Policy=null, string? ManagedProtection=null);
    sealed record ClientPki(string CaPath,string BaseCrlPath);
    sealed record IndexedCustody(string ProviderIdentity,string PublicationDirectory,string ServerCaDer,string ServerCrlDer,string ClientCertificateDer);
    static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};
    static readonly SemaphoreSlim Gate=new(1,1);
    static string Hash(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    static void Write(string path,byte[] value){using(var f=DirectoryAuthenticationStore.PrivateFile(path)){f.Write(value);f.Flush(true);}StorageSecurity.Verify(path,true);}
    static void JsonFile(string path,object value)=>Write(path,JsonSerializer.SerializeToUtf8Bytes(value,Json));
    static string Material(string path)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\")||!File.Exists(path))throw new InvalidDataException("Existing local material required");
        StorageSecurity.Verify(path,false);return Path.GetFullPath(path);
    }
    static byte[] ReadMaterial(string path,int maximum,bool confidential=false)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\")||!File.Exists(path))throw new InvalidDataException("Existing local material required");
        StorageSecurity.Verify(path,confidential);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length<1||file.Length>maximum)throw new InvalidDataException("Invalid material size");
        byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);return bytes;
    }
    static (CommercialCheckpointSettings Settings,string Identity) Custodian(string root)
    {
        byte[] bytes=ReadMaterial(Path.Combine(root,"checkpoint-custodian-client.json"),8192,true);
        var settings=JsonSerializer.Deserialize<CommercialCheckpointSettings>(bytes,CommercialCheckpointClient.Json)??throw new InvalidDataException("Checkpoint provider unavailable");
        _=settings.Validate();return(settings,Hash(bytes).ToLowerInvariant());
    }
    static bool MatchesCustodian(CommercialCheckpointSettings settings,string identity,string selectedIdentity,string organization,string? authority,string checkpoint) =>
        authority is not null && selectedIdentity==identity && settings.OrganizationId==organization && settings.AuthorityId==authority &&
        string.Equals(Path.GetFullPath(settings.CheckpointPath),Path.GetFullPath(checkpoint),StringComparison.OrdinalIgnoreCase);
    static void AddIndexedCustody(System.Text.Json.Nodes.JsonObject config,string directory,System.Text.Json.Nodes.JsonObject custody)
    {
        config["production_authority"]!["publication_directory"]=Path.GetFullPath(directory);
        config["startup_checkpoint_custodian"]=custody;
    }
    static async Task<System.Text.Json.Nodes.JsonObject> PrepareIndexedCustody(string root,Input input,CancellationToken stop)
    {
        var selected=input.IndexedCustody??throw new InvalidDataException("Indexed custody required");
        var policy=input.Policy??throw new InvalidDataException("A selected policy is required");
        var (settings,identity)=Custodian(root);
        if(!MatchesCustodian(settings,identity,selected.ProviderIdentity,input.OrganizationId,input.AuthorityId,policy["checkpoint"]))
            throw new InvalidDataException("Checkpoint provider or authority changed");
        string directory=selected.PublicationDirectory;
        if(!Path.IsPathFullyQualified(directory)||directory.StartsWith(@"\\")||!Directory.Exists(directory))throw new InvalidDataException("Existing local publication directory required");
        directory=Path.GetFullPath(directory);StorageSecurity.Verify(directory,false);
        string prefix=Path.EndsInDirectorySeparator(directory)?directory:directory+Path.DirectorySeparatorChar;
        string anchor=Path.GetFullPath(policy["trustAnchor"]),checkpoint=Path.GetFullPath(policy["checkpoint"]);
        if(anchor.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)||checkpoint.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)||
           string.Equals(Path.GetDirectoryName(anchor),Path.GetDirectoryName(checkpoint),StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Independent checkpoint storage required");
        if(!string.Equals(Hash(ReadMaterial(anchor,65536)),policy["trustAnchorSha256"],StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Trust anchor changed");
        byte[] checkpointBytes=ReadMaterial(checkpoint,4096);
        var current=JsonSerializer.Deserialize<IndexedCheckpoint>(checkpointBytes,CommercialCheckpointClient.Json);
        if(current is not {Valid:true})throw new InvalidDataException("Invalid checkpoint");
        string indexed=Path.Combine(directory,$"revision-{current.Revision:D20}-{current.PublicationSha256}.json");
        if(!CryptographicOperations.FixedTimeEquals(ReadMaterial(indexed,16*1024*1024),ReadMaterial(policy["history"],16*1024*1024)))
            throw new InvalidDataException("Indexed publication differs from selected publication");
        string ca=Material(selected.ServerCaDer),crl=Material(selected.ServerCrlDer),client=Material(selected.ClientCertificateDer);
        byte[] caBytes=ReadMaterial(ca,65536);
        using(var certificate=X509CertificateLoader.LoadCertificate(caBytes))
            if(certificate.HasPrivateKey||!certificate.RawData.AsSpan().SequenceEqual(caBytes)||
               !certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension=>extension.CertificateAuthority))
                throw new InvalidDataException("Public CA certificate required");
        byte[] crlBytes=ReadMaterial(crl,16*1024*1024);
        _=CertificateRevocationListBuilder.Load(crlBytes,out _);
        byte[] clientBytes=ReadMaterial(client,65536);
        using(var certificate=X509CertificateLoader.LoadCertificate(clientBytes))
            if(certificate.HasPrivateKey||!certificate.RawData.AsSpan().SequenceEqual(clientBytes)||!string.Equals(Hash(clientBytes),settings.ClientCertificateSha256,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Checkpoint client certificate differs from provider identity");
        using var clientIdentity=CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateSha256);
        using var provider=new CommercialCheckpointClient(settings,clientIdentity);
        if(await provider.ReadAsync(stop)!=current||!CryptographicOperations.FixedTimeEquals(checkpointBytes,ReadMaterial(checkpoint,4096))||Custodian(root).Identity!=identity)
            throw new InvalidDataException("Checkpoint provider is unavailable or has changed");
        Uri endpoint=settings.Validate();
        return new(){["host"]=endpoint.IdnHost.Trim('[',']'),["port"]=endpoint.Port,["server_certificate_sha256"]=settings.ServerCertificateSha256,
            ["server_ca_der"]=ca,["server_crl_der"]=crl,["client_certificate_der"]=client,["client_certificate_sha256"]=settings.ClientCertificateSha256};
    }
    internal static int SelectLocalControlPort(int? requested, int vpnPort, int? certificatePort)
    {
        if (requested is int explicitPort)
        {
            if (explicitPort is < 1 or > 65535 || explicitPort == vpnPort || explicitPort == certificatePort)
                throw new InvalidDataException("Invalid local control port");
            return explicitPort;
        }
        for (int attempt = 0; attempt < 8; attempt++)
        {
            var probe = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
            try
            {
                probe.Start();
                int port = ((IPEndPoint)probe.LocalEndpoint).Port;
                if (port != vpnPort && port != certificatePort) return port;
            }
            catch (SocketException error) { throw new IOException("Unable to probe the local control endpoint", error); }
            finally { probe.Stop(); }
        }
        throw new IOException("Unable to select a separate local control port");
    }
    public static void Map(WebApplication app,ConfigurationStore product,string root,Func<string> actor)
    {
        app.MapGet("/api/v1/engine-setup/provision/checkpoint-provider",()=>{
            try { var (settings,identity)=Custodian(root);return Results.Ok(new{available=true,identity,settings.OrganizationId,settings.AuthorityId,settings.Endpoint}); }
            catch(Exception error) when(error is IOException or UnauthorizedAccessException or InvalidDataException or JsonException){return Results.Ok(new{available=false});}
        });
        app.MapPost("/api/v1/engine-setup/provision/prepare",async(HttpContext context)=>{
            if(!await Gate.WaitAsync(0))return Results.Conflict(new{error="preparation_in_progress"});
            try {
                if(!OperatingSystem.IsWindows())throw new InvalidDataException("Windows required");
                if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1 or >32768)return Results.BadRequest(new{error="bounded_preparation_required"});
                if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var revision)||product.Read().Revision!=revision)return Results.Conflict(new{error="configuration_revision_conflict"});
                using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(10));
                using var memory=new MemoryStream();byte[] buffer=new byte[1024];int read;
                while((read=await context.Request.Body.ReadAsync(buffer,deadline.Token))!=0){if(memory.Length+read>32768)throw new InvalidDataException();memory.Write(buffer,0,read);}
                byte[] body=memory.ToArray();using var doc=JsonDocument.Parse(body);ConfigurationStore.Unique(doc.RootElement);
                var input=doc.Deserialize<Input>(Json)??throw new InvalidDataException();
                if(!Guid.TryParseExact(input.OperationId,"D",out var operation)||operation==Guid.Empty||!product.Read().Organizations.Any(o=>o.Id==input.OrganizationId))throw new InvalidDataException("Organization and operation required");
                string pipeName=string.IsNullOrWhiteSpace(input.PipeName)?"kvp-"+operation.ToString("N"):input.PipeName;
                if(input.OrganizationId.Length>64||input.OrganizationId.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not('-' or '_')))return Results.BadRequest(new{error="organization_identifier_requires_explicit_migration"});
                if(!IPAddress.TryParse(input.BindAddress,out var bind)||input.Port is <1 or >65535||input.ControlPort is <1 or >65535||input.ControlPort==input.Port||input.AllowedPeers is null||input.AllowedPeers.Length>32||input.AllowedPeers.Any(p=>!IPAddress.TryParse(p,out _)))throw new InvalidDataException("Explicit endpoint required");
                if(input.AuthenticationType is not("directory_broker" or "certificate" or "mixed"))throw new InvalidDataException("Unsupported authentication method");
                if(input.AuthenticationType is ("certificate" or "mixed")&&input.ClientPki is null)throw new InvalidDataException("Client CA and CRL required for certificate authentication");
                if(input.OptionalDirectoryClientCertificate&&(input.AuthenticationType=="certificate"||input.ClientPki is null))
                    throw new InvalidDataException("Optional directory certificates require a password listener, client CA and CRL");
                bool brokerMode=EngineProvisionApi.UsesDirectoryBroker(input.AuthenticationType);
                if(brokerMode&&(pipeName.Length is <1 or >120||pipeName.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not('-' or '_' or '.'))))throw new InvalidDataException("Invalid local pipe name");
                IPAddress certificateBind=bind;
                bool mixed=input.AuthenticationType=="mixed";
                if(mixed)
                {
                    if(input.CertificatePort is not (>=1 and <=65535) || input.CertificatePort==input.Port || input.CertificatePort==input.ControlPort ||
                        input.CertificateBindAddress is not null && !IPAddress.TryParse(input.CertificateBindAddress,out certificateBind!))
                        throw new InvalidDataException("A distinct certificate TLS endpoint is required");
                }
                else if(input.CertificatePort is not null || input.CertificateBindAddress is not null)
                    throw new InvalidDataException("The second TLS endpoint requires mixed authentication");
                string reason=CommercialAuditReason.Read(context),who=actor();
                if(string.IsNullOrWhiteSpace(reason)||reason!=input.Reason||string.IsNullOrWhiteSpace(who))throw new InvalidDataException("Explicit audit reason required");
                if(input.ManagedProtection is not null && (input.ManagedProtection is not ("initial_local" or "existing") ||
                    input.Policy is not null || input.AuthorityId is not null || input.IndexedCustody is not null))
                    return Results.BadRequest(new{error="invalid_managed_protection_selection"});
                string directory=Path.Combine(root,"engine-preparation-"+operation.ToString("N"));
                string source=Path.Combine(directory,"engine.json"),ready=Path.Combine(directory,"READY.json");
                string requestHash=Hash(body);
                IResult ReplayPreparation()
                {
                    StorageSecurity.Verify(ready,true);using var receipt=JsonDocument.Parse(File.ReadAllBytes(ready));
                    if(receipt.RootElement.GetProperty("requestSha256").GetString()!=requestHash||receipt.RootElement.GetProperty("actor").GetString()!=who||
                        receipt.RootElement.GetProperty("revision").GetUInt64()!=revision)throw new InvalidOperationException("Preparation conflict");
                    StorageSecurity.Verify(source,true);if(receipt.RootElement.GetProperty("engineConfigSha256").GetString()!=Hash(File.ReadAllBytes(source)))throw new InvalidOperationException("Prepared configuration changed");
                    return Results.Json(new{ok=true,engineConfigPath=source,configurationPrepared=true,serviceInstalled=false,replayed=true});
                }
                if(input.ManagedProtection is not null&&Directory.Exists(directory))return ReplayPreparation();
                if(input.ClientPki is not null){_=Material(input.ClientPki.CaPath);_=Material(input.ClientPki.BaseCrlPath);}
                string cert=Material(input.ServerCertificatePath);
                if(Path.GetExtension(cert).ToLowerInvariant() is not(".cer" or ".der"))throw new InvalidDataException("Public DER certificate required");
                byte[] serverDer=ReadMaterial(cert,1048576);
                using(var certificate=X509CertificateLoader.LoadCertificate(serverDer)){
                    if(!certificate.RawData.AsSpan().SequenceEqual(serverDer)||certificate.HasPrivateKey||certificate.NotBefore.ToUniversalTime()>DateTime.UtcNow||certificate.NotAfter.ToUniversalTime()<=DateTime.UtcNow)throw new InvalidDataException("Valid public certificate required");
                }
                if(input.ManagedProtection is not null)
                {
                    deadline.CancelAfter(TimeSpan.FromSeconds(90));
                    Dictionary<string,string>? managedFiles=null;
                    var status=await EngineProvisionApi.WithEnginePolicyGate(async()=>{
                        try
                        {
                            var protection=await CommercialPolicyAuthoringApi.ResolveManagedPreparationProtection(product,
                                Path.Combine(root,"policy-authority"),input.OrganizationId,revision,input.ManagedProtection=="initial_local",
                                who,EngineProvisionApi.RunPolicyAuthority,deadline.Token);
                            managedFiles=protection.Files;
                            return protection.Error is { } error?Results.Conflict(new{error}):Results.Ok();
                        }
                        catch(Exception error)when(CommercialPolicyAuthoringApi.ProtectionStorageFailure(error)||
                            error is OperationCanceledException&&!context.RequestAborted.IsCancellationRequested)
                        {
                            app.Logger.LogWarning("VPN setup protection for {Organization} could not be verified ({FailureType}).",
                                input.OrganizationId,error.GetType().Name);
                            return Results.Conflict(new{error="initial_protection_unavailable"});
                        }
                    },deadline.Token);
                    if(managedFiles is null)return status;
                    if(product.Read().Revision!=revision)return Results.Conflict(new{error="configuration_revision_changed"});
                    input=input with{Policy=managedFiles};
                }
                if(input.AuthorityId is not null){
                    var selected=await CommercialPolicyAuthoringApi.ResolveEnginePolicy(Path.Combine(root,"policy-authority"),input.OrganizationId,input.AuthorityId,EngineProvisionApi.RunPolicyAuthority,deadline.Token);
                    if(input.Policy is null||selected.Count!=input.Policy.Count||selected.Any(pair=>!input.Policy.TryGetValue(pair.Key,out var expected)||expected!=pair.Value))throw new InvalidOperationException("Selected publication changed; reload and review it again");
                    input=input with{Policy=selected};
                }
                string[] fields={"document","signature","publicKey","history","trustAnchor","checkpoint","trustAnchorSha256","profileSha256"};
                if(input.Policy is null||input.Policy.Count!=fields.Length||fields.Any(k=>!input.Policy.ContainsKey(k)||string.IsNullOrWhiteSpace(input.Policy[k])))throw new InvalidDataException("Explicit signed policy material required");
                foreach(string key in fields.Take(6))_=Material(input.Policy[key]);
                foreach(string key in fields.Skip(6))if(input.Policy[key].Length!=64||!input.Policy[key].All(Uri.IsHexDigit))throw new InvalidDataException("Explicit policy trust pins required");
                System.Text.Json.Nodes.JsonObject? indexedCustody=null;
                if(input.IndexedCustody is not null)
                {
                    try { indexedCustody=await PrepareIndexedCustody(root,input,deadline.Token); }
                    catch(Exception error) when(error is InvalidDataException or IOException or UnauthorizedAccessException or JsonException or CryptographicException or HttpRequestException or OperationCanceledException or ArgumentException)
                    { return Results.Conflict(new{error="checkpoint_provider_or_material_unverified"}); }
                }
                input.Policy["trustAnchorSha256"]=input.Policy["trustAnchorSha256"].ToLowerInvariant();input.Policy["profileSha256"]=input.Policy["profileSha256"].ToLowerInvariant();
                if(Directory.Exists(directory))return ReplayPreparation();
                // Allocate only once for a new operation. An exact retry uses the
                // saved configuration, and the engine checks the bind at startup.
                int controlPort=SelectLocalControlPort(input.ControlPort,input.Port,input.CertificatePort);
                StorageSecurity.EnsurePrivateDirectory(directory,machineOwned:true);
                JsonFile(Path.Combine(directory,"intent.json"),new{actor=who,reason,at=DateTimeOffset.UtcNow,revision,requestSha256=requestHash});
                byte[] journalKey=RandomNumberGenerator.GetBytes(32);
                try{Write(Path.Combine(directory,"policy-journal.key"),journalKey);}finally{CryptographicOperations.ZeroMemory(journalKey);}
                Write(Path.Combine(directory,"policy.state"),[]);Write(Path.Combine(directory,"administration.journal"),[]);
                foreach(string name in new[]{"read.token","control.token"}){byte[] token=Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));try{Write(Path.Combine(directory,name),token);}finally{CryptographicOperations.ZeroMemory(token);}}
                // This listener is exactly the endpoint explicitly requested in this action.
                var listeners = new List<object> { new { id="ssl-tls-0", enabled=true, type="tls_tcp", bind=bind.ToString(), port=input.Port, certificate_ref="configured" } };
                if(mixed)listeners.Add(new { id="ssl-tls-1", enabled=true, type="tls_tcp", bind=certificateBind.ToString(),
                    port=input.CertificatePort!.Value, certificate_ref="configured" });
                JsonFile(Path.Combine(directory,"listeners.json"),new{schema_version=1,revision=1,listeners});
                string executable=Environment.ProcessPath??throw new InvalidDataException();StorageSecurity.Verify(executable,false);
                using var executableFile=new FileStream(executable,FileMode.Open,FileAccess.Read,FileShare.Read);
                string certHash=Hash(serverDer).ToLowerInvariant();
                var config=new{mode="COMMERCIAL",bind_ip=bind.ToString(),port=input.Port,allowed_peers=input.AllowedPeers,server_certificate_der=cert,server_certificate_sha256=certHash,
                    policy_document=input.Policy["document"],policy_signature=input.Policy["signature"],policy_public_key=input.Policy["publicKey"],policy_organization=input.OrganizationId,
                    production_authority=new{history=input.Policy["history"],trust_anchor=input.Policy["trustAnchor"],checkpoint=input.Policy["checkpoint"],trust_anchor_sha256=input.Policy["trustAnchorSha256"],profile_sha256=input.Policy["profileSha256"]},
                    policy_state=Path.Combine(directory,"policy.state"),policy_journal_key=Path.Combine(directory,"policy-journal.key"),listeners_file=Path.Combine(directory,"listeners.json"),identity_directory=(string?)null,
                    administration=new{port=controlPort,read_token_file=Path.Combine(directory,"read.token"),control_token_file=Path.Combine(directory,"control.token"),journal_file=Path.Combine(directory,"administration.journal")},
                    authentication=new{type="directory_broker",pipe_name=@"\\.\pipe\"+pipeName,token_file=Path.Combine(root,"engine-authentication.token"),broker_executable=executable,broker_executable_sha256=Convert.ToHexString(SHA256.HashData(executableFile))}};
                var configNode=System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.SerializeToUtf8Bytes(config,Json))!.AsObject();
                if(indexedCustody is not null)AddIndexedCustody(configNode,input.IndexedCustody!.PublicationDirectory,indexedCustody);
                if(input.AuthenticationType=="certificate")configNode["authentication"]=new System.Text.Json.Nodes.JsonObject{["type"]="certificate"};
                else configNode["authentication"]!["broker_executable_sha256"]=configNode["authentication"]!["broker_executable_sha256"]!.GetValue<string>().ToLowerInvariant();
                if(mixed)
                {
                    configNode["authentication"]!["type"]="mixed";
                    configNode["certificate_bind_ip"]=certificateBind.ToString();
                    configNode["certificate_port"]=input.CertificatePort!.Value;
                }
                if(input.ClientPki is not null)configNode["client_pki"]=new System.Text.Json.Nodes.JsonObject{["ca_der"]=input.ClientPki.CaPath,["base_crl_der"]=input.ClientPki.BaseCrlPath};
                if(input.OptionalDirectoryClientCertificate)configNode["optional_directory_client_certificate"]=true;
                byte[] configBytes=JsonSerializer.SerializeToUtf8Bytes(configNode,Json);Write(source,configBytes);
                JsonFile(ready,new{actor=who,reason,revision,requestSha256=requestHash,engineConfigSha256=Hash(configBytes),at=DateTimeOffset.UtcNow,
                    serviceInstalled=false,managedProtection=input.ManagedProtection});
                return Results.Json(new{ok=true,engineConfigPath=source,configurationPrepared=true,serviceInstalled=false,replayed=false});
            }finally{Gate.Release();}
        });
    }
}
