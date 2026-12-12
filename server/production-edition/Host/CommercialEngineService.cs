using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.ServerTls;
using Microsoft.Win32.SafeHandles;

// A separately versioned local-administrator installation contract. This is
// deliberately independent of the historical target-receipt configuration.
internal sealed record CommercialHostConfig(string Schema,string EnginePath,string EngineSha256,
    string EngineConfig,string EngineConfigSha256,string SignerSha256,string ManifestPath,
    string ManifestSha256,string LogDirectory)
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true };
    private static bool Hash(string? value)=>value is {Length:64} && value.All(Uri.IsHexDigit);
    // Release directories may be readable by ordinary users, but must not be
    // writable, replaceable or redirected by them. Private data uses Protection.
    internal static void ReleaseDirectory(string path)
    {
        if(!ProductionConfig.Local(path)||new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed)throw new InvalidDataException("Local fixed release required");
        bool first=true;
        for(var d=new DirectoryInfo(path);d is not null;d=d.Parent){
            if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Release directory unavailable");
            var acl=d.GetAccessControl();
            bool Trusted(SecurityIdentifier sid)=>sid.IsWellKnown(WellKnownSidType.LocalSystemSid)||sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||(!first&&sid.Value=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
            if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!Trusted(owner)||new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0).DiscretionaryAcl is null)throw new InvalidDataException("Release owner invalid");
            var denied=FileSystemRights.Delete|FileSystemRights.DeleteSubdirectoriesAndFiles|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership;
            if(first)denied|=FileSystemRights.WriteData|FileSystemRights.AppendData|FileSystemRights.WriteAttributes|FileSystemRights.WriteExtendedAttributes;
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
                if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&(rule.FileSystemRights&denied)!=0&&!Trusted((SecurityIdentifier)rule.IdentityReference))throw new InvalidDataException("Release directory writable");
            first=false;
        }
    }
    internal static bool IsCommercial(string path)
    {
        if(!OperatingSystem.IsWindows()||!ProductionConfig.Local(path))throw new InvalidDataException("Local host configuration required");
        Protection.Directory(Path.GetDirectoryName(path)!);Protection.File(path,true);
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(f.Length is <2 or >16384)throw new InvalidDataException("Host configuration size invalid");
        using var d=JsonDocument.Parse(f);
        if(d.RootElement.ValueKind!=JsonValueKind.Object || d.RootElement.EnumerateObject().GroupBy(p=>p.Name,StringComparer.OrdinalIgnoreCase).Any(g=>g.Count()!=1))throw new InvalidDataException("Host configuration fields invalid");
        return d.RootElement.TryGetProperty("schema",out var s)&&s.GetString()=="kermaria-commercial-engine-host-v1";
    }
    internal static CommercialHostConfig Load(string path)
    {
        if(!IsCommercial(path))throw new InvalidDataException("Commercial host configuration required");
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        var c=JsonSerializer.Deserialize<CommercialHostConfig>(f,Options)??throw new InvalidDataException("Host configuration required");
        if(c.Schema!="kermaria-commercial-engine-host-v1" || !ProductionConfig.Local(c.EnginePath) || !ProductionConfig.Local(c.EngineConfig) ||
           !ProductionConfig.Local(c.ManifestPath) || !ProductionConfig.Local(c.LogDirectory) || !Hash(c.EngineSha256) || !Hash(c.EngineConfigSha256) ||
           !Hash(c.ManifestSha256) || !Hash(c.SignerSha256))throw new InvalidDataException("Host configuration invalid");
        string release=Path.GetDirectoryName(Path.GetDirectoryName(c.EnginePath)!)!;
        if(!string.Equals(c.EnginePath,Path.Combine(release,"engine","kvp-server-production.exe"),StringComparison.OrdinalIgnoreCase) ||
           !string.Equals(c.ManifestPath,Path.Combine(release,"manifest.json"),StringComparison.OrdinalIgnoreCase) ||
           c.EngineConfig.StartsWith(release.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase) ||
           c.LogDirectory.StartsWith(release.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Host paths invalid");
        foreach(string file in new[]{c.EnginePath,c.EngineConfig,c.ManifestPath,Path.Combine(release,"manifest.p7s")}) {
            if(file==c.EngineConfig)Protection.Directory(Path.GetDirectoryName(file)!);
            else ReleaseDirectory(Path.GetDirectoryName(file)!);
            Protection.File(file,file==c.EngineConfig);
        }
        Protection.Directory(c.LogDirectory);
        return c;
    }
    internal void VerifyManifest()
    {
        using var m=VerifiedBinary.OpenHash(ManifestPath,ManifestSha256);
        if(m.Length is <2 or >67108864)throw new InvalidDataException("Manifest size invalid");
        var bytes=new byte[(int)m.Length];m.ReadExactly(bytes);
        using var s=new FileStream(Path.Combine(Path.GetDirectoryName(ManifestPath)!,"manifest.p7s"),FileMode.Open,FileAccess.Read,FileShare.Read);
        if(s.Length is <1 or >1048576)throw new InvalidDataException("Manifest signature invalid");
        var encoded=new byte[(int)s.Length];s.ReadExactly(encoded);
        var cms=new SignedCms(new ContentInfo(bytes),true);cms.Decode(encoded);cms.CheckSignature(true);
        if(cms.SignerInfos.Count!=1 || cms.SignerInfos[0].Certificate is not X509Certificate2 cert ||
           !CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.RawData),Convert.FromHexString(SignerSha256)))throw new InvalidDataException("Manifest signer invalid");
        using var chain=new X509Chain();chain.ChainPolicy.RevocationMode=X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag=X509RevocationFlag.ExcludeRoot;chain.ChainPolicy.UrlRetrievalTimeout=TimeSpan.FromSeconds(5);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));
        if(!chain.Build(cert))throw new InvalidDataException("Manifest chain invalid");
        using var json=JsonDocument.Parse(bytes);var root=json.RootElement;
        if(root.GetProperty("schema").GetString()!="kermaria-server-production-candidate-v1" ||
           root.GetProperty("scope").GetString()!="PRODUCTION_TARGET_CANDIDATE")throw new InvalidDataException("Manifest contract invalid");
        var matches=root.GetProperty("files").EnumerateArray().Where(x=>x.GetProperty("path").GetString()=="engine/kvp-server-production.exe").ToArray();
        if(matches.Length!=1 || !string.Equals(matches[0].GetProperty("sha256").GetString(),EngineSha256,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Engine manifest binding invalid");
        string host=Environment.ProcessPath??throw new InvalidDataException("Host executable unavailable");
        string expected=Path.Combine(Path.GetDirectoryName(ManifestPath)!,"host","Kermaria.ServerProduction.Host.exe");
        if(!string.Equals(host,expected,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Host path invalid");
        ReleaseDirectory(Path.GetDirectoryName(host)!);Protection.File(host);
        var hosts=root.GetProperty("files").EnumerateArray().Where(x=>x.GetProperty("path").GetString()=="host/Kermaria.ServerProduction.Host.exe").ToArray();
        if(hosts.Length!=1)throw new InvalidDataException("Host manifest binding invalid");
        string hostHash=hosts[0].GetProperty("sha256").GetString()??"";
        using var hostFile=VerifiedBinary.Open(host,hostHash,SignerSha256);
    }
}

internal sealed class CommercialEngineService(HostConfigurationPath path,IHostApplicationLifetime lifetime):IHostedService
{
    private Process? child; private SafeFileHandle? job; private FileStream? binary,config,stdout,stderr;
    private Task? output,error,monitor; private int stopping;
    public async Task StartAsync(CancellationToken stop)
    {
        try {
            var c=CommercialHostConfig.Load(path.Path);c.VerifyManifest();
            binary=VerifiedBinary.Open(c.EnginePath,c.EngineSha256,c.SignerSha256);
            config=VerifiedBinary.OpenHash(c.EngineConfig,c.EngineConfigSha256);
            RequireRightsCutoverBeforeStarting(path.Path);
            bool allowLocalPublication;
            using(var doc=JsonDocument.Parse(config)){
                allowLocalPublication = string.Equals(Path.GetFileName(c.EngineConfig), "engine.json", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(Path.GetFileName(Path.GetDirectoryName(c.EngineConfig)), "engine-provision", StringComparison.OrdinalIgnoreCase) &&
                    !doc.RootElement.GetProperty("production_authority").TryGetProperty("publication_directory", out _);
                if(doc.RootElement.GetProperty("mode").GetString()!="COMMERCIAL")throw new InvalidDataException("Commercial mode required");
                string dataRoot=Path.GetDirectoryName(Path.GetDirectoryName(path.Path)!)
                    ?? throw new InvalidDataException("Engine data directory required");
                var ha=WindowsHaStorage.Settings(dataRoot);
                var owner=WindowsHaStorage.Ownership(dataRoot,ha);
                if(!WindowsHaStorage.CanStart(ha,owner,doc.RootElement.GetProperty("bind_ip").GetString(),
                    WindowsHaStorage.StartPermitExists(owner)))
                    throw new InvalidDataException("Windows HA ownership does not permit this engine to start");
            }
            config.Position=0;
            stdout=Log(c.LogDirectory,"commercial-engine.stdout.log");stderr=Log(c.LogDirectory,"commercial-engine.stderr.log");
            var p=new ProcessStartInfo(c.EnginePath){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Path.GetDirectoryName(c.EngineConfig)!};
            foreach(string key in p.Environment.Keys.Where(k=>k.StartsWith("KVPN_",StringComparison.OrdinalIgnoreCase)).ToArray())p.Environment.Remove(key);
            p.ArgumentList.Add("--run-service");p.ArgumentList.Add(c.EngineConfig);
            job=Job.Create();child=Process.Start(p)??throw new IOException("Engine creation failed");
            try{Job.Assign(job,child);}catch{child.Kill(true);throw;}
            var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            output=child.StandardOutput.BaseStream.CopyToAsync(stdout);error=Pump(child.StandardError.BaseStream,stderr,ready);
            var exit=child.WaitForExitAsync();using var deadline=CancellationTokenSource.CreateLinkedTokenSource(stop);deadline.CancelAfter(TimeSpan.FromSeconds(30));
            var first=await Task.WhenAny(ready.Task,exit,output,error).WaitAsync(deadline.Token);
            if(first!=ready.Task||child.HasExited)throw new IOException("Engine readiness unavailable");
            await ready.Task;
            // Keep the exact configuration pinned through the child's verified
            // startup. Only then allow atomic on-disk policy pointer replacement.
            if (allowLocalPublication)
            {
                config.Dispose();
                config = null;
            }
            monitor = Monitor(exit);
        }catch{job?.Dispose();if(child is not null){try{await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));}catch{}}Cleanup();throw;}
    }

    // Restart Manager or SCM can start the host independently of the console.
    // An MSI rebind changes software ownership, but still points at the previous
    // policy. Only the verified rights cutover moves ownership away from that
    // binding and permits the engine to start.
    private static void RequireRightsCutoverBeforeStarting(string hostConfiguration)
    {
        string directory = Path.GetDirectoryName(hostConfiguration)
            ?? throw new InvalidDataException("Engine data directory required");
        if (!string.Equals(Path.GetFileName(directory), "engine-provision", StringComparison.OrdinalIgnoreCase)) return;
        using var owner = JsonDocument.Parse(IngressConfiguration.ReadProtected(Path.Combine(directory, "ownership.json")));
        string? operation = owner.RootElement.GetProperty("OperationId").GetString();
        if (!Guid.TryParseExact(operation, "N", out _))
            throw new InvalidDataException("Engine ownership operation invalid");
        string carried = Path.Combine(directory, "transition-" + operation, "rights-rebind.json");
        try { _ = File.GetAttributes(carried); }
        catch (FileNotFoundException) { return; }
        catch (DirectoryNotFoundException) { return; }
        throw new InvalidOperationException("The carried rights must be applied before restarting the engine.");
    }

    private static FileStream Log(string directory,string name)
    {
        string file=Path.Combine(directory,name);if(File.Exists(file))Protection.File(file,true);
        var stream=new FileStream(file,FileMode.Append,FileAccess.Write,FileShare.Read,4096,FileOptions.Asynchronous|FileOptions.WriteThrough);
        try{Protection.File(file,true);return stream;}catch{stream.Dispose();throw;}
    }
    private static async Task Pump(Stream source,Stream destination,TaskCompletionSource ready)
    {
        byte[] buffer=new byte[4096];var line=new List<byte>();int n;
        while((n=await source.ReadAsync(buffer))!=0){await destination.WriteAsync(buffer.AsMemory(0,n));await destination.FlushAsync();
            for(int i=0;i<n;i++)if(buffer[i]==10){try{using var d=JsonDocument.Parse(line.ToArray());var r=d.RootElement;
                if(r.GetProperty("event").GetString()=="ready" &&
                   (r.GetProperty("mode").GetString()=="TLS_CNG_COMMERCIAL" ||
                    (r.GetProperty("mode").GetString()=="ADMINISTRATION_ONLY" && r.GetProperty("reason").GetString()=="policy_expired")))ready.TrySetResult();
                }catch(JsonException){}catch(KeyNotFoundException){} line.Clear();
            }else if(line.Count<8192)line.Add(buffer[i]);else if(!ready.Task.IsCompleted)throw new InvalidDataException("Engine output too long");
        }
    }
    private async Task Monitor(Task exit){try{await await Task.WhenAny(exit,output!,error!);}catch{}if(Volatile.Read(ref stopping)==0){Environment.ExitCode=1;job?.Dispose();lifetime.StopApplication();}}
    public async Task StopAsync(CancellationToken stop)
    {
        Interlocked.Exchange(ref stopping,1);
        try{if(child is not null&&output is not null&&error is not null){async Task<int> Exit(){await child.WaitForExitAsync();return child.ExitCode;}
            await ChildProtocol.StopAsync(child.StandardInput.BaseStream,Exit(),Task.WhenAll(output,error),()=>job?.Dispose(),TimeSpan.FromSeconds(20),stop);}}
        finally{job?.Dispose();try{await Task.WhenAll(output??Task.CompletedTask,error??Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(2));}catch{}Cleanup();}
    }
    private void Cleanup(){child?.Dispose();binary?.Dispose();config?.Dispose();stdout?.Dispose();stderr?.Dispose();}
}
