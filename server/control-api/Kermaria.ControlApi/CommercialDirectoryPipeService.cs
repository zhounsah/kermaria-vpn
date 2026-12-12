using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;
using Microsoft.Win32.SafeHandles;

// No listener exists until an administrator explicitly provisions the engine.
public sealed class CommercialDirectoryPipeService(string root, ConfigurationStore product,
    Func<HaRoleLease?>? localAccountAuthority = null, ILogger? logger = null,
    Func<PasswordNetworkGrant, DateTimeOffset, SignedNetworkGrant>? signPasswordGrant = null) : BackgroundService
{
    sealed record Settings(string PipeName,string EnginePath,string EngineSha256);
    static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(SafeProcessHandle process,uint access,out SafeAccessTokenHandle token);
    readonly SemaphoreSlim clients=new(8,8);
    readonly HashSet<Task> pending=[];
    Settings? ReadSettings()
    {
        string path=Path.Combine(root,"engine-authentication-pipe.json");if(!File.Exists(path))return null;
        StorageSecurity.Verify(path,true);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        if(file.Length is <2 or >4096)throw new InvalidDataException();
        using var doc=JsonDocument.Parse(file);ConfigurationStore.Unique(doc.RootElement);
        var s=doc.Deserialize<Settings>(Json)??throw new InvalidDataException();
        if(s.PipeName.Length is <1 or >120||s.PipeName.Any(c=>!char.IsAsciiLetterOrDigit(c)&&c is not('_' or '-' or '.'))||s.EngineSha256.Length!=64||!s.EngineSha256.All(Uri.IsHexDigit))throw new InvalidDataException();
        string release=Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))!;
        string expected=Path.Combine(release,"engine","kvp-server-production.exe");
        if(!Path.IsPathFullyQualified(s.EnginePath)||!s.EnginePath.Equals(expected,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
        StorageSecurity.Verify(s.EnginePath,false);
        // The expected executable is anchored in the signed immutable package manifest.
        string manifest=Path.Combine(release,"manifest.json");StorageSecurity.Verify(manifest,false);
        using var stream=new FileStream(manifest,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length>16777216)throw new InvalidDataException();
        using var manifestDoc=JsonDocument.Parse(stream);
        var pins=manifestDoc.RootElement.GetProperty("files").EnumerateArray().Where(f=>f.GetProperty("path").GetString()=="engine/kvp-server-production.exe").ToArray();
        if(pins.Length!=1||!string.Equals(pins[0].GetProperty("sha256").GetString(),s.EngineSha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
        return s;
    }
    static NamedPipeServerStream Listen(string name,bool first)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        acl.SetOwner(system);
        acl.AddAccessRule(new PipeAccessRule(system,PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(name,PipeDirection.InOut,9,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|(first?PipeOptions.FirstPipeInstance:PipeOptions.None),8192,4096,acl,HandleInheritability.None);
    }
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if(!OperatingSystem.IsWindows())return;
        NamedPipeServerStream? listener=null;Settings? active=null;
        try {
            while(!stoppingToken.IsCancellationRequested)
            {
                bool permit=false;
                try {
                    var settings=ReadSettings();
                    if(settings is null){listener?.Dispose();listener=null;active=null;await Task.Delay(1000,stoppingToken);continue;}
                    if(active!=settings){listener?.Dispose();listener=null;active=settings;}
                    // Keep a pending instance alive throughout idle periods. No timeout
                    // disposes the last instance, and the next listener is created
                    // while the accepted instance still owns the pipe namespace.
                    listener??=Listen(settings.PipeName,true);
                    await clients.WaitAsync(stoppingToken);permit=true;
                    using var wait=CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                    var accept=listener.WaitForConnectionAsync(wait.Token);
                    bool changed=false;
                    while(!accept.IsCompleted){await Task.WhenAny(accept,Task.Delay(1000,stoppingToken));if(ReadSettings()!=settings){changed=true;wait.Cancel();listener.Dispose();listener=null;break;}}
                    if(changed){try{await accept;}catch(OperationCanceledException){}catch(ObjectDisposedException){}active=null;continue;}
                    await accept;
                    var connection=listener??throw new InvalidOperationException("Pipe listener unavailable");listener=null;
                    try{listener=Listen(settings.PipeName,false);}catch{connection.Dispose();throw;}
                    var task=Serve(connection,settings,stoppingToken);permit=false;
                    lock(pending)pending.Add(task);
                    _=task.ContinueWith(completed=>{lock(pending)pending.Remove(completed);},TaskScheduler.Default);
                }catch(OperationCanceledException)when(stoppingToken.IsCancellationRequested){break;}
                catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException or System.Security.SecurityException){listener?.Dispose();listener=null;active=null;await Task.Delay(1000,stoppingToken);}
                finally{if(permit)clients.Release();}
            }
        }finally{listener?.Dispose();Task[] tasks;lock(pending)tasks=pending.ToArray();await Task.WhenAll(tasks);}
    }
    async Task Serve(NamedPipeServerStream pipe,Settings settings,CancellationToken stop)
    {
        byte[]? body=null;
        try {
            if(!OperatingSystem.IsWindows())return;
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out uint pid)||pid is 0 or >int.MaxValue)return;
            using var process=Process.GetProcessById((int)pid);
            if(!OpenProcessToken(process.SafeHandle,8,out var token))return;
            using(token)using(var identity=new WindowsIdentity(token.DangerousGetHandle()))if(identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid)!=true)return;
            string actual=process.MainModule?.FileName??"";if(!actual.Equals(settings.EnginePath,StringComparison.OrdinalIgnoreCase))return;
            using var image=new FileStream(actual,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(settings.EngineSha256)))return;
            using var firstByte=CancellationTokenSource.CreateLinkedTokenSource(stop);firstByte.CancelAfter(TimeSpan.FromSeconds(45));
            byte[] size=new byte[4];await pipe.ReadExactlyAsync(size,firstByte.Token);
            uint header=BinaryPrimitives.ReadUInt32BigEndian(size);
            if ((header & ~PasswordNetworkGrantPipe.LengthMask) == PasswordNetworkGrantPipe.Flag)
            {
                uint length = header & PasswordNetworkGrantPipe.LengthMask;
                if (signPasswordGrant is null || length is < 1 or > PasswordNetworkGrantPipe.MaximumLength) return;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(2));
                body = new byte[length];
                await pipe.ReadExactlyAsync(body, deadline.Token);
                byte[] response = PasswordNetworkGrantPipe.Issue(body, product, root, signPasswordGrant, TimeProvider.System,
                    out string decision);
                if (response.Length == 0)
                {
                    try { logger?.LogWarning("Password network grant refused: {Decision}", decision); }
                    catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException) { }
                }
                BinaryPrimitives.WriteUInt32BigEndian(size, (uint)response.Length);
                await pipe.WriteAsync(size, deadline.Token);
                if (response.Length != 0) await pipe.WriteAsync(response, deadline.Token);
                await pipe.FlushAsync(deadline.Token);
                return;
            }
            if ((header & 0x80000000u) == 0)
            {
                using var deadline=CancellationTokenSource.CreateLinkedTokenSource(stop);deadline.CancelAfter(TimeSpan.FromSeconds(20));
                if(header is <1 or >8192)return;
                body=new byte[header];await pipe.ReadExactlyAsync(body,deadline.Token);
                byte[] response=await CommercialDirectoryAuthenticationApi.VerifyPipeRequestLogged(body,product,root,localAccountAuthority,logger);
                if(response.Length>4096)return;
                BinaryPrimitives.WriteUInt32BigEndian(size,(uint)response.Length);
                await pipe.WriteAsync(size,deadline.Token);await pipe.WriteAsync(response,deadline.Token);await pipe.FlushAsync(deadline.Token);
                return;
            }
            await ServeAuthorizationFrames(pipe,header,product,root,localAccountAuthority,firstByte.Token);

        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException or System.ComponentModel.Win32Exception or System.Security.SecurityException or OperationCanceledException or InvalidOperationException){/* Fail closed; never log credential material. */}
        finally{if(body is not null)CryptographicOperations.ZeroMemory(body);pipe.Dispose();clients.Release();}
    }
    // Identity and image verification must be completed by the caller before entry.
    internal static async Task ServeAuthorizationFrames(Stream pipe, uint header, ConfigurationStore product,
        string root, Func<HaRoleLease?>? authority, CancellationToken lifetime)
    {
        byte[] size = new byte[4];
        while (true)
        {
            using var frame = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            frame.CancelAfter(TimeSpan.FromSeconds(20));
            uint count = header & 0x7fffffffu;
            if (count is < 1 or > 49152)
            {
                byte[] unavailable = CommercialDirectoryAuthenticationApi.UnavailableAuthorization();
                BinaryPrimitives.WriteUInt32BigEndian(size, (uint)unavailable.Length);
                await pipe.WriteAsync(size, frame.Token); await pipe.WriteAsync(unavailable, frame.Token); await pipe.FlushAsync(frame.Token);
                return;
            }
            byte[] body = new byte[count];
            byte[] response;
            try
            {
                await pipe.ReadExactlyAsync(body, frame.Token);
                response = await CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestAsync(body, product, root, authority, frame.Token);
            }
            finally { CryptographicOperations.ZeroMemory(body); }
            if (response.Length > 4096) return;
            BinaryPrimitives.WriteUInt32BigEndian(size, (uint)response.Length);
            await pipe.WriteAsync(size, frame.Token); await pipe.WriteAsync(response, frame.Token); await pipe.FlushAsync(frame.Token);
            await pipe.ReadExactlyAsync(size, frame.Token);
            header = BinaryPrimitives.ReadUInt32BigEndian(size);
            if ((header & 0x80000000u) == 0) return;
        }
    }

}
