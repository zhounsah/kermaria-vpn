using System.Net;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;

public static class CommercialControl
{
    public static void InitializeAdministrator(string directory,string administratorId)
    {
        if(!ProductConfiguration.Id(administratorId)||!Path.IsPathFullyQualified(directory))throw new InvalidDataException("Explicit administrator identity and absolute data directory required");
        StorageSecurity.EnsurePrivateDirectory(directory,machineOwned:true);
        string token=Path.Combine(directory,"administrator.token"),identity=Path.Combine(directory,"administrator.json");
        if(File.Exists(token)||File.Exists(identity))throw new InvalidDataException("Existing administrator state must not be reset by initial setup");
        static FileStream NewCredential(string path)
        {
            if(OperatingSystem.IsWindows())
            {
                return new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity());
            }
            return new FileStream(path,new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite});
        }
        using var file=NewCredential(token);
        byte[] bytes=System.Text.Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        file.Write(bytes);file.Flush(true);CryptographicOperations.ZeroMemory(bytes);
        using var actor=NewCredential(identity);
        JsonSerializer.Serialize(actor,new{administratorId});actor.Flush(true);
        if(!OperatingSystem.IsWindows()){File.SetUnixFileMode(token,UnixFileMode.UserRead|UnixFileMode.UserWrite);File.SetUnixFileMode(identity,UnixFileMode.UserRead|UnixFileMode.UserWrite);}
        Console.WriteLine("Local administrator security credential provisioned; no organization, hub, policy, network or module created.");
    }
    public static WebApplication Build(string[] args)
    {
        var builder=WebApplication.CreateBuilder(new WebApplicationOptions{Args=args,ContentRootPath=AppContext.BaseDirectory});
        string directory=builder.Configuration["data-dir"]??Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"KermariaVPN","Server");
        string? tokenPath=builder.Configuration["admin-token-file"];
        string? administratorId=builder.Configuration["administrator-id"];
        if(tokenPath is null&&File.Exists(Path.Combine(directory,"administrator.token")))
        {
            tokenPath=Path.Combine(directory,"administrator.token");
            using var identity=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory,"administrator.json")));
            administratorId=identity.RootElement.GetProperty("administratorId").GetString();
        }
        byte[]? credential=null;
        if(tokenPath is not null)
        {
            if(!ProductConfiguration.Id(administratorId))throw new InvalidDataException("Administrator identity required");
            StorageSecurity.Verify(tokenPath,true);
            if(!Path.IsPathFullyQualified(tokenPath)||(File.GetAttributes(tokenPath)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Explicit regular administrator credential file required");
            byte[] token=File.ReadAllBytes(tokenPath);if(token.Length is <32 or >256||token.Any(x=>x<33||x>126))throw new InvalidDataException("Administrator bearer credential must have32..256 printable non-whitespace bytes");
            credential=SHA256.HashData(token);CryptographicOperations.ZeroMemory(token);
        }
        // A loopback ephemeral management socket is not a VPN/network object.
        // An administrator may provide an explicit URL without recompilation.
        string url=builder.Configuration["management-url"]??"http://127.0.0.1:0";
        if(!Uri.TryCreate(url,UriKind.Absolute,out var uri)||uri.Scheme is not("http" or "https")||
            uri.Scheme=="http"&&!uri.IsLoopback)throw new InvalidDataException("Management requires HTTPS or loopback HTTP");
        builder.WebHost.UseUrls(url);
        string? consoleOrigin=builder.Configuration["console-origin"];
        if(consoleOrigin is not null&&(!Uri.TryCreate(consoleOrigin,UriKind.Absolute,out var originUri)||originUri.Scheme is not("http" or "https")||originUri.GetLeftPart(UriPartial.Authority)!=consoleOrigin))throw new InvalidDataException("Explicit console origin must be an HTTP(S) authority");
        if(builder.Configuration.GetValue<bool>("windows-service"))builder.Host.UseWindowsService(options=>options.ServiceName="KermariaVpnServerManagement");
        var store=new ConfigurationStore(directory);var registry=new ModuleRegistry();
        registry.RestoreConfiguredPackages(store.Read());
        builder.Services.AddSingleton(store);builder.Services.AddSingleton(registry);
        var app=builder.Build();
        app.Use(async(context,next)=>{
            context.Response.Headers.CacheControl="no-store";
            if(context.Request.Method is not("GET" or "HEAD")||context.Request.Path.StartsWithSegments("/api/v1/configuration")||context.Request.Path.StartsWithSegments("/api/v1/modules"))
            {
                string header=context.Request.Headers.Authorization.ToString();
                byte[] supplied=SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(header.StartsWith("Bearer ",StringComparison.Ordinal)?header[7..]:""));
                if(credential is null||!CryptographicOperations.FixedTimeEquals(supplied,credential)){context.Response.StatusCode=401;return;}
                if(context.Request.Headers.TryGetValue("Origin",out var origin)&&origin.ToString()!=context.Request.Scheme+"://"+context.Request.Host.Value&&origin.ToString()!=consoleOrigin){context.Response.StatusCode=403;return;}
            }
            try{await next(context);}catch(InvalidOperationException){context.Response.StatusCode=409;await context.Response.WriteAsJsonAsync(new{error="revision_or_module_state_conflict"});}catch(Exception e)when(e is InvalidDataException or IOException or JsonException or ArgumentException){context.Response.StatusCode=400;await context.Response.WriteAsJsonAsync(new{error="invalid_administrator_configuration"});}
        });
        app.MapGet("/api/v1/product",()=>new{productName="Kermaria VPN",configured=store.Read().Revision>0,administratorConfigured=credential is not null,dataAdmission="denied_until_independently_authorized_policy",networkObjectsCreatedAutomatically=false});
        app.MapGet("/api/v1/configuration",()=>Results.Json(store.Read()));
        app.MapPut("/api/v1/configuration",async(HttpContext context)=>{
            if(context.Request.ContentLength is null or >1048576)return Results.BadRequest(new{error="bounded_configuration_required"});
            using var memory=new MemoryStream();await context.Request.Body.CopyToAsync(memory,context.RequestAborted);
            if(memory.Length>1048576)return Results.BadRequest(new{error="bounded_configuration_required"});
            var next=ConfigurationStore.Parse(memory.ToArray());
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var revision))return Results.BadRequest(new{error="expected_revision_required"});
            string actor=administratorId!;string reason=context.Request.Headers["X-Change-Reason"].ToString();
            return Results.Json(registry.Reconfigure(store,next,revision,actor,reason));
        });
        app.MapPost("/api/v1/configuration/rollback/{revision:long}",(long revision,HttpContext context)=>{
            if(revision<0||!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest();
            return Results.Json(registry.Rollback(store,(ulong)revision,expected,administratorId!,context.Request.Headers["X-Change-Reason"].ToString()));
        });
        app.MapGet("/api/v1/modules",()=>store.Read().Modules.Select(x=>new{id=x.Id,version=x.Version,configured=x.Enabled,state=registry.State(x.Id)}));
        app.MapPost("/api/v1/modules/install",async(PackageManifest package,HttpContext context,CancellationToken stop)=>{
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            var result=await registry.InstallPackageAsync(store,package,expected,administratorId!,context.Request.Headers["X-Change-Reason"].ToString(),stop);
            return Results.Json(result);
        });
        app.MapDelete("/api/v1/modules/{id}/package",async(string id,HttpContext context,CancellationToken stop)=>{
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            var result=await registry.UninstallPackageAsync(store,id,expected,administratorId!,context.Request.Headers["X-Change-Reason"].ToString(),stop);
            return Results.Json(result);
        });
        app.MapPost("/api/v1/modules/{id}/activate",async(string id,CancellationToken stop)=>{await registry.ActivateAsync(store.Read,id,stop);return Results.Json(new{id,state=registry.State(id),nativeVpnTrafficQualified=false});});
        app.MapPost("/api/v1/modules/{id}/deactivate",async(string id,CancellationToken stop)=>{await registry.DeactivateAsync(store.Read,id,stop);return Results.Json(new{id,state=registry.State(id)});});
        app.UseDefaultFiles();app.UseStaticFiles();
        return app;
    }
}
