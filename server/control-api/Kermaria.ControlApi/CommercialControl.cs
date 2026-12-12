using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.Extensions.Hosting.WindowsServices;

public static class CommercialControl
{
    public static X509Certificate2 ManagementCertificate(string pin)
    {
        if(!OperatingSystem.IsWindows()||pin is not {Length:64}||!pin.All(Uri.IsHexDigit))throw new InvalidDataException("Windows machine certificate SHA-256 required");
        using var store=new X509Store(StoreName.My,StoreLocation.LocalMachine);store.Open(OpenFlags.ReadOnly|OpenFlags.OpenExistingOnly);
        var matches=store.Certificates.Cast<X509Certificate2>().Where(c=>string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256),pin,StringComparison.OrdinalIgnoreCase)).ToArray();
        if(matches.Length!=1)throw new InvalidDataException("Management certificate not found uniquely in LocalMachine/My");
        var cert=matches[0];var now=DateTime.UtcNow;
        if(!cert.HasPrivateKey||now<cert.NotBefore.ToUniversalTime()||now>cert.NotAfter.ToUniversalTime()||
            !cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(x=>x.EnhancedKeyUsages.Cast<Oid>().Any(oid=>oid.Value=="1.3.6.1.5.5.7.3.1")))
        {cert.Dispose();throw new InvalidDataException("Management certificate requires private key, valid dates and Server Authentication EKU");}
        return cert;
    }
    public static void ConfigureManagementFromStandardInput()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Windows administrator required");
        using var identity=WindowsIdentity.GetCurrent();
        if(identity.User is null||!identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)&&!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))throw new UnauthorizedAccessException("Elevated local administrator or SYSTEM required");
        using var input=Console.OpenStandardInput();using var data=new MemoryStream();byte[] buffer=new byte[4097];int read;
        while((read=input.Read(buffer,0,buffer.Length))>0){data.Write(buffer,0,read);if(data.Length>16384)throw new InvalidDataException("Management request too large");}
        using var doc=JsonDocument.Parse(data.ToArray());var root=doc.RootElement;
        if(root.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("JSON object required");
        var allowed=new HashSet<string>(StringComparer.Ordinal){"dataDirectory","url","serverCertificateSha256","expectedCurrentUrl","reason","allowedRemoteNetworks"};var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(var item in root.EnumerateObject())if(!allowed.Contains(item.Name)||!seen.Add(item.Name))throw new InvalidDataException("Unknown or duplicate management property");
        string Required(string name)=>root.TryGetProperty(name,out var v)&&v.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(v.GetString())?v.GetString()!:throw new InvalidDataException("Missing "+name);
        string dir=Required("dataDirectory"),url=Required("url"),pin=Required("serverCertificateSha256"),expected=Required("expectedCurrentUrl"),reason=Required("reason");
        string[]? networks=null;
        if(root.TryGetProperty("allowedRemoteNetworks",out var n)&&n.ValueKind!=JsonValueKind.Null)
        {if(n.ValueKind!=JsonValueKind.Array||n.GetArrayLength()>128||n.EnumerateArray().Any(x=>x.ValueKind!=JsonValueKind.String))throw new InvalidDataException("Invalid allowed networks");networks=n.EnumerateArray().Select(x=>x.GetString()!).ToArray();}
        if(!AdministratorAccess.ValidEndpoint(url,pin,networks))throw new InvalidDataException("Invalid HTTPS management endpoint or allowed networks");
        using var cert=ManagementCertificate(pin);
        AdministratorAccess.ConfigureManagement(dir,url,pin,expected,reason,networks,identity.User.Value);
        Console.WriteLine("Management configuration updated; restart required. Existing credentials preserved.");
    }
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
        var access=AdministratorAccess.Load(directory);
        bool standaloneIpsec=builder.Configuration.GetValue<bool>("standalone-ipsec-console");
        var configurationHa = ConfigurationStore.IsHaManaged(directory) ? CommercialHaConfiguration.Load(directory) : null;
        if (configurationHa is not null && (standaloneIpsec || WindowsHaStorage.Settings(directory) is not null ||
            WindowsHaStorage.Ownership(directory, null) is not null))
            throw new InvalidDataException("Conflicting HA or standalone IPsec configuration.");
        var ipsecConsole = standaloneIpsec ? new WindowsLocalIpsecRuntime(directory, EngineProvisionApi.RunPolicyAuthority) : null;
        if (standaloneIpsec && (access is null || ipsecConsole?.OwnedByConsole(true) != true))
            throw new InvalidDataException("Standalone IPsec requires Windows registration and administrator authentication");
        string cookieName=standaloneIpsec?"kermaria_ipsec_admin":"kermaria_admin";
        string? tokenPath=builder.Configuration["admin-token-file"];
        string? administratorId=access?.AdministratorId??builder.Configuration["administrator-id"];
        if(access is null&&tokenPath is null&&File.Exists(Path.Combine(directory,"administrator.token")))
        {
            tokenPath=Path.Combine(directory,"administrator.token");
            using var identity=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory,"administrator.json")));
            administratorId=identity.RootElement.GetProperty("administratorId").GetString();
        }
        byte[]? credential=null;
        if(access is null&&tokenPath is not null)
        {
            if(!ProductConfiguration.Id(administratorId))throw new InvalidDataException("Administrator identity required");
            StorageSecurity.Verify(tokenPath,true);
            if(!Path.IsPathFullyQualified(tokenPath)||(File.GetAttributes(tokenPath)&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Explicit regular administrator credential file required");
            byte[] token=File.ReadAllBytes(tokenPath);if(token.Length is <32 or >256||token.Any(x=>x<33||x>126))throw new InvalidDataException("Administrator bearer credential must have32..256 printable non-whitespace bytes");
            credential=SHA256.HashData(token);CryptographicOperations.ZeroMemory(token);
        }
        // A loopback ephemeral management socket is not a VPN/network object.
        // An administrator may provide an explicit URL without recompilation.
        string url=(standaloneIpsec?builder.Configuration["management-url"]:access?.ManagementUrl??builder.Configuration["management-url"])??"http://127.0.0.1:0";
        if(!Uri.TryCreate(url,UriKind.Absolute,out var uri)||uri.Scheme is not("http" or "https")||
            uri.Scheme=="http"&&!uri.IsLoopback)throw new InvalidDataException("Management requires HTTPS or loopback HTTP");
        if (standaloneIpsec && (uri.Scheme != "http" || uri.Host != "127.0.0.1" || uri.Port == 0))
            throw new InvalidDataException("Standalone IPsec requires an explicit IPv4 loopback endpoint");
        string managementAuthority=uri.GetLeftPart(UriPartial.Authority);
        if(uri.Scheme=="https")
        {
            if(access is null||!AdministratorAccess.ValidEndpoint(access.ManagementUrl,access.ServerCertificateSha256,access.AllowedRemoteNetworks))throw new InvalidDataException("HTTPS requires persisted pinned management configuration");
            var certificate=ManagementCertificate(access.ServerCertificateSha256!);
            builder.WebHost.ConfigureKestrel(options=>options.ConfigureHttpsDefaults(https=>{https.ServerCertificate=certificate;https.SslProtocols=SslProtocols.Tls12|SslProtocols.Tls13;}));
            builder.Services.AddSingleton(certificate);
        }
        string? consoleOrigin=builder.Configuration["console-origin"];
        if(consoleOrigin is not null&&(!Uri.TryCreate(consoleOrigin,UriKind.Absolute,out var originUri)||originUri.Scheme is not("http" or "https")||originUri.GetLeftPart(UriPartial.Authority)!=consoleOrigin))throw new InvalidDataException("Explicit console origin must be an HTTP(S) authority");
        if(builder.Configuration.GetValue<bool>("windows-service"))
            builder.Host.UseWindowsService(options=>options.ServiceName=standaloneIpsec?"KermariaVpnSiteToSiteManagement":"KermariaVpnServerManagement");
        CommercialConfigurationAuthority? configurationAuthority = null;
        var store=new ConfigurationStore(directory, configurationHa is null ? null : () => configurationAuthority?.Lease);
        CommercialNativeBrokerHost? nativeBroker = null;
        string? nativeBrokerFailure = null;
        try { nativeBroker = CommercialNativeBrokerHost.Load(directory, store, uri, standaloneIpsec); }
        catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error))
        { nativeBrokerFailure = error.GetType().Name; }
        var passwordGrantSigner = new PasswordNetworkGrantSigner(directory, nativeBroker, nativeBroker is not null || nativeBrokerFailure is not null);
        if (nativeBroker is null)
        {
            builder.WebHost.UseUrls(url);
            CommercialManagementListener.ExcludeReservedStatusPort(builder.Services, uri,
                () => EngineProvisionApi.ReadReservedStatusPort(directory));
        }
        else nativeBroker.Configure(builder);
        var registry=new ModuleRegistry();
        if (configurationHa is not null)
        {
            var controller = new CommercialConfigurationAuthority(directory, configurationHa, store);
            configurationAuthority = controller;
            builder.Services.AddHostedService(_ => controller);
        }
        builder.Services.AddSingleton(store);builder.Services.AddSingleton(registry);
        var windowsHa = standaloneIpsec || configurationAuthority is not null ? null : new EngineProvisionApi.WindowsHaController(directory);
        if (windowsHa is not null)
        {
            registry.RestoreConfiguredPackages(store.Read());
            builder.Services.AddHostedService(services=>new CommercialDirectoryPipeService(directory,store,
                logger: services.GetRequiredService<ILoggerFactory>().CreateLogger<CommercialDirectoryPipeService>(),
                signPasswordGrant: passwordGrantSigner.Sign));
            builder.Services.AddHostedService(_ => windowsHa);
            if (OperatingSystem.IsWindows())
            {
                if (builder.Configuration.GetValue<bool>("windows-service") && WindowsServiceHelpers.IsWindowsService())
                {
                    builder.Services.AddSingleton(services => new EngineProvisionApi.EngineStartupService(directory, store,
                        () => administratorId, services.GetRequiredService<IHostApplicationLifetime>(),
                        services.GetRequiredService<ILogger<EngineProvisionApi.EngineStartupService>>()));
                    builder.Services.AddHostedService(services => services.GetRequiredService<EngineProvisionApi.EngineStartupService>());
                }
                builder.Services.AddSingleton(services => new CommercialAutomaticRenewalService(directory, store,
                    () => administratorId, services.GetRequiredService<ILogger<CommercialAutomaticRenewalService>>()));
                builder.Services.AddHostedService(services => services.GetRequiredService<CommercialAutomaticRenewalService>());
            }
        }
        if (configurationAuthority is { ReplicatesLocalHubAccounts: true } localAccountAuthority)
            builder.Services.AddHostedService(services => new CommercialDirectoryPipeService(directory, store, () => localAccountAuthority.Lease, services.GetRequiredService<ILoggerFactory>().CreateLogger<CommercialDirectoryPipeService>()));
        WebApplication app;
        try { app=builder.Build(); }
        catch { nativeBroker?.Dispose(); throw; }
        nativeBroker?.Bind(app);
        if (nativeBrokerFailure is not null)
            app.Logger.LogWarning("Configured native broker was not started ({FailureType})", nativeBrokerFailure);
        var sessions=new Dictionary<string,DateTimeOffset>();
        var attempts=new Queue<DateTimeOffset>();
        var loginGate=new SemaphoreSlim(1,1);
        app.Use(async(context,next)=>{
            context.Response.Headers.CacheControl="no-store";
            if(access is not null&&uri.Scheme=="https"&&!AdministratorAccess.RemoteAllowed(context.Connection.RemoteIpAddress,access.AllowedRemoteNetworks)){context.Response.StatusCode=403;return;}
            bool login=context.Request.Method=="POST"&&string.Equals(context.Request.Path.Value,"/api/v1/admin/login",StringComparison.Ordinal);
            bool haPeer=context.Request.Method=="POST"&&string.Equals(context.Request.Path.Value,"/internal/ha/v1/ownership",StringComparison.Ordinal);
            bool mutation=context.Request.Method is not("GET" or "HEAD");
            if(access is not null&&!string.Equals(context.Request.Scheme+"://"+context.Request.Host.Value,managementAuthority,StringComparison.OrdinalIgnoreCase)){context.Response.StatusCode=403;return;}
            if(mutation&&!haPeer&&access is not null&&(!context.Request.Headers.TryGetValue("Origin",out var requestOrigin)||!string.Equals(requestOrigin.ToString(),managementAuthority,StringComparison.OrdinalIgnoreCase))){context.Response.StatusCode=403;return;}
            if(!login&&!haPeer&&(mutation||context.Request.Path.StartsWithSegments("/api/v1/admin")||context.Request.Path.StartsWithSegments("/api/v1/configuration")||context.Request.Path.StartsWithSegments("/api/v1/modules")||context.Request.Path.StartsWithSegments("/api/v1/identities")||context.Request.Path.StartsWithSegments("/api/v1/local-hub-accounts")||context.Request.Path.StartsWithSegments("/api/v1/engine-connection")||context.Request.Path.StartsWithSegments("/api/v1/engine-setup")||context.Request.Path.StartsWithSegments("/api/v1/hubs")||context.Request.Path.StartsWithSegments("/api/v1/directory-authentication")||context.Request.Path.StartsWithSegments("/api/v1/administration")||context.Request.Path.StartsWithSegments("/api/v1/policy-authoring")||context.Request.Path.StartsWithSegments("/api/v1/site-to-site")||context.Request.Path.StartsWithSegments("/api/v1/ha")))
            {
                bool authorized=false;
                if(access is not null&&context.Request.Cookies.TryGetValue(cookieName,out var session))
                    lock(sessions){authorized=sessions.TryGetValue(session,out var expires)&&expires>DateTimeOffset.UtcNow;if(!authorized)sessions.Remove(session);}
                else if(access is null&&credential is not null)
                {
                    string header=context.Request.Headers.Authorization.ToString();
                    byte[] supplied=SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(header.StartsWith("Bearer ",StringComparison.Ordinal)?header[7..]:""));
                    authorized=CryptographicOperations.FixedTimeEquals(supplied,credential);
                }
                if(!authorized){context.Response.StatusCode=401;return;}
                if(access is null&&context.Request.Headers.TryGetValue("Origin",out var origin)&&origin.ToString()!=context.Request.Scheme+"://"+context.Request.Host.Value&&origin.ToString()!=consoleOrigin){context.Response.StatusCode=403;return;}
            }
            try{
                if (configurationAuthority is null && mutation && !login &&
                    !string.Equals(context.Request.Path.Value,"/api/v1/admin/logout",StringComparison.Ordinal) &&
                    store.RequiresAuthority())
                {
                    context.Response.StatusCode=503;
                    await context.Response.WriteAsJsonAsync(new{error="configuration_authority_restart_required"});
                    return;
                }
                await next(context);
            }
            catch(ConfigurationAuthorityUnavailableException)
            {
                context.Response.StatusCode=409;
                await context.Response.WriteAsJsonAsync(new{error="configuration_authority_unavailable"});
            }
            catch(InvalidOperationException){context.Response.StatusCode=409;await context.Response.WriteAsJsonAsync(new{error="revision_or_module_state_conflict"});}catch(Exception e)when(e is InvalidDataException or IOException or JsonException or ArgumentException){context.Response.StatusCode=400;await context.Response.WriteAsJsonAsync(new{error=e is InvalidDataException&&e.Message is ("Invalid audit reason encoding" or "Explicit audit reason required")?"invalid_audit_reason":"invalid_administrator_configuration"});}
        });
        app.MapPost("/api/v1/admin/login",async(HttpContext context)=>{
            if(access is null)return Results.Unauthorized();
            if(context.Request.ContentLength is null or <1 or >4096)return Results.BadRequest();
            lock(attempts){var now=DateTimeOffset.UtcNow;while(attempts.Count>0&&now-attempts.Peek()>TimeSpan.FromMinutes(1))attempts.Dequeue();if(attempts.Count>=10)return Results.StatusCode(429);attempts.Enqueue(now);}
            try
            {
                using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(5));
                using var limited=new MemoryStream();byte[] buffer=new byte[4097];int total=0,read;
                while((read=await context.Request.Body.ReadAsync(buffer.AsMemory(total,buffer.Length-total),deadline.Token))>0){total+=read;if(total>4096)return Results.BadRequest();}
                limited.Write(buffer,0,total);limited.Position=0;
                using var json=await JsonDocument.ParseAsync(limited,cancellationToken:deadline.Token);
                if(json.RootElement.ValueKind!=JsonValueKind.Object||!json.RootElement.TryGetProperty("username",out var name)||name.ValueKind!=JsonValueKind.String||!json.RootElement.TryGetProperty("password",out var pass)||pass.ValueKind!=JsonValueKind.String)return Results.BadRequest();
                string username=name.GetString()??"",password=pass.GetString()??"";
                if(username.Length>128||password.Length is <12 or >128)return Results.Unauthorized();
                if(!await loginGate.WaitAsync(0,context.RequestAborted))return Results.StatusCode(429);
                try
                {
                byte[] derived=Rfc2898DeriveBytes.Pbkdf2(password,Convert.FromBase64String(access.Salt),access.Iterations,HashAlgorithmName.SHA256,32);
                bool valid=CryptographicOperations.FixedTimeEquals(derived,Convert.FromBase64String(access.PasswordHash));CryptographicOperations.ZeroMemory(derived);
                if(!valid||!string.Equals(username,access.AdministratorId,StringComparison.Ordinal))return Results.Unauthorized();
                string session=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));var expiry=DateTimeOffset.UtcNow.AddMinutes(15);
                lock(sessions){foreach(var expired in sessions.Where(x=>x.Value<=DateTimeOffset.UtcNow).Select(x=>x.Key).ToArray())sessions.Remove(expired);if(sessions.Count>=128)return Results.StatusCode(429);sessions.Add(session,expiry);}
                context.Response.Cookies.Append(cookieName,session,new CookieOptions{HttpOnly=true,Secure=context.Request.IsHttps,SameSite=SameSiteMode.Strict,Path="/",Expires=expiry,IsEssential=true});
                return Results.Ok(new{authenticated=true});
                }
                finally{loginGate.Release();}
            }
            catch(OperationCanceledException) when(!context.RequestAborted.IsCancellationRequested){return Results.StatusCode(StatusCodes.Status408RequestTimeout);}
            catch(JsonException){return Results.BadRequest();}
        });
        app.MapGet("/api/v1/admin/session",()=>Results.Json(new
        {
            authenticated = true,
            administratorId,
            role = "admin",
            authenticationMode = access is not null ? "password" : "legacy_token",
            haAdministrationMode = configurationAuthority is not null ? "configuration-history" :
                windowsHa is not null ? "windows-engine" : "unavailable",
            ingressVipAdministrationEnabled = configurationAuthority?.ManagesIngressVip == true,
            engineAdmissionMaintenanceEnabled = ipsecConsole is null,
            ingressPreferenceAdministrationEnabled = ipsecConsole is null,
            ingressRuntimeObservationEnabled = ipsecConsole is null
        }));
        app.MapPost("/api/v1/admin/logout",(HttpContext context)=>{if(context.Request.Cookies.TryGetValue(cookieName,out var session))lock(sessions)sessions.Remove(session);context.Response.Cookies.Delete(cookieName,new CookieOptions{Path="/",Secure=context.Request.IsHttps,SameSite=SameSiteMode.Strict,HttpOnly=true});return Results.Ok(new{authenticated=false});});
        app.MapGet("/api/v1/product",()=>new{productName="Kermaria VPN",configured=store.Read().Revision>0,administratorConfigured=access is not null||credential is not null,authenticationMode=access is not null?"password":credential is not null?"legacy_token":"unconfigured",dataAdmission="denied_until_independently_authorized_policy",networkObjectsCreatedAutomatically=false,standaloneIpsec});
        if (ipsecConsole is not null)
        {
            CommercialSiteToSiteApi.Map(app,store,directory,()=>administratorId!,EngineProvisionApi.RunPolicyAuthority,ipsecConsole.Handles);
            app.MapGet("/api/v1/configuration", () =>
            {
                var current = store.Read();
                var empty = Array.Empty<object>();
                return Results.Json(new
                {
                    schemaVersion = current.SchemaVersion, revision = current.Revision,
                    organizations = current.Organizations.Where(o => ipsecConsole.Handles(o.Id)).ToArray(),
                    addressPools = empty, hubs = empty, routes = empty, acl = empty, transports = empty,
                    modules = empty, pkiProviders = empty, trustAnchors = empty
                });
            });
            app.UseDefaultFiles();
            app.UseStaticFiles();
            return app;
        }
        EngineProvisionApi.MapAdmissionMaintenance(app,directory,()=>administratorId!);
        MapConfiguration(app,store,registry,()=>administratorId!,configurationAuthority);
        if (configurationAuthority is not null)
        {
            configurationAuthority.Map(app,()=>administratorId!);
            EngineProvisionApi.MapIngressProvisioning(app,directory,()=>administratorId!);
            if (configurationAuthority.ReplicatesLocalHubAccounts)
                app.MapLocalHubAccounts(store, directory, () => administratorId!, configurationAuthority.CommitLocalHubAccounts);
            app.UseDefaultFiles();
            app.UseStaticFiles();
            return app;
        }
        app.MapCommercialIdentityApi(store,new HubIdentityDirectory(directory),()=>administratorId!);
        app.MapLocalHubAccounts(store,directory,()=>administratorId!);
        CommercialDirectoryAuthenticationApi.Map(app,store,directory,()=>administratorId!);
        CommercialRadiusApi.Map(app,store,directory,()=>administratorId!);
        CommercialSessionsApi.MapCommercialSessionsApi(app,store,directory,()=>administratorId!);
        CommercialEngineSetupApi.MapCommercialEngineSetupApi(app,store,directory,()=>administratorId!);
        EngineProvisionApi.Map(app,store,directory,()=>administratorId!);
        EngineProvisionApi.MapWindowsHa(app,windowsHa!,()=>administratorId!);
        EngineProvisionApi.MapPolicyTransitions(app,store,directory,()=>administratorId!);
        EngineProvisionApi.MapAutomaticRenewalStatus(app,directory,store,()=>administratorId!);
        EnginePreparationApi.Map(app,store,directory,()=>administratorId!);
        CommercialCertificateSelectionApi.Map(app,directory,()=>administratorId!);
        CommercialAdministrationApi.Map(app,store,directory,()=>administratorId!);
        EngineProvisionApi.MapNativeGateway(app,store,directory,()=>administratorId!);
        CommercialSiteToSiteApi.Map(app,store,directory,()=>administratorId!,EngineProvisionApi.RunPolicyAuthority);
        CommercialPolicyAuthoringApi.Map(app,store,Path.Combine(directory,"policy-authority"),()=>administratorId!,EngineProvisionApi.RunPolicyAuthority);
        CommercialPolicyAuthoringApi.MapLocalRights(app,store,directory,()=>administratorId!,EngineProvisionApi.RunPolicyAuthority);
        CommercialPolicyAuthoringApi.MapPasswordNetworkSigner(app,store,passwordGrantSigner,()=>administratorId!);
        CommercialPolicyAuthoringApi.MapHubProfileExport(app,store,directory,()=>administratorId!,EngineProvisionApi.RunPolicyAuthority,passwordGrantSigner);
        app.MapPost("/api/v1/configuration/export-legacy",(HttpContext context)=>{
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            return Results.Json(store.ExportLegacyHistory(expected,administratorId!,CommercialAuditReason.Read(context)));
        });
        app.MapGet("/api/v1/modules",()=>store.Read().Modules.Select(x=>new{id=x.Id,version=x.Version,configured=x.Enabled,state=registry.State(x.Id)}));
        // Only verified, registered implementations are offered as available modules.
        // A fresh installation has an empty catalog; no capability is fabricated.
        app.MapGet("/api/v1/modules/catalog",()=>registry.AvailableModules());
        app.MapPost("/api/v1/modules/inspect",async(HttpContext context,CancellationToken stop)=>{
            if(context.Request.ContentLength is null or <1 or >1048576)return Results.BadRequest(new{error="bounded_manifest_required"});
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            using var memory=new MemoryStream();
            await context.Request.Body.CopyToAsync(memory,stop);
            if(memory.Length>1048576)return Results.BadRequest(new{error="bounded_manifest_required"});
            using var doc=JsonDocument.Parse(memory.ToArray());ConfigurationStore.Unique(doc.RootElement);
            var package=doc.Deserialize<PackageManifest>(new JsonSerializerOptions{PropertyNamingPolicy=JsonNamingPolicy.CamelCase,UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow})??throw new InvalidDataException("Package manifest required");
            return Results.Json(await registry.InspectPackageAsync(store,package,expected,administratorId!,CommercialAuditReason.Read(context),stop));
        });
        app.MapPost("/api/v1/modules/install",async(PackageManifest package,HttpContext context,CancellationToken stop)=>{
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            var result=await registry.InstallPackageAsync(store,package,expected,administratorId!,CommercialAuditReason.Read(context),stop);
            return Results.Json(result);
        });
        app.MapDelete("/api/v1/modules/{id}/package",async(string id,HttpContext context,CancellationToken stop)=>{
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest(new{error="expected_revision_required"});
            var result=await registry.UninstallPackageAsync(store,id,expected,administratorId!,CommercialAuditReason.Read(context),stop);
            return Results.Json(result);
        });
        app.MapPost("/api/v1/modules/{id}/activate",async(string id,CancellationToken stop)=>{await registry.ActivateAsync(store.Read,id,stop);return Results.Json(new{id,state=registry.State(id),nativeVpnTrafficQualified=false});});
        app.MapPost("/api/v1/modules/{id}/deactivate",async(string id,CancellationToken stop)=>{await registry.DeactivateAsync(store.Read,id,stop);return Results.Json(new{id,state=registry.State(id)});});
        app.UseDefaultFiles();app.UseStaticFiles();
        return app;
    }

    private static void MapConfiguration(WebApplication app, ConfigurationStore store, ModuleRegistry registry,
        Func<string> actor, CommercialConfigurationAuthority? authority)
    {
        app.MapGet("/api/v1/configuration",()=>Results.Json(store.Read()));
        app.MapPut("/api/v1/configuration",async(HttpContext context)=>{
            if(context.Request.ContentLength is null or >1048576)return Results.BadRequest(new{error="bounded_configuration_required"});
            using var memory=new MemoryStream();await context.Request.Body.CopyToAsync(memory,context.RequestAborted);
            if(memory.Length>1048576)return Results.BadRequest(new{error="bounded_configuration_required"});
            if(!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var revision))return Results.BadRequest(new{error="expected_revision_required"});
            byte[] configuration = memory.ToArray();
            if (authority is { ForwardsPeerMutations: true })
                return await MutateConfigurationAsync(context, authority, actor(), revision, configuration, null);
            return Results.Json(registry.Reconfigure(store,ConfigurationStore.Parse(configuration),revision,actor(),CommercialAuditReason.Read(context)));
        });
        app.MapPost("/api/v1/configuration/rollback/{revision:long}",async(long revision,HttpContext context)=>{
            if(revision<0||!ulong.TryParse(context.Request.Headers.IfMatch.ToString(),out var expected))return Results.BadRequest();
            if (authority is { ForwardsPeerMutations: true })
                return await MutateConfigurationAsync(context, authority, actor(), expected, null, (ulong)revision);
            return Results.Json(registry.Rollback(store,(ulong)revision,expected,actor(),CommercialAuditReason.Read(context)));
        });
    }

    private static async Task<IResult> MutateConfigurationAsync(HttpContext context,
        CommercialConfigurationAuthority authority, string actor, ulong expected, byte[]? configuration,
        ulong? rollbackRevision)
    {
        string reason = CommercialAuditReason.Read(context);
        Guid operation;
        if (!context.Request.Headers.TryGetValue("Idempotency-Key", out var values)) operation = Guid.NewGuid();
        else if (values.Count != 1 || !Guid.TryParseExact(values[0], "D", out operation) ||
            operation == Guid.Empty || values[0] != operation.ToString("D"))
            return Results.BadRequest(new { error = "invalid_idempotency_key" });
        context.Response.Headers["Idempotency-Key"] = operation.ToString("D");
        var result = await authority.MutateAsync(operation, expected, actor, reason, configuration, rollbackRevision,
            context.RequestAborted);
        if (result is null)
            return Results.Json(new { error = "configuration_forwarding_unconfirmed", operationId = operation },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers["X-Configuration-Durability"] = "leader-local";
        context.Response.Headers["X-Configuration-Operation-Applied"] = result.Applied ? "true" : "false";
        return Results.Json(result.Configuration);
    }
}

// Kept in this linked source file because both commercial hosts explicitly compile it.
