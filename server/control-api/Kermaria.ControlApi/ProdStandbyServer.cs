using System.Net;
using System.Security.Claims;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;

// Surface de production passive séparée du serveur LAB_ONLY et de ses routes de mutation.
internal sealed record ProdStandbyConfig(string Schema, string Mode, int Port, string WebOrigin,
    string AllowedAdminGroupSid, bool EnableVpn, bool EnableProviderActivation,
    bool EnableRouting, bool EnableMachineEndpoint)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 4
    };

    internal static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "KermariaVPNProdStandby", "ControlApi");
    internal static string ConfigPath => Path.Combine(Root, "service.json");
    internal static string AuditPath => Path.Combine(Root, "audit", "api-audit.jsonl");

    internal static ProdStandbyConfig Load() => Load(Root, UpdateStorageProtection.CheckDirectory,
        UpdateStorageProtection.CheckFile);

    internal static ProdStandbyConfig Load(string root, Action<string> checkDirectory, Action<string> checkFile)
    {
        checkDirectory(root);
        var path = Path.Combine(root, "service.json");
        checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Configuration PROD_STANDBY invalide.");
        using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 4 });
        UpdateStore.NoDuplicates(document.RootElement);
        var config = document.Deserialize<ProdStandbyConfig>(Json) ?? throw new InvalidDataException("Configuration absente.");
        config.Validate();
        return config;
    }

    internal void Validate()
    {
        if (Schema != "kermaria-prod-standby-v1" || Mode != "PROD_STANDBY" || Port != 5089 ||
            WebOrigin != "http://127.0.0.1:5089" || AllowedAdminGroupSid != "S-1-5-32-544" ||
            EnableVpn || EnableProviderActivation || EnableRouting || EnableMachineEndpoint)
            throw new InvalidDataException("Configuration passive ou droits administratifs invalides.");
    }
}

internal static class ProdStandbyAudit
{
    internal static bool TryWrite(string action, string result, string actor, string correlation)
    {
        try
        {
            UpdateStorageProtection.CheckDirectory(Path.GetDirectoryName(ProdStandbyConfig.AuditPath)!);
            UpdateStorageProtection.CheckFile(ProdStandbyConfig.AuditPath);
            var line = JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "PROD_STANDBY",
                action, result, actor, correlation }) + "\n";
            using var stream = new FileStream(ProdStandbyConfig.AuditPath, FileMode.Append, FileAccess.Write,
                FileShare.Read, 4096, FileOptions.WriteThrough);
            var bytes = Encoding.UTF8.GetBytes(line);
            stream.Write(bytes);
            stream.Flush(true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return false;
        }
    }

    internal static void TryRecordStartupFailure(Exception exception)
    {
        // Type uniquement : aucun secret ou chemin de configuration dans les diagnostics.
        TryWrite("service.start", exception.GetType().Name, "SYSTEM", Guid.NewGuid().ToString("N"));
    }
}

[SupportedOSPlatform("windows")]
internal static class ProdStandbyServer
{
    internal static bool IsAllowed(ClaimsPrincipal principal, string groupSid)
    {
        if (principal.Identity is not WindowsIdentity identity || !identity.IsAuthenticated || identity.User is null)
            return false;
        return new WindowsPrincipal(identity).IsInRole(new SecurityIdentifier(groupSid));
    }

    internal static WebApplication Build(ProdStandbyConfig config, bool windowsService = false)
    {
        config.Validate();
        UpdateStorageProtection.CheckDirectory(ProdStandbyConfig.Root);
        UpdateStorageProtection.CheckDirectory(Path.GetDirectoryName(ProdStandbyConfig.AuditPath)!);
        UpdateStorageProtection.CheckFile(ProdStandbyConfig.AuditPath);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], ContentRootPath = AppContext.BaseDirectory });
        if (windowsService) builder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnControlApiProdStandby");
        builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, config.Port);
            options.Limits.MaxRequestBodySize = 0;
        });
        var app = builder.Build();
        app.UseAuthentication();
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'";
            var correlation = Guid.NewGuid().ToString("N");
            var local = context.Connection.LocalIpAddress is not null && IPAddress.IsLoopback(context.Connection.LocalIpAddress) &&
                context.Connection.RemoteIpAddress is not null && IPAddress.IsLoopback(context.Connection.RemoteIpAddress) &&
                context.Request.Host.Value == $"127.0.0.1:{config.Port}";
            var actor = context.User.Identity is WindowsIdentity identity && identity.User is not null ? identity.User.Value : "anonymous";
            var allowed = local && IsAllowed(context.User, config.AllowedAdminGroupSid);
            var action = context.Request.Path.Value ?? "/";
            if (!ProdStandbyAudit.TryWrite(action, !local ? "local_denied" : !allowed ? "auth_denied" :
                    !HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method) ? "method_denied" : "accepted", actor, correlation))
            { context.Response.StatusCode = 503; return; }
            if (!local) { context.Response.StatusCode = 403; return; }
            if (!allowed) { await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme); return; }
            if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
            { context.Response.StatusCode = 405; return; }
            await next(context);
        });

        var webRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot-prod-standby");
        app.MapGet("/", () => Results.File(Path.Combine(webRoot, "index.html"), "text/html; charset=utf-8"));
        app.MapGet("/standby.js", () => Results.File(Path.Combine(webRoot, "standby.js"), "text/javascript; charset=utf-8"));
        app.MapGet("/standby.css", () => Results.File(Path.Combine(webRoot, "standby.css"), "text/css; charset=utf-8"));
        app.MapGet("/api/v1/health", () => Results.Ok(new { mode = "PROD_STANDBY", apiState = "available",
            vpnState = "disabled", providerActivation = "disabled", routing = "disabled", machineEndpoint = "disabled" }));
        app.MapGet("/api/v1/capabilities", () => Results.Ok(new { mode = "PROD_STANDBY", role = "local-admin",
            permissions = new[] { "observe", "audit.read" }, vpnEnabled = false, machineEndpointEnabled = false }));
        app.MapGet("/api/v1/audit", () => Results.Ok(new { mode = "PROD_STANDBY",
            entries = File.ReadLines(ProdStandbyConfig.AuditPath).TakeLast(100).Select(line => JsonSerializer.Deserialize<JsonElement>(line)).ToArray() }));
        app.Lifetime.ApplicationStarted.Register(() => { ProdStandbyAudit.TryWrite("service.start", "running", "SYSTEM", Guid.NewGuid().ToString("N")); });
        app.Lifetime.ApplicationStopping.Register(() => { ProdStandbyAudit.TryWrite("service.stop", "stopping", "SYSTEM", Guid.NewGuid().ToString("N")); });
        return app;
    }
}
