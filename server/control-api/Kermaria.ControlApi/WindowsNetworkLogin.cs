using System.Security.Principal;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;

internal static class WindowsNetworkLogin
{
    internal const string Path="/api/v1/client/windows-network-grant";
    internal static bool IsKerberos(bool authenticated,bool system,string? package)=>authenticated&&!system&&string.Equals(package,"Kerberos",StringComparison.OrdinalIgnoreCase);
    internal static async Task Handle(HttpContext context,NetworkGrantAuthority? authority,LabState audit,string organization,string correlation,TimeProvider clock)
    {
        if(!context.Request.IsHttps || !HttpMethods.IsGet(context.Request.Method) ||
            context.Request.Headers["X-KVPN-Client"]!="1" || context.Request.Headers.ContainsKey("Origin") ||
            context.Request.Headers.ContainsKey("Cookie") || context.Request.Query.Count!=1 ||
            context.Request.Query["clientId"].Count!=1 || !LabSettings.ValidId(context.Request.Query["clientId"].ToString())) {
            context.Response.StatusCode=400;return;
        }
        var result=await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
        if(!result.Succeeded || result.Principal?.Identity?.IsAuthenticated!=true) {
            await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme);return;
        }
        var identity=result.Principal.Identity as WindowsIdentity;
        // Read the Windows logon authentication package, never trust a request header or display name.
        if(!OperatingSystem.IsWindows() || identity?.User is null || !IsKerberos(identity.IsAuthenticated,identity.IsSystem,identity.AuthenticationType)) {
            audit.Audit(null,"client.windows.kerberos","","protocol_refused",correlation);
            context.Response.StatusCode=403;return;
        }
        var actor=new Principal(identity.User.Value,"client",organization);
        string clientId=context.Request.Query["clientId"].ToString();
        if(!audit.Audit(actor,"client.windows.kerberos",clientId,"intent",correlation)){context.Response.StatusCode=503;return;}
        try {
            if(authority is null){context.Response.StatusCode=503;return;}
            var grant=authority.IssueWindows(clientId,identity.User.Value,clock.GetUtcNow());
            if(!audit.Audit(actor,"client.windows.kerberos",clientId,"issued",correlation)){context.Response.StatusCode=503;return;}
            context.Response.Headers["X-KVPN-Authentication"]="Kerberos";
            await context.Response.WriteAsJsonAsync(grant,context.RequestAborted);
        }catch(MachineAuthorizationDeniedException){audit.Audit(actor,"client.windows.kerberos",clientId,"denied",correlation);context.Response.StatusCode=403;}
        catch(Exception error)when(error is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or ArgumentException){audit.Audit(actor,"client.windows.kerberos",clientId,"unavailable",correlation);context.Response.StatusCode=503;}
    }
}
