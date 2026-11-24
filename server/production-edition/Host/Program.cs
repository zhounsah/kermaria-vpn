using System.Security.Principal;
using Kermaria.ServerProduction;
using Kermaria.ProductionMigration;
using Microsoft.Extensions.Hosting.WindowsServices;

try
{
    if (args.Length != 3 || args[1] != "--config" || args[0] is not ("--check-config" or "--service" or "--check-ingress-config" or "--ingress-service")) throw new InvalidOperationException("Invalid arguments");
    if (args[0] is "--check-ingress-config" or "--ingress-service")
    {
        _ = IngressConfiguration.LoadProtected(args[2]);
        if (args[0] == "--check-ingress-config") { Console.WriteLine("Ingress configuration and ACL checked; runtime not qualified."); return; }
        if (!WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("SCM required");
        using var ingressIdentity = WindowsIdentity.GetCurrent();
        if (ingressIdentity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem required");
        var ingressBuilder = Host.CreateApplicationBuilder([]);
        ingressBuilder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnTcpIngress");
        ingressBuilder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
        ingressBuilder.Services.AddSingleton(new IngressConfigurationPath(args[2]));
        ingressBuilder.Services.AddHostedService<IngressService>();
        await ingressBuilder.Build().RunAsync();
        return;
    }
    bool commercial = CommercialHostConfig.IsCommercial(args[2]);
    if (commercial) _ = CommercialHostConfig.Load(args[2]);
    else _ = ProductionConfig.LoadProtected(args[2]);
    if (args[0] == "--check-config") { Console.WriteLine("Host configuration syntax and ACL checked; runtime not qualified."); return; }
    if (!WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("SCM required");
    using var identity = WindowsIdentity.GetCurrent();
    if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem required");
    var builder = Host.CreateApplicationBuilder([]);
    builder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnServerEngine");
    builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
    builder.Services.AddSingleton(new HostConfigurationPath(args[2]));
    if (commercial) builder.Services.AddHostedService<CommercialEngineService>();
    else builder.Services.AddHostedService<TlsEngineService>();
    await builder.Build().RunAsync();
}
catch (Exception e) { Console.Error.WriteLine("Production host refused: " + e.GetType().Name); Environment.ExitCode = 1; }
