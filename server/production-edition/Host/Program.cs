using System.Security.Principal;
using Kermaria.ServerProduction;
using Kermaria.ProductionMigration;
using Microsoft.Extensions.Hosting.WindowsServices;

try
{
    if (args.Length is not (3 or 5) || args[1] != "--config" || args[0] is not ("--check-config" or "--service" or "--check-ingress-config" or "--ingress-service" or "--check-observation-config" or "--observation-service") ||
        args.Length == 5 && (args[3] != "--config-sha256" || args[0] is "--check-config" or "--service")) throw new InvalidOperationException("Invalid arguments");
    string? sha256 = args.Length == 5 ? args[4] : null;
    if (args[0] is "--check-ingress-config" or "--ingress-service")
    {
        _ = IngressConfiguration.LoadProtected(args[2], sha256);
        if (args[0] == "--check-ingress-config") { Console.WriteLine("Ingress configuration and ACL checked; runtime not qualified."); return; }
        if (!WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("SCM required");
        using var ingressIdentity = WindowsIdentity.GetCurrent();
        if (ingressIdentity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem required");
        var ingressBuilder = Host.CreateApplicationBuilder([]);
        ingressBuilder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnTcpIngress");
        ingressBuilder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
        ingressBuilder.Services.AddSingleton(new IngressConfigurationPath(args[2], sha256));
        ingressBuilder.Services.AddHostedService<IngressService>();
        await ingressBuilder.Build().RunAsync();
        return;
    }
    if (args[0] is "--check-observation-config" or "--observation-service")
    {
        _ = ObservationConfiguration.LoadProtected(args[2], sha256);
        if (args[0] == "--check-observation-config") { Console.WriteLine("Observation configuration and ACL checked; runtime not qualified."); return; }
        if (!WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("SCM required");
        using var observationIdentity = WindowsIdentity.GetCurrent();
        if (observationIdentity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem required");
        var observationBuilder = Host.CreateApplicationBuilder([]);
        observationBuilder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnIngressObservation");
        observationBuilder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
        observationBuilder.Services.AddSingleton(new ObservationConfigurationPath(args[2], sha256));
        observationBuilder.Services.AddHostedService<ObservationService>();
        await observationBuilder.Build().RunAsync();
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
