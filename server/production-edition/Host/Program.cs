using System.Security.Principal;
using Kermaria.ServerProduction;
using Kermaria.ProductionMigration;
using Microsoft.Extensions.Hosting.WindowsServices;

try
{
    if (args.Length != 3 || args[1] != "--config" || args[0] is not ("--check-config" or "--service")) throw new InvalidOperationException("Usage: --check-config|--service --config PATH");
    var config = ProductionConfig.LoadProtected(args[2]);
    if (args[0] == "--check-config") { Console.WriteLine("Configuration syntax and ACL checked; receipt, engine and qualification not verified."); return; }
    if (!WindowsServiceHelpers.IsWindowsService()) throw new InvalidOperationException("SCM required");
    using var identity = WindowsIdentity.GetCurrent();
    if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem required");
    var builder = Host.CreateApplicationBuilder([]);
    builder.Services.AddWindowsService(options => options.ServiceName = "KermariaVpnServerEngine");
    builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
    builder.Services.AddSingleton(new HostConfigurationPath(args[2]));
    builder.Services.AddHostedService<TlsEngineService>();
    await builder.Build().RunAsync();
}
catch (Exception e) { Console.Error.WriteLine("Production host refused: " + e.GetType().Name); Environment.ExitCode = 1; }
