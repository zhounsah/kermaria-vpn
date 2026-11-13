using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.NativeGateway.Host;
using Kermaria.NetworkAccess;
using Microsoft.Extensions.Hosting.WindowsServices;

var command=HostCommand.Parse(args);
if(command.PrepareBaseline){HostRoot.PrepareBaseline(command.ConfigPath);return;}
if(!OperatingSystem.IsWindows()||!WindowsServiceHelpers.IsWindowsService()||!WindowsIdentity.GetCurrent().IsSystem)throw new UnauthorizedAccessException("Exécution SCM SYSTEM uniquement ; aucune installation/activation implicite.");
var builder=Microsoft.Extensions.Hosting.Host.CreateApplicationBuilder(new HostApplicationBuilderSettings{Args=[],ContentRootPath=AppContext.BaseDirectory,DisableDefaults=true});
builder.Services.AddWindowsService(o=>o.ServiceName="KermariaVpnNativeGateway");
builder.Services.Configure<HostOptions>(o=>{o.ShutdownTimeout=TimeSpan.FromSeconds(30);o.BackgroundServiceExceptionBehavior=BackgroundServiceExceptionBehavior.StopHost;});
builder.Services.AddSingleton(new RuntimeOptions(command.ConfigPath));builder.Services.AddHostedService<NativeGatewayWorker>();
await builder.Build().RunAsync();

internal sealed record RuntimeOptions(string ConfigPath);
internal sealed class NativeGatewayWorker(RuntimeOptions options):BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var root=new HostRoot(options.ConfigPath);var config=root.Config;var ledger=root.Ledger;
        var admission=new PersistentHostAdmission(config,root.Store,root.Digest,WindowsHostTransport.EnsureNoExistingPpp,requirePrepared:true);
        HostCoordinator? coordinator=null;WindowsHostTransport? transport=null;
        try
        {
            transport=new WindowsHostTransport(config,c=>(coordinator??throw new UnauthorizedAccessException("Host pas encore prêt.")).ValidateTransportContext(c),id=>coordinator?.Revoke(id),admission.EnsureIntact);
            await transport.InitializeAsync(stoppingToken);
            coordinator=new(config,ledger,admission,transport);
            HostAudit.Log.Resource("capacity.global-native-one",config.ServerMachineId.ToString("D"),1);
            HostAudit.Log.Resource("host.ready",config.ServerMachineId.ToString("D"),ledger.Epoch);
            await LocalHostPipe.RunAsync(config.PipeName,coordinator,stoppingToken);
        }
        finally
        {
            if(coordinator is not null)await coordinator.DisposeAsync();
            else {if(transport is not null)await transport.DisposeAsync();admission.Dispose();}
        }
    }
}

