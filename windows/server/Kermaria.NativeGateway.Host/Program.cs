using System.Security.Principal;
using Kermaria.NativeGateway.Host;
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
        var registration = config.WindowsIpsecRegistrationSha256 is null ? null : WindowsIpsecRegistration.Read(config);
        var admission = new PersistentHostAdmission(config, root.Store, root.Digest,
            HostConfiguration.UsesRras(config) ? WindowsHostTransport.EnsureNoExistingPpp : new SystemHostAuthorization().Check,
            requirePrepared: true);
        HostCoordinator? coordinator = null;
        INativeHostTransport? transport = null;
        try
        {
            if (registration is not null)
            {
                transport = registration.Ikev2ManagedProvider
                    ? new WindowsNativeIkev2HostTransport(config, registration, ledger)
                    : new WindowsNativeL2tpHostTransport(config, registration);
            }
            else if (HostConfiguration.OpenVpnOnly(config))
            {
                transport = new WindowsNativeOpenVpnTransport(config, WindowsOpenVpnProviderPlan.Read(config));
            }
            else
            {
                var legacy = new WindowsHostTransport(config,
                    context => (coordinator ?? throw new UnauthorizedAccessException("Host pas encore prêt.")).ValidateTransportContext(context),
                    lease => coordinator?.Revoke(lease), admission.EnsureIntact);
                transport = legacy;
                await legacy.InitializeAsync(stoppingToken);
            }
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

