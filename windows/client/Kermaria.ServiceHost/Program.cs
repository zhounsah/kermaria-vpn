using System.Security.Principal;
using Kermaria.ServiceProtocol;
using Microsoft.Extensions.Hosting.WindowsServices;

if(args.SequenceEqual(new[]{"--configure-recovery"})){RecoveryConfiguration.Configure();return;}
if(args.SequenceEqual(new[]{"--install-driver"})){DriverPackage.Install();return;}
if(args.SequenceEqual(new[]{"--remove-driver"})){DriverPackage.Remove();return;}
if(args.SequenceEqual(new[]{"--inspect-client"})) {
    using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(10));
    string reply=await LocalServicePipe.Exchange(ServiceNames.Supervisor,ServiceNames.ControlPipe,c=>System.Text.Json.JsonSerializer.Serialize(new{Version=1,Challenge=c,Operation="ClientInfo"}),timeout.Token);
    using var document=System.Text.Json.JsonDocument.Parse(reply);
    if(document.RootElement.GetProperty("Version").GetInt32()!=1||document.RootElement.GetProperty("Result").GetString()!="accepted")throw new InvalidDataException("État client non confirmé");
    Console.WriteLine(reply);return;
}
if(args.Length!=2||args[0]!="--role"||args[1] is not ("supervisor" or "policy" or "tray"))throw new ArgumentException("Rôle de service requis");
string name=args[1] switch{"supervisor"=>ServiceNames.Supervisor,"policy"=>ServiceNames.Policy,_=>ServiceNames.Tray};
if(!WindowsServiceHelpers.IsWindowsService()||!WindowsIdentity.GetCurrent().IsSystem)throw new UnauthorizedAccessException("Exécution SCM sous SYSTEM requise");
var builder=Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options=>options.ServiceName=name);
builder.Services.Configure<HostOptions>(options=>{options.ShutdownTimeout=TimeSpan.FromSeconds(15);options.BackgroundServiceExceptionBehavior=BackgroundServiceExceptionBehavior.StopHost;});
builder.Services.AddSingleton(new RoleConfiguration(name));builder.Services.AddHostedService<ClientRoleWorker>();
await builder.Build().RunAsync();
