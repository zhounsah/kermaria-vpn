using System.Security.Principal;
using Kermaria.ServiceProtocol;
using Microsoft.Extensions.Hosting.WindowsServices;
using Kermaria.Agent;

if(args.Length>0 && args[0]=="--client") {
    Environment.ExitCode=await ClientOperatorCli.Run(args[1..],ClientOperatorCli.Exchange,ConsoleCredential.Read,Console.Out,Console.Error);
    return;
}
if(args.SequenceEqual(new[]{"--inspect-empty-client"})) {
    using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20));
    async Task<System.Text.Json.JsonDocument> Request(string operation,string? profile=null) {
        string response=await LocalServicePipe.Exchange(ServiceNames.Supervisor,ServiceNames.ControlPipe,
            c=>System.Text.Json.JsonSerializer.Serialize(profile is null ? (object)new{Version=1,Challenge=c,Operation=operation} : new{Version=1,Challenge=c,Operation=operation,ProfileId=profile}),timeout.Token);
        return System.Text.Json.JsonDocument.Parse(response);
    }
    using var before=await Request("ListProfiles");
    if(before.RootElement.GetProperty("Result").GetString()!="accepted"||before.RootElement.GetProperty("Profiles").GetArrayLength()!=0)throw new InvalidDataException("Client non vierge");
    using var denied=await Request("Connect","unconfigured-"+Guid.NewGuid().ToString("N"));
    if(denied.RootElement.GetProperty("Result").GetString()=="accepted")throw new InvalidDataException("Connexion sans profil acceptée");
    using var after=await Request("Status");
    string? state=after.RootElement.GetProperty("State").GetString();
    if(state is not ("Idle" or "Disconnected"))throw new InvalidDataException("Client non au repos");
    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new{emptyProfiles=true,unknownProfileDenied=true,state}));return;
}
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
L3ActiveProfiles.CanonicalService=true;
var builder=Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options=>options.ServiceName=name);
builder.Services.Configure<HostOptions>(options=>{options.ShutdownTimeout=TimeSpan.FromSeconds(15);options.BackgroundServiceExceptionBehavior=BackgroundServiceExceptionBehavior.StopHost;});
builder.Services.AddSingleton(new RoleConfiguration(name));builder.Services.AddHostedService<ClientRoleWorker>();
await builder.Build().RunAsync();
