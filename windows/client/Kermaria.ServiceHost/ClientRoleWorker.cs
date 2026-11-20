using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal sealed record RoleConfiguration(string Name);
internal sealed class ClientRoleWorker(RoleConfiguration role,ILogger<ClientRoleWorker> log):BackgroundService
{
    readonly Dictionary<(string Sid,int Session),(uint Pid,DateTimeOffset At)> sessions=[];
    static readonly JsonSerializerOptions Strict=new(){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true};
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        // A fatal listener failure exits nonzero so SCM recovery also covers orderly host failures.
        try {
            using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(stop);
            var serving=Serve(lifetime.Token);
            if(role.Name==ServiceNames.Supervisor) {
                var monitor=Monitor(lifetime.Token);
                try{await await Task.WhenAny(serving,monitor);}finally{lifetime.Cancel();try{await Task.WhenAll(serving,monitor);}catch(OperationCanceledException)when(lifetime.IsCancellationRequested){} }
            }else await serving;
            if(!stop.IsCancellationRequested)Environment.ExitCode=1064;
        }catch(OperationCanceledException)when(stop.IsCancellationRequested){}
        catch(Exception e){log.LogError("Service {Role} indisponible : {Type}",role.Name,e.GetType().Name);Environment.Exit(1064);}
    }
    async Task Monitor(CancellationToken stop)
    {
        while(!stop.IsCancellationRequested) {
            await Task.Delay(TimeSpan.FromSeconds(15),stop);
            string state="Unavailable";
            try{using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);timeout.CancelAfter(TimeSpan.FromSeconds(3));string response=await LocalServicePipe.Exchange(ServiceNames.Tunnel,ServiceNames.TunnelPipe,c=>JsonSerializer.Serialize(new{Version=1,Challenge=c,Operation="Status"}),timeout.Token);using var doc=JsonDocument.Parse(response);state=doc.RootElement.GetProperty("State").GetString()??"Unavailable";}catch(Exception e)when(e is IOException or OperationCanceledException or JsonException or System.Management.ManagementException or System.Security.SecurityException){ }
            var observation=await Health(state,stop);
            foreach(var service in observation.Services.Where(s=>s.Name!=ServiceNames.Updater&&(s.ScmState!="Running"||s.IpcResponsive==false)))log.LogWarning("Santé {Service} {ScmState} {IpcResponsive}; tunnel={TunnelState}; trafic non mesuré",service.Name,service.ScmState,service.IpcResponsive,state);
        }
    }
    async Task Serve(CancellationToken stop)
    {
        string pipeName=role.Name switch{ServiceNames.Supervisor=>ServiceNames.ControlPipe,ServiceNames.Policy=>ServiceNames.PolicyPipe,_=>ServiceNames.TrayPipe};
        while(!stop.IsCancellationRequested) {
            string[] users=role.Name==ServiceNames.Policy?[]:ClientControlAccess.Load();
            await using var pipe=LocalServicePipe.Create(pipeName,users);
            await pipe.WaitForConnectionAsync(stop);
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(stop);deadline.CancelAfter(TimeSpan.FromSeconds(10));
            string operation="handshake",sid="anonymous";
            try {
                WindowsIdentity? caller=null;
                pipe.RunAsClient(()=>caller=WindowsIdentity.GetCurrent(true));
                using var identity=caller??throw new UnauthorizedAccessException();
                sid=identity.User?.Value??throw new UnauthorizedAccessException();
                var principal=new WindowsPrincipal(identity);
                if(!ClientControlAccess.Allows(identity.IsSystem,principal.IsInRole(WindowsBuiltInRole.Administrator),principal.IsInRole(new SecurityIdentifier(WellKnownSidType.NetworkSid,null)),identity.IsAuthenticated,sid,users))throw new UnauthorizedAccessException();
                string challenge=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));await LocalServicePipe.Write(pipe,challenge,deadline.Token);
                string line=await LocalServicePipe.Read(pipe,deadline.Token,4096);
                string reply;
                if(role.Name==ServiceNames.Supervisor) {
                    var request=L3ActiveControlPipe.Parse(line,challenge);operation=request.Operation;
                    if(operation.StartsWith("Maintenance",StringComparison.Ordinal))throw new UnauthorizedAccessException();
                    if(operation is "EnrollManagedMachine" or "ReviewCommercialProfile" or "ImportCommercialProfile" && !identity.IsSystem&&!principal.IsInRole(WindowsBuiltInRole.Administrator))throw new UnauthorizedAccessException();
                    if (operation is "ReviewDirectEthernetServer" or "ConnectDirectEthernet" or "EnrollManagedMachine" or "ConnectManagedOverrideProfile" or "Connect" or "Disconnect")
                        deadline.CancelAfter(TimeSpan.FromSeconds(70));
                    try
                    {
                        reply=await WindowsIdentity.RunImpersonatedAsync(identity.AccessToken,()=>LocalServicePipe.Exchange(ServiceNames.Tunnel,ServiceNames.TunnelPipe,c=>JsonSerializer.Serialize(request with{Challenge=c}),deadline.Token));
                    }
                    finally
                    {
                        if (request.Credentials is { } credentials)
                            CryptographicOperations.ZeroMemory(credentials.ProtectedPassword);
                    }
                    if(operation=="ClientInfo") {
                        var node=JsonNode.Parse(reply)??throw new InvalidDataException();
                        if(node["Info"] is JsonObject info)info["ServicesHealth"]=JsonSerializer.SerializeToNode(await Health(node["State"]?.GetValue<string>()??"Unavailable",deadline.Token));
                        reply=node.ToJsonString();
                    }
                }else {
                    using var document=JsonDocument.Parse(line);PilotProfilesLab.ValidateUnique(document.RootElement);
                    var request=document.Deserialize<RoleRequest>(Strict)??throw new InvalidDataException();operation=request.Operation;
                    if(request.Version!=1||request.Challenge!=challenge)throw new InvalidDataException();
                    if(role.Name==ServiceNames.Policy) {
                        if(!identity.IsSystem||!(LocalServicePipe.ClientIsService(pipe,ServiceNames.Tunnel)||LocalServicePipe.ClientIsService(pipe,ServiceNames.Supervisor)))throw new UnauthorizedAccessException();
                        if(operation=="Status"&&request.ProfileId is null)reply=JsonSerializer.Serialize(new RoleReply(1,role.Name,"Available"));
                        else if(operation=="ValidateProfile"&&L3ActiveProfiles.ValidId(request.ProfileId))reply=JsonSerializer.Serialize(new RoleReply(1,role.Name,"Available",Policy:InstalledPolicy.Validate(request.ProfileId!)));
                        else throw new InvalidDataException();
                    }else if(operation=="Status"&&request.ProfileId is null&&identity.IsSystem&&LocalServicePipe.ClientIsService(pipe,ServiceNames.Supervisor)) {
                        PruneSessions();reply=JsonSerializer.Serialize(new RoleReply(1,role.Name,"Available",RegisteredSessions:sessions.Count));
                    }else if(operation=="Heartbeat"&&request.ProfileId is null&&!identity.IsSystem) {
                        uint pid=LocalServicePipe.ClientProcess(pipe);using var process=Process.GetProcessById(checked((int)pid));
                        string expected=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","Kermaria.L3Active.Client.exe"));
                        if(process.SessionId==0||!string.Equals(process.MainModule?.FileName,expected,StringComparison.OrdinalIgnoreCase))throw new UnauthorizedAccessException();
                        PruneSessions();if(sessions.Count>=64&&!sessions.ContainsKey((sid,process.SessionId)))throw new InvalidDataException();
                        sessions[(sid,process.SessionId)]=(pid,DateTimeOffset.UtcNow);
                        reply=JsonSerializer.Serialize(new RoleReply(1,role.Name,"Registered",RegisteredSessions:sessions.Count));
                    }else throw new UnauthorizedAccessException();
                }
                await LocalServicePipe.Write(pipe,reply,deadline.Token);
                log.LogInformation("IPC {Role} {Operation} {Decision} {Sid}",role.Name,operation,"accepted",sid);
            }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or OperationCanceledException or JsonException or ArgumentException or System.ComponentModel.Win32Exception or System.Management.ManagementException or System.Security.SecurityException) {
                if(!stop.IsCancellationRequested)log.LogWarning("IPC {Role} {Operation} {Decision} {Sid} {Type}",role.Name,operation,"denied_or_unavailable",sid,e.GetType().Name);
            }
        }
    }
    void PruneSessions(){foreach(var key in sessions.Where(p=>DateTimeOffset.UtcNow-p.Value.At>TimeSpan.FromSeconds(45)).Select(p=>p.Key).ToArray())sessions.Remove(key);}
    async Task<ClientServicesHealth> Health(string state,CancellationToken stop)
    {
        var health=new List<ServiceHealth>();
        foreach(string name in ServiceNames.All) {
            string status;try{status=LocalServicePipe.ScmState(name);}catch{status="Unavailable";}
            bool? responsive=name==ServiceNames.Supervisor?true:name==ServiceNames.Tunnel?state is not "Unavailable":null;
            if(status=="Running"&&name is ServiceNames.Policy or ServiceNames.Tray) {
                try{using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);timeout.CancelAfter(TimeSpan.FromSeconds(2));var response=await LocalServicePipe.Call(name,name==ServiceNames.Policy?ServiceNames.PolicyPipe:ServiceNames.TrayPipe,"Status",null,timeout.Token);responsive=response.Status=="Available";}catch{responsive=false;}
            }
            health.Add(new(name,status,responsive,name==ServiceNames.Updater?"Disponibilité de mise à jour non attestée par le seul état SCM":"État SCM et réponse IPC distincts"));
        }
        return new(DateTimeOffset.UtcNow,health.ToArray(),state,"NotMeasured");
    }
}
