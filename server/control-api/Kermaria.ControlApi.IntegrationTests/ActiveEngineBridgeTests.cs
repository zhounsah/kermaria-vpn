using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
internal static class ActiveEngineBridgeTests
{
    internal static async Task Run()
    {
        var builder=WebApplication.CreateBuilder();builder.WebHost.ConfigureKestrel(o=>o.Listen(IPAddress.Loopback,0));
        await using var app=builder.Build();string mode="ACTIVE_CANDIDATE";const string org="org";string read=new('r',32),control=new('c',32);
        app.Use(async(c,next)=>{if(c.Request.Headers.Authorization!="Bearer "+(c.Request.Path=="/internal/v1/status"?read:control)){c.Response.StatusCode=401;return;}await next(c);});
        static IResult Body(object value)=>Results.Bytes(JsonSerializer.SerializeToUtf8Bytes(value,new JsonSerializerOptions(JsonSerializerDefaults.Web)),"application/json");
        bool includeLocal = false; bool duplicateLocal = false;
        app.MapGet("/internal/v1/status",()=>Body(new EngineSnapshot(2,mode,org,"available",[new("hub",includeLocal ? [new(1,"connected"),new(800,"connected")] : [new(1,"connected")],new("1","64","0","0","0","0","0"))],[new("hub",1,"connected")],LocalPorts: includeLocal ? [new("hub",duplicateLocal ? 1u : 800u,"local_wintun")] : null)));
        app.MapGet("/internal/v1/effective-sessions",()=>Body(new EffectiveSessions(mode,org,"8",[new("hub",1,new string('1',32),"connected",new string('a',64))])));
        app.MapGet("/internal/v1/session-targets",()=>Body(new SessionTargets(mode,org,[new("hub",1,new string('1',32))])));
        app.MapPost("/internal/v1/sessions/disconnect",()=>Body(new EngineCreateResult(mode,org,"hub","disconnected")));
        await app.StartAsync();
        try {
            int port=new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
            var settings=new LabSettings(Convert.ToBase64String(Enumerable.Range(0,32).Select(i=>(byte)i).ToArray()),Convert.ToBase64String(Enumerable.Range(1,32).Select(i=>(byte)i).ToArray()),org,Path.Combine(Path.GetTempPath(),"unused-audit"),0,port,read,control,DeploymentScope:"PREPRODUCTION_CANDIDATE",EngineMode:"ACTIVE_CANDIDATE");settings.Validate();
            static void Check(bool value){if(!value)throw new Exception("Contrat du moteur actif incorrect");}
            using var client=new EngineStatusClient(settings);
            Check(await client.Read(org,default) is {Mode:"PREPRODUCTION_CANDIDATE",ConnectedClients:null});
            includeLocal = true;
            var local = await client.Read(org, default);
            Check(local is { Sessions.Length: 1, LocalPorts.Length: 1 } && local.LocalPorts[0].PortId == 800 && local.Hubs[0].Ports.Length == 2);
            duplicateLocal = true; Check(await client.Read(org, default) is null); duplicateLocal = false; includeLocal = false;
            Check(await client.ReadEffectiveSessions(org,default) is {Mode:"PREPRODUCTION_CANDIDATE",Revision:"8"});
            Check(await client.ReadTargets(org,default) is {Mode:"PREPRODUCTION_CANDIDATE"});
            var result=await client.Disconnect(org,new("hub",1,new string('1',32)),new string('d',64),Guid.NewGuid(),default);Check(result.Status==200&&result.Result is EngineCreateResult{Mode:"PREPRODUCTION_CANDIDATE"});
            using var legacy=new EngineStatusClient(settings with{EngineMode=null});Check(await legacy.Read(org,default) is null);
            mode="LAB_ONLY";Check(await client.Read(org,default) is null);
            using var wrong=new EngineStatusClient(settings with{EngineToken=new string('x',32)});Check(await wrong.Read(org,default) is null);
            Console.WriteLine("PASS pont actif : mode explicite, jetons séparés, normalisation publique, refus de mode inattendu et métadonnées inconnues (serveur HTTP de fixture).");
        }finally{await app.StopAsync();}
    }
}
