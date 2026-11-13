using System.Security.Principal;
using Kermaria.GatewayBeta;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.DependencyInjection;

if(!OperatingSystem.IsWindows()||!WindowsServiceHelpers.IsWindowsService()||args.Length!=0)throw new InvalidOperationException("Entrée SCM Windows uniquement");
using(var identity=WindowsIdentity.GetCurrent())if(identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid)!=true)throw new UnauthorizedAccessException("SYSTEM requis");
var builder=Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o=>o.ServiceName="KermariaVpnGatewayBeta");
builder.Services.AddHostedService<GatewayRuntime>();
await builder.Build().RunAsync();
