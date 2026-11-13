using System.Management;
using System.Text.Json;
using Kermaria.ServiceProtocol;
using Kermaria.L3Active.Client;
if (args.Length is < 1 or > 2 || args[0] is not ("Status" or "ClientInfo" or "ListProfiles" or "Connect" or "Disconnect")) throw new ArgumentException("Status|ClientInfo|ListProfiles|Connect <profile>|Disconnect");
using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
using var rows = query.Get();
if(Environment.MachineName != "KVP-SPEED8-CLI" || Guid.Parse((string)rows.Cast<ManagementObject>().Single()["UUID"]) != Guid.Parse("ad8b4d49-9fc3-420a-885f-636d2980675c")) throw new UnauthorizedAccessException("Speed8 exclusivement");
using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var raw = await LocalServicePipe.Exchange(ServiceNames.Supervisor, ServiceNames.ControlPipe,
    challenge => ActiveProtocol.Request(args[0], challenge, args.Length == 2 ? args[1] : null), stop.Token);
var result = ActiveProtocol.Parse(raw,args[0]);
Console.WriteLine(JsonSerializer.Serialize(new {mode="LAB_ONLY",source="native_service_ipc_not_wpf",utc=DateTimeOffset.UtcNow,operation=args[0],result}));
return result.Result == "accepted" ? 0 : 1;
