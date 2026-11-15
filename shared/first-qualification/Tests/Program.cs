using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using Kermaria.FirstQualification;
using Kermaria.ProductionMigration;

// In-memory authorization/observation models only. No real owner authorization,
// Hyper-V observation, signer, policy, checkpoint or production receipt emitted.
int checks=0;
var now=DateTimeOffset.UtcNow;
var server=BenchAuthorization.Identity("server");var client=BenchAuthorization.Identity("client");
var host=new JsonObject { ["schema"]="kermaria-hyperv-private-bench-observation-v1",["host"]=BenchAuthorization.HyperVHost,
 ["capturedAtUtc"]=now,["switchId"]=BenchAuthorization.SwitchId,["switchName"]="KVP-SPEED8",["switchType"]="Private",["readOnly"]=true,["productionGo"]=false,
 ["virtualMachines"]=new JsonArray(new[]{server,client}.Select(x=>(JsonNode)new JsonObject{["id"]=x.VmId,["name"]=x.VmName,["state"]="Running",["mac"]=x.Mac,["adapterSwitchIds"]=new JsonArray(BenchAuthorization.SwitchId),["checkpointName"]="KVP-S11S12-PRE-20261113-2245",["checkpointId"]="11111111-1111-4111-8111-111111111111"}).ToArray()) };
var root=new JsonObject { ["schema"]=BenchAuthorization.Schema,["scope"]="ISOLATED_BENCH_ONLY",["purpose"]="components",["role"]="server",
 ["packageSha256"]=new string('a',64),["productionDeploymentAuthorized"]=false,["issuedAtUtc"]=now.AddMinutes(-1),["expiresAtUtc"]=now.AddMinutes(30),["tcpPort"]=9443,["allowPortFallback"]=false,
 ["ownerAuthorization"]=new JsonObject{["identity"]="IN_MEMORY_TEST_NOT_A_REAL_APPROVAL",["approvalRecordSha256"]=new string('b',64),["benchExecutionApproved"]=true,["dataPolicyIssuedByThisApproval"]=false},
 ["target"]=new JsonObject{["guestName"]=server.Name,["smbiosUuid"]=server.Uuid,["vmId"]=server.VmId,["switchId"]=BenchAuthorization.SwitchId,["hyperVHost"]=BenchAuthorization.HyperVHost,["guestIpv4Addresses"]=new JsonArray("198.18.10.1"),["peerIpv4Address"]="198.18.10.2"},
 ["approvedVmIds"]=new JsonArray(server.VmId,client.VmId) };
var live=new GuestObservation(server.Name,server.Uuid,"Microsoft Corporation","Virtual Machine",["198.18.10.1"],false,false,false,[]);
BenchDecision Check(JsonObject value,JsonObject observation,GuestObservation guest){using var r=JsonDocument.Parse(value.ToJsonString());using var h=JsonDocument.Parse(observation.ToJsonString());checks++;return BenchAuthorization.Validate(r.RootElement,h.RootElement,guest,new string('a',64),now);}
void Reject(Action action){try{action();}catch(Exception e)when(e is InvalidDataException or JsonException){return;}throw new Exception("Invalid isolated authorization accepted");}
var allowed=Check(root,host,live);
if(allowed.ProductionGo||allowed.DataAdmission||allowed.Missing.Length!=0)throw new Exception("Component model claimed admission");
foreach(string production in new[]{"RDC-07","KERMARIA-SRV-25","SRV-25","KERMARIA-SRV-24","OTHER"})Reject(()=>Check(root,host,live with{Name=production}));
Reject(()=>Check(root,host,live with{SmbiosUuid=Guid.Empty.ToString()}));
Reject(()=>Check(root,host,live with{DefaultRoutePresent=true}));Reject(()=>Check(root,host,live with{ForwardingEnabled=true}));
Reject(()=>Check(root,host,live with{NonLinkLocalIpv6Present=true}));Reject(()=>Check(root,host,live with{Ipv4Addresses=["192.168.100.225"]}));
Reject(()=>Check(root,host,live with{KermariaServiceNames=["KermariaVpnService"]}));
foreach(string field in new[]{"productionDeploymentAuthorized","allowPortFallback"}){var r=(JsonObject)root.DeepClone();r[field]=true;Reject(()=>Check(r,host,live));}
foreach(int port in new[]{0,443,8443}){var r=(JsonObject)root.DeepClone();r["tcpPort"]=port;Reject(()=>Check(r,host,live));}
{var r=(JsonObject)root.DeepClone();r["ownerAuthorization"]!["benchExecutionApproved"]=false;Reject(()=>Check(r,host,live));}
{var r=(JsonObject)root.DeepClone();r["ownerAuthorization"]!["dataPolicyIssuedByThisApproval"]=true;Reject(()=>Check(r,host,live));}
{var r=(JsonObject)root.DeepClone();r["expiresAtUtc"]=now.AddSeconds(-1);Reject(()=>Check(r,host,live));}
{var h=(JsonObject)host.DeepClone();h["capturedAtUtc"]=now.AddMinutes(-6);Reject(()=>Check(root,h,live));}
{var h=(JsonObject)host.DeepClone();h["switchType"]="External";Reject(()=>Check(root,h,live));}
{var h=(JsonObject)host.DeepClone();h["virtualMachines"]![0]!["adapterSwitchIds"]=new JsonArray(BenchAuthorization.SwitchId,Guid.Empty.ToString());Reject(()=>Check(root,h,live));}
{var h=(JsonObject)host.DeepClone();h["virtualMachines"]![0]!["state"]="Off";Reject(()=>Check(root,h,live));}
{var h=(JsonObject)host.DeepClone();h["virtualMachines"]![0]!["checkpointId"]=null;Reject(()=>Check(root,h,live));}
{var r=(JsonObject)root.DeepClone();r["packageSha256"]=new string('c',64);Reject(()=>Check(r,host,live));}
{var r=(JsonObject)root.DeepClone();r["expiresAtUtc"]=now.AddHours(5);Reject(()=>Check(r,host,live));}
{var r=(JsonObject)root.DeepClone();r["purpose"]="data";r["target"]!["guestIpv4Addresses"]=new JsonArray("10.250.0.1");r["target"]!["peerIpv4Address"]="10.250.0.2";var blocked=Check(r,host,live with{Ipv4Addresses=["10.250.0.1"]});if(blocked.Missing.Length!=7||blocked.ProductionGo||blocked.DataAdmission)throw new Exception("Private model addresses manufactured data permission");}
{var r=(JsonObject)root.DeepClone();r["purpose"]="data";var blocked=Check(r,host,live);if(blocked.Missing.Length!=8||!blocked.Missing.Contains("approvedActiveCompatibleBenchAddresses")||blocked.DataAdmission||blocked.ProductionGo)throw new Exception("Owner bench scope became a data grant or silently re-addressed LAB198");}
// No public checkpoint/Native GREEN fabricated: original production validator
// must reject this distinct scope BEFORE checking any OS observation.
using(var r=JsonDocument.Parse(root.ToJsonString()))Reject(()=>ProductionGuard.Validate(r.RootElement,server.Name,"server","1.0.0",new string('a',64),new string('b',64),now,(_,_)=>throw new Exception("Production validation reached evidence")));
Console.WriteLine($"PASS {checks} isolated-bootstrap model checks; production validator rejects bench scope; no live VM observation or policy/grant/signature created");
