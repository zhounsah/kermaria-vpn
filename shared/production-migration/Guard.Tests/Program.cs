using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.ProductionMigration;

// Receipt parser/control fixtures only. No real GO/production authorization issued.
int refused = 0;
var now = DateTimeOffset.UtcNow;
var root = new JsonObject { ["schema"]="kermaria-production-cutover-receipt-v1",["scope"]="PRODUCTION_CUTOVER",
    ["target"]="RDC-07",["edition"]="client",["version"]="1.0.0",["packageSha256"]=new string('a',64),["machineFingerprint"]=new string('b',64),
    ["confirmedByUser"]=false,["issuedAtUtc"]=now.AddMinutes(-1),["expiresAtUtc"]=now.AddMinutes(10),["matrix"]=new JsonArray(),["legacyServices"]=new JsonArray() };
void Reject(JsonObject value)
{
    using var doc=JsonDocument.Parse(value.ToJsonString());
    try { ProductionGuard.Validate(doc.RootElement,"RDC-07","client","1.0.0",new string('a',64),new string('b',64),now,(_,_)=>{}); }
    catch(Exception error) when(error is InvalidDataException or JsonException) { refused++;return; }
    throw new Exception("Incomplete or synthetic receipt was accepted");
}
Reject(root);
var confirmed=(JsonObject)root.DeepClone();confirmed["confirmedByUser"]=true;Reject(confirmed);
var expired=(JsonObject)confirmed.DeepClone();expired["expiresAtUtc"]=now.AddMinutes(-1);Reject(expired);
var wrong=(JsonObject)confirmed.DeepClone();wrong["target"]="KERMARIA-SRV-25.home.bzh";Reject(wrong);
var synthetic=(JsonObject)confirmed.DeepClone();synthetic["matrix"]=new JsonArray(new JsonObject {["gate"]="inventory",["status"]="GREEN",["scope"]="synthetic",["sha256"]=new string('a',64),["file"]="fixture.json"});Reject(synthetic);
using(var doc=JsonDocument.Parse("{\"scope\":1,\"scope\":2}")) { try { ProductionGuard.Unique(doc.RootElement);throw new Exception("duplicate accepted"); }catch(InvalidDataException){refused++;} }
if(refused!=6)throw new Exception("Missing negative gate test");
Console.WriteLine("PASS 6 production guard refusals; no receipt GO produced and no service/key/network mutation");
