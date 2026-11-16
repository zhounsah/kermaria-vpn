using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.ProductionMigration;

// Receipt parser/control fixtures only. No real GO/production authorization issued.
ProductionGuard.ValidateClientPlatform(true,"22000","WinNT");
ProductionGuard.ValidateClientPlatform(true,"26300","WinNT");
foreach(var item in new[]{(true,"19045","WinNT"),(true,"26300","ServerNT"),(true,"26300","LanmanNT"),(false,"26300","WinNT"),(true,"","WinNT"),(true,"invalid","WinNT"),(true,"26300","")})
{
    try{ProductionGuard.ValidateClientPlatform(item.Item1,item.Item2,item.Item3);throw new Exception("Unsupported client platform accepted");}
    catch(InvalidDataException){}
}
Console.WriteLine("PASS Windows 11 client platform predicate: boundaries, old OS, server, architecture and missing values; fixture checks only");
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

var post = JsonNode.Parse("""{"postCleanup":{"inventoryComplete":true,"preservedStateUnchanged":true,"legacyServices":[],"residualMsi":{"detectionOnly":true,"newFamilyIsolated":true,"registrationState":"registered","sourceMsiFile":"source.msi","sourceMsiSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","provenanceSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","productCodes":["{12345678-1234-1234-1234-123456789ABC}"]},"tunnelPort":9443,"protectedServicesUnchanged":true,"fallbackAllowed":false}}""")!.AsObject();
string[] serverNames=["KermariaVpnServerEngine","KermariaVpnServerManagement","KermariaVpnServerCrl"];
string[] clientNames=["KermariaVpnService","KermariaVpnPolicy","KermariaVpnTrayManager","KermariaVpnTunnel","KermariaVpnUpdater"];
JsonArray Approve(string[] names) => new(names.Select(name => (JsonNode)new JsonObject { ["name"]=name,["commandLineSha256"]=new string('d',64) }).ToArray());
post["newServices"]=Approve(serverNames);
void CheckPost(JsonObject value, ProductionGuard.InstalledService[] services, string[] products, bool pass) {
    using var d=JsonDocument.Parse(value.ToJsonString());
    try { ProductionGuard.ValidatePostCleanup(d.RootElement,"server",()=>services,()=>products,GuardPhase.Install,()=>false); if(!pass) throw new Exception("invalid post-cleanup accepted"); }
    catch(InvalidDataException) { if(pass) throw; }
}
string[] codes=["{12345678-1234-1234-1234-123456789ABC}"];
CheckPost(post,[],codes,true);
CheckPost(post,[new("KermariaVpnNativeGateway",new string('a',64))],codes,false);
CheckPost(post,[],[],false);
var badPort=(JsonObject)post.DeepClone();badPort["postCleanup"]!["tunnelPort"]=0;CheckPost(badPort,[],codes,false);
var badFallback=(JsonObject)post.DeepClone();badFallback["postCleanup"]!["fallbackAllowed"]=true;CheckPost(badFallback,[],codes,false);
var badPreservation=(JsonObject)post.DeepClone();badPreservation["postCleanup"]!["preservedStateUnchanged"]=false;CheckPost(badPreservation,[],codes,false);
Console.WriteLine("PASS post-cleanup model; no live SCM or MSI mutation");

var full = new JsonObject { ["schema"]="kermaria-production-postcleanup-receipt-v2",["scope"]="PRODUCTION_CUTOVER",
    ["target"]="TEST-SERVER",["edition"]="server",["version"]="1.0.0",["packageSha256"]=new string('a',64),["machineFingerprint"]=new string('b',64),
    ["confirmedByUser"]=true,["issuedAtUtc"]=now.AddMinutes(-1),["expiresAtUtc"]=now.AddMinutes(10),["postCleanup"]=post["postCleanup"]!.DeepClone(),["newServices"]=Approve(serverNames) };
string[] gates=["inventory","backup_restore","clone_native_lifecycle","identity_cng_crl","approved_data_policy","tls_native_e2e","windows_l3_e2e","rollback_data_compatibility","out_of_band_access","clean_source","legacy_msi_retirement","post_cleanup_inventory","preserved_state","new_family_isolation","msi_provenance","endpoint_coexistence"];
full["matrix"]=new JsonArray(gates.Select(name => (JsonNode)new JsonObject { ["gate"]=name,["status"]="GREEN",["scope"]="native_isolated_clone",["sha256"]=new string('a',64),["file"]="test.json" }).ToArray());
void CheckFull(JsonObject value, bool pass, ProductionGuard.InstalledService[]? services = null, GuardPhase phase = GuardPhase.Runtime, bool occupied = false) {
    using var d=JsonDocument.Parse(value.ToJsonString());
    try { ProductionGuard.Validate(d.RootElement,"TEST-SERVER","server","1.0.0",new string('a',64),new string('b',64),now,(_,_)=>{},()=>services ?? [],()=>codes,phase,()=>occupied); if(!pass) throw new Exception("invalid receipt accepted"); }
    catch(InvalidDataException) { if(pass) throw; }
}
CheckFull(full,true);
var oldSchema=(JsonObject)full.DeepClone();oldSchema["schema"]="kermaria-production-cutover-receipt-v1";CheckFull(oldSchema,false);
var missingGate=(JsonObject)full.DeepClone();missingGate["matrix"]!.AsArray().RemoveAt(Array.IndexOf(gates,"legacy_msi_retirement"));CheckFull(missingGate,false);
var wrongProvenance=(JsonObject)full.DeepClone();wrongProvenance["postCleanup"]!["residualMsi"]!["provenanceSha256"]=new string('c',64);CheckFull(wrongProvenance,false);
Console.WriteLine("PASS receipt model, mandatory legacy gate, v1 rejection and provenance binding");

var unregistered=(JsonObject)post.DeepClone();unregistered["postCleanup"]!["residualMsi"]!["registrationState"]="absent";unregistered["postCleanup"]!["residualMsi"]!["productCodes"]=new JsonArray();CheckPost(unregistered,[],[],true);
var unknown=(JsonObject)post.DeepClone();unknown["postCleanup"]!["residualMsi"]!["registrationState"]="unknown";CheckPost(unknown,[],codes,false);
Console.WriteLine("PASS registered and absent states; unknown registration refused");

int phaseChecks=0;
void CheckPhase(JsonObject value, string edition, GuardPhase phase, ProductionGuard.InstalledService[] services, bool occupied, bool pass)
{
    using var d=JsonDocument.Parse(value.ToJsonString());
    try { ProductionGuard.ValidatePostCleanup(d.RootElement,edition,()=>services,()=>codes,phase,()=>occupied); if(!pass) throw new Exception("Invalid phase/service model accepted"); }
    catch(InvalidDataException) { if(pass) throw; }
    phaseChecks++;
}
// Model an empty SCM, then creation of the three services one at a time.
CheckPhase(post,"server",GuardPhase.Install,[],false,true);
CheckPhase(post,"server",GuardPhase.Install,[],true,false);
var created=new List<ProductionGuard.InstalledService>();
foreach(string name in serverNames)
{
    created.Add(new(name,new string('d',64)));
    CheckPhase(post,"server",GuardPhase.Runtime,created.ToArray(),true,true);
    CheckPhase(post,"server",GuardPhase.Install,created.ToArray(),false,false);
}
CheckPhase(post,"server",GuardPhase.Runtime,[new(serverNames[0],new string('e',64))],false,false);
CheckPhase(post,"server",GuardPhase.Runtime,[new("KermariaVpnNativeGateway",new string('d',64))],false,false);
CheckPhase(post,"server",GuardPhase.Runtime,[new("KermariaUnexpected",new string('d',64))],false,false);
CheckPhase(post,"server",GuardPhase.Runtime,[new("HTTP",new string('d',64))],false,false);
CheckPhase(post,"server",GuardPhase.Runtime,[created[0],created[0]],false,false);
CheckPhase(post,"server",(GuardPhase)99,[],false,false);
var invalidContract=(JsonObject)post.DeepClone();invalidContract["newServices"]!.AsArray().RemoveAt(0);CheckPhase(invalidContract,"server",GuardPhase.Runtime,[],false,false);
var foreignContract=(JsonObject)post.DeepClone();foreignContract["newServices"]![0]!["name"]="KermariaVpnArbitrary";CheckPhase(foreignContract,"server",GuardPhase.Runtime,[],false,false);
var invalidHash=(JsonObject)post.DeepClone();invalidHash["newServices"]![0]!["commandLineSha256"]="";CheckPhase(invalidHash,"server",GuardPhase.Runtime,[],false,false);
var duplicateContract=(JsonObject)post.DeepClone();duplicateContract["newServices"]!.AsArray().Add(duplicateContract["newServices"]![0]!.DeepClone());CheckPhase(duplicateContract,"server",GuardPhase.Runtime,[],false,false);
var client=(JsonObject)post.DeepClone();client["newServices"]=Approve(clientNames);
CheckPhase(client,"client",GuardPhase.Install,[],true,true);
CheckPhase(client,"client",GuardPhase.Runtime,clientNames.Select(name=>new ProductionGuard.InstalledService(name,new string('d',64))).ToArray(),true,true);
CheckPhase(client,"client",GuardPhase.Runtime,[new(clientNames[0],new string('e',64))],false,false);
CheckPhase(client,"client",GuardPhase.Runtime,[new(serverNames[0],new string('d',64))],false,false);
// Runtime must not inspect occupancy or pretend to establish listener ownership.
using(var d=JsonDocument.Parse(post.ToJsonString()))
    ProductionGuard.ValidatePostCleanup(d.RootElement,"server",()=>created.ToArray(),()=>codes,GuardPhase.Runtime,()=>throw new Exception("Runtime port-free check executed"));
foreach(string gate in gates)
{
    var missing=(JsonObject)full.DeepClone();missing["matrix"]!.AsArray().RemoveAt(Array.IndexOf(gates,gate));CheckFull(missing,false);
}
Console.WriteLine($"PASS {phaseChecks} phase/service model checks plus all mandatory-gate omissions; no live SCM/MSI calls");

string[] cli=["--check","--receipt","receipt.json","--receipt-sha256",new string('a',64),"--target","TEST-SERVER","--edition","client","--version","1.0.0","--package","package.msi"];
if(GuardArguments.Parse(cli).Phase!=GuardPhase.Runtime)throw new Exception("Legacy CLI must default to runtime");
if(GuardArguments.Parse([..cli,"--phase","install"]).Phase!=GuardPhase.Install)throw new Exception("Install CLI phase lost");
if(GuardArguments.Parse([..cli,"--phase","runtime"]).Phase!=GuardPhase.Runtime)throw new Exception("Runtime CLI phase lost");
foreach(var invalid in new[]{new[]{"--check"},cli.Concat(new[]{"--phase","invalid"}).ToArray(),cli.Concat(new[]{"--target","OTHER"}).ToArray(),cli.Concat(new[]{"--unknown","install"}).ToArray()})
{
    try { GuardArguments.Parse(invalid);throw new Exception("Bad CLI accepted"); }catch(InvalidDataException){}
}
var wix=System.Xml.Linq.XDocument.Load("windows/msi/production-client/Package.wxs");
System.Xml.Linq.XNamespace ns="http://wixtoolset.org/schemas/v4/wxs";
string command=wix.Descendants(ns+"CustomAction").Single(x=>(string?)x.Attribute("Id")=="ProductionGuardCheck").Attribute("ExeCommand")!.Value;
if(!command.Contains("--phase install",StringComparison.Ordinal))throw new Exception("MSI must explicitly use install phase");
// Synthetic client receipt; the production validator executes with injected inventories.
string maintenanceCode="{87654321-4321-4321-4321-CBA987654321}";
string cacheHash=new string('c',64);
var clientReceipt=(JsonObject)full.DeepClone();
clientReceipt["edition"]="client";
clientReceipt["newServices"]=Approve(clientNames);
clientReceipt["matrix"]!.AsArray().RemoveAt(Array.IndexOf(gates,"endpoint_coexistence"));
clientReceipt["newMsiProductCodes"]=new JsonArray(maintenanceCode);
var completeClient=clientNames.Select(name=>new ProductionGuard.InstalledService(name,new string('d',64))).ToArray();
void MaintenanceCheck(JsonObject receipt, GuardPhase phase, ProductionGuard.InstalledService[] services,
    ProductionGuard.InstalledMsi msi, string transactionCode, bool pass)
{
    using var doc=JsonDocument.Parse(receipt.ToJsonString());
    int evidenceChecks=0;
    try {
        ProductionGuard.Validate(doc.RootElement,"TEST-SERVER","client","1.0.0",new string('a',64),new string('b',64),now,
            (_,_)=>evidenceChecks++,()=>services,()=>[codes[0],maintenanceCode],phase,
            installedMsi: code => code == maintenanceCode ? msi : throw new InvalidDataException("Wrong product requested"), transactionProductCode:transactionCode);
        if(!pass)throw new Exception("Invalid maintenance accepted");
        if(evidenceChecks!=16)throw new Exception("Receipt evidence validation skipped");
    } catch(InvalidDataException) { if(pass)throw; }
}
foreach(var phase in new[]{GuardPhase.Repair,GuardPhase.Uninstall})
{
    if(GuardArguments.Parse([..cli,"--phase",phase.ToString().ToLowerInvariant(),"--product-code",maintenanceCode,"--reinstall",phase==GuardPhase.Repair?"ALL":"","--remove",phase==GuardPhase.Uninstall?"ALL":""]).Phase!=phase)throw new Exception("Maintenance CLI phase lost");
    foreach(var flags in new[]{new[]{"",""},new[]{"SOME",""},new[]{"ALL","SOME"},new[]{"ALL","ALL"}})
    {
        try { GuardArguments.Parse([..cli,"--phase",phase.ToString().ToLowerInvariant(),"--product-code",maintenanceCode,"--reinstall",flags[0],"--remove",flags[1]]); throw new Exception("Non-matching maintenance transaction accepted"); }
        catch(InvalidDataException) { }
    }
    var receipt=(JsonObject)clientReceipt.DeepClone();
    receipt["maintenance"]=new JsonObject { ["operation"]=phase.ToString().ToLowerInvariant(), ["installedProductCode"]=maintenanceCode, ["installedVersion"]="1.0.0", ["localPackageSha256"]=cacheHash };
    var valid=new ProductionGuard.InstalledMsi(5,maintenanceCode,"1.0.0",cacheHash);
    MaintenanceCheck(receipt,phase,completeClient,valid,maintenanceCode,true);
    var wrongOp=(JsonObject)receipt.DeepClone();wrongOp["maintenance"]!["operation"]=phase==GuardPhase.Repair?"uninstall":"repair";MaintenanceCheck(wrongOp,phase,completeClient,valid,maintenanceCode,false);
    MaintenanceCheck(receipt,phase,completeClient,valid with { State=2 },maintenanceCode,false);
    MaintenanceCheck(receipt,phase,completeClient,valid with { ProductCode=codes[0] },maintenanceCode,false);
    MaintenanceCheck(receipt,phase,completeClient,valid with { Version="2.0.0" },maintenanceCode,false);
    MaintenanceCheck(receipt,phase,completeClient,valid with { LocalPackageSha256=new string('e',64) },maintenanceCode,false);
    MaintenanceCheck(receipt,phase,completeClient,valid,codes[0],false);
    MaintenanceCheck(receipt,phase,completeClient[..4],valid,maintenanceCode,false);
    MaintenanceCheck(receipt,phase,[..completeClient[..4],completeClient[0]],valid,maintenanceCode,false);
    MaintenanceCheck(receipt,phase,[..completeClient,new("KermariaExtra",new string('d',64))],valid,maintenanceCode,false);
    MaintenanceCheck(receipt,phase,[..completeClient[..4],new(clientNames[4],new string('e',64))],valid,maintenanceCode,false);
    var noAuth=(JsonObject)receipt.DeepClone();noAuth.Remove("maintenance");MaintenanceCheck(noAuth,phase,completeClient,valid,maintenanceCode,false);
    var denied=(JsonObject)receipt.DeepClone();denied["confirmedByUser"]=false;MaintenanceCheck(denied,phase,completeClient,valid,maintenanceCode,false);
    for(int gateIndex=0;gateIndex<receipt["matrix"]!.AsArray().Count;gateIndex++)
    {
        var missing=(JsonObject)receipt.DeepClone();missing["matrix"]!.AsArray().RemoveAt(gateIndex);
        MaintenanceCheck(missing,phase,completeClient,valid,maintenanceCode,false);
    }
    var mismatch=(JsonObject)receipt.DeepClone();mismatch["maintenance"]!["installedVersion"]="2.0.0";MaintenanceCheck(mismatch,phase,completeClient,valid,maintenanceCode,false);
}
Console.WriteLine("PASS maintenance receipt, operation, registered MSI identity and complete service checks");
// Compile-time contract: existing six-argument callers use runtime; explicit phase also compiles.
Action<string,string,string,string,string,string> defaultVerify=(receipt,digest,target,edition,version,package)=>ProductionGuard.Verify(receipt,digest,target,edition,version,package);
Action<string,string,string,string,string,string,GuardPhase> explicitVerify=ProductionGuard.Verify;
if((GuardPhase)typeof(ProductionGuard).GetMethod("Verify")!.GetParameters()[6].DefaultValue! != GuardPhase.Runtime)throw new Exception("Verify default phase changed");
Console.WriteLine("PASS CLI 13/15 arguments, strict phase parsing, MSI install wiring and Verify runtime default");

// Hash the exact configured UTF-8 ImagePath, including quotes and arguments.
string image = "\"C:\\Program Files\\Kermaria VPN\\Server\\host.exe\" --role engine";
string exactHash=ProductionGuard.ImagePathSha256(image);
string independentHash=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(image)));
if(exactHash!=independentHash || ProductionGuard.ImagePathSha256(image+" ")==exactHash || ProductionGuard.ImagePathSha256(image+" --other")==exactHash)throw new Exception("ImagePath was normalized");
var exactReceipt=(JsonObject)full.DeepClone();
foreach(var row in exactReceipt["newServices"]!.AsArray())row!["commandLineSha256"]=exactHash;
foreach(var phase in new[]{GuardPhase.Install,GuardPhase.Runtime})
{
    var denial=(JsonObject)exactReceipt.DeepClone();denial["confirmedByUser"]=false;CheckFull(denial,false,phase:phase);
    var stale=(JsonObject)exactReceipt.DeepClone();stale["expiresAtUtc"]=now.AddMinutes(-1);CheckFull(stale,false,phase:phase);
    var fixture=(JsonObject)exactReceipt.DeepClone();fixture["matrix"]![0]!["scope"]="synthetic";CheckFull(fixture,false,phase:phase);
}
CheckFull(exactReceipt,true,serverNames.Select(name=>new ProductionGuard.InstalledService(name,exactHash)).ToArray(),occupied:true);
CheckFull(exactReceipt,false,[new(serverNames[0],ProductionGuard.ImagePathSha256(image+" "))]);
CheckFull(exactReceipt,false,[new("KermariaVpnNativeGateway",exactHash)]);
CheckFull(exactReceipt,false,phase:GuardPhase.Install,occupied:true);
Console.WriteLine("PASS exact ImagePath UTF-8 hashing and full-receipt runtime/install regression checks");

// MSI identity-model fixtures only: these GUIDs are not actual inventory.
var clientPost=(JsonObject)post.DeepClone();
clientPost["newServices"]=new JsonArray(clientNames.Select(name=>(JsonNode)new JsonObject{["name"]=name,["commandLineSha256"]=new string('a',64)}).ToArray());
string ownMsi="{87654321-4321-4321-4321-CBA987654321}";
clientPost["newMsiProductCodes"]=new JsonArray(ownMsi);
using(var doc=JsonDocument.Parse(clientPost.ToJsonString()))ProductionGuard.ValidatePostCleanup(doc.RootElement,"client",()=>[],()=>[codes[0],ownMsi]);
foreach(string other in new[]{"{99999999-9999-9999-9999-999999999999}",codes[0]})
{
    var invalid=(JsonObject)clientPost.DeepClone();invalid["newMsiProductCodes"]=new JsonArray(other);
    using var doc=JsonDocument.Parse(invalid.ToJsonString());
    try{ProductionGuard.ValidatePostCleanup(doc.RootElement,"client",()=>[],()=>[codes[0],ownMsi]);throw new Exception("unapproved or overlapping MSI identity accepted");}catch(InvalidDataException){}
}
Console.WriteLine("PASS 3 residual/new MSI identity-model checks; no real ProductCode asserted or MSI API invoked");

// Port is owner-selected, but the receipt must qualify the ACTUAL endpoint.
using(var doc=JsonDocument.Parse(post.ToJsonString()))
{
    ProductionGuard.ValidatePostCleanup(doc.RootElement,"server",()=>[],()=>codes,GuardPhase.Runtime,()=>false,9443);
    try{ProductionGuard.ValidatePostCleanup(doc.RootElement,"server",()=>[],()=>codes,GuardPhase.Runtime,()=>false,8443);throw new Exception("mismatched actual endpoint accepted");}catch(InvalidDataException){}
}
var arbitrary=(JsonObject)post.DeepClone();arbitrary["postCleanup"]!["tunnelPort"]=443;
using(var doc=JsonDocument.Parse(arbitrary.ToJsonString()))ProductionGuard.ValidatePostCleanup(doc.RootElement,"server",()=>[],()=>codes,GuardPhase.Runtime,()=>false,443);
var serverCli=(string[])cli.Clone();serverCli[8]="server";
try{GuardArguments.Parse(serverCli);throw new Exception("server omitted actual endpoint");}catch(InvalidDataException){}
if(GuardArguments.Parse([..serverCli,"--endpoint-port","443"]).Values["--endpoint-port"]!="443")throw new Exception("owner configured endpoint lost");
Console.WriteLine("PASS configured ports and actual endpoint/receipt binding; server CLI rejects omitted endpoint");
