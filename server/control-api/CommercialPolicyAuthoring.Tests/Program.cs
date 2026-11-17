using System.Text;
using System.Text.Json;

// Pure component fixtures: no SCM, installed service, real policy or network.
const string Organization="fixture-org";
string trust=new('a',64),profile=new('b',64);
string PathFor(string name)=>Path.GetFullPath(Path.Combine(Path.GetTempPath(),"kvp-transition-fixture",name));
var policy=new Dictionary<string,string>(StringComparer.Ordinal){
    ["document"]=PathFor("policy"),["signature"]=PathFor("signature"),["publicKey"]=PathFor("public"),
    ["history"]=PathFor("history"),["trustAnchor"]=PathFor("anchor"),["checkpoint"]=PathFor("checkpoint"),
    ["trustAnchorSha256"]=trust,["profileSha256"]=profile};
byte[] old=JsonSerializer.SerializeToUtf8Bytes(new{
    mode="COMMERCIAL",policy_organization=Organization,policy_document="old-document",policy_signature="old-signature",
    policy_public_key="old-public",policy_state="fixture-preserve-state",listeners_file="fixture-preserve-listeners",
    authentication=new{type="certificate",fixture="unchanged"},
    production_authority=new{history="old-history",trust_anchor="old-anchor",checkpoint="old-checkpoint",trust_anchor_sha256=trust,profile_sha256=profile}});
byte[] original=old.ToArray();
int checks=0;
void Check(bool condition,string message){checks++;if(!condition)throw new Exception(message);}
void Deny(byte[] config,string org,IReadOnlyDictionary<string,string> selection,string message){
    checks++;try{_=CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(config,org,selection);}
    catch(InvalidDataException){return;}
    throw new Exception(message);
}

byte[] candidate=CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(old,Organization,policy);
using(var parsed=JsonDocument.Parse(candidate)){
    var root=parsed.RootElement;var authority=root.GetProperty("production_authority");
    Check(root.GetProperty("policy_document").GetString()==policy["document"]&&root.GetProperty("policy_signature").GetString()==policy["signature"]&&root.GetProperty("policy_public_key").GetString()==policy["publicKey"],"policy paths not updated");
    Check(authority.GetProperty("history").GetString()==policy["history"]&&authority.GetProperty("trust_anchor").GetString()==policy["trustAnchor"]&&authority.GetProperty("checkpoint").GetString()==policy["checkpoint"],"authority paths not updated");
    Check(authority.GetProperty("trust_anchor_sha256").GetString()==trust&&authority.GetProperty("profile_sha256").GetString()==profile,"deployment pins changed");
    Check(root.GetProperty("policy_state").GetString()=="fixture-preserve-state"&&root.GetProperty("listeners_file").GetString()=="fixture-preserve-listeners"&&root.GetProperty("authentication").GetProperty("fixture").GetString()=="unchanged","unrelated configuration changed");
}
Check(old.AsSpan().SequenceEqual(original),"input buffer mutated");
Deny(old,"other-org",policy,"wrong organization accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["profileSha256"]=new string('c',64)},"implicit profile rebind accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["trustAnchorSha256"]=new string('d',64)},"implicit trust rotation accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["history"]="relative"},"relative path accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["unexpected"]="fixture"},"extra field accepted");
var missing=new Dictionary<string,string>(policy);missing.Remove("checkpoint");Deny(old,Organization,missing,"missing checkpoint accepted");
string duplicate="{\"mode\":\"COMMERCIAL\",\"mode\":\"COMMERCIAL\",\"policy_organization\":\"fixture-org\"}";
Deny(Encoding.UTF8.GetBytes(duplicate),Organization,policy,"duplicate JSON member accepted");
Console.WriteLine($"{checks} pure transition checks passed; no SCM or service operation.");
