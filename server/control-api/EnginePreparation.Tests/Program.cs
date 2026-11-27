using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

var assembly = typeof(EnginePreparationApi).Assembly;
const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
var inputType = typeof(EnginePreparationApi).GetNestedType("Input", BindingFlags.NonPublic)!;
var settingsType = assembly.GetType("CommercialCheckpointSettings", true)!;
var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
{
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true
};
int checks = 0;
void Check(bool condition)
{
    if (!condition) throw new InvalidOperationException($"Preparation contract check {checks + 1} failed");
    checks++;
}

var legacy = JsonNode.Parse("""
    {"operationId":"op","organizationId":"org","bindAddress":"127.0.0.1","port":443,
     "allowedPeers":[],"serverCertificatePath":"cert","policy":{},"reason":"test"}
    """)!.AsObject();
object Parse(JsonObject json) => JsonSerializer.Deserialize(json.ToJsonString(), inputType, options)!;
Check(inputType.GetProperty("IndexedCustody")!.GetValue(Parse(legacy)) is null);
Check(inputType.GetProperty("ManagedProtection")!.GetValue(Parse(legacy)) is null);
var managed = (JsonObject)legacy.DeepClone();
managed.Remove("policy");
managed["managedProtection"] = "initial_local";
object bootstrap = Parse(managed);
Check((string?)inputType.GetProperty("ManagedProtection")!.GetValue(bootstrap) == "initial_local");
Check(inputType.GetProperty("Policy")!.GetValue(bootstrap) is null);
Check(inputType.GetProperty("AuthorityId")!.GetValue(bootstrap) is null);
var selected = (JsonObject)legacy.DeepClone();
selected["indexedCustody"] = JsonNode.Parse("""
    {"providerIdentity":"provider","publicationDirectory":"directory","serverCaDer":"ca",
     "serverCrlDer":"crl","clientCertificateDer":"client"}
    """);
Check(inputType.GetProperty("IndexedCustody")!.GetValue(Parse(selected)) is not null);
selected["indexedCustody"]!["unexpected"] = true;
try { Parse(selected); Check(false); }
catch (JsonException) { Check(true); }

string checkpoint = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "checkpoint.json"));
var settings = Activator.CreateInstance(settingsType, "org", "authority", "https://example.invalid/v1/checkpoint",
    new string('a', 64), new string('b', 64), checkpoint)!;
var match = typeof(EnginePreparationApi).GetMethod("MatchesCustodian", flags)!;
bool Matches(string identity, string org, string? authority, string path) =>
    (bool)match.Invoke(null, [settings, "provider", identity, org, authority, path])!;
Check(Matches("provider", "org", "authority", checkpoint));
Check(!Matches("other", "org", "authority", checkpoint));
Check(!Matches("provider", "other", "authority", checkpoint));
Check(!Matches("provider", "org", "other", checkpoint));
Check(!Matches("provider", "org", null, checkpoint));
Check(!Matches("provider", "org", "authority", checkpoint + ".old"));

var config = JsonNode.Parse("""{"production_authority":{"history":"old"}}""")!.AsObject();
var custody = JsonNode.Parse("""{"host":"custodian.example","port":443}""")!.AsObject();
string directory = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "publications"));
typeof(EnginePreparationApi).GetMethod("AddIndexedCustody", flags)!.Invoke(null, [config, directory, custody]);
Check(config["production_authority"]!["history"]!.GetValue<string>() == "old");
Check(config["production_authority"]!["publication_directory"]!.GetValue<string>() == directory);
Check(config["startup_checkpoint_custodian"]!["host"]!.GetValue<string>() == "custodian.example");
Console.WriteLine($"PASS {checks} preparation input and provider identity checks");
