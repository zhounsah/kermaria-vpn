using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

if (args is ["--server-certificate-request-fixture"])
{
    ServerCertificateRequestTests.Run();
    return;
}

if (args is ["--managed-policy-compilation"])
{
    ManagedPolicyCompilationTests.Run(result =>
    {
        if (!result) throw new InvalidOperationException("Managed policy compilation invariant failed");
    });
    return;
}

if (args is ["--wss-profile-export-fixture", var tcpProfile, var wssProfile, var wssCertificateProfile])
{
    HubProfileExportTests.Run(Path.GetFullPath(tcpProfile), splitOutput: Path.GetFullPath(wssCertificateProfile),
        wssOutput: Path.GetFullPath(wssProfile));
    return;
}
if (args is ["--hub-profile-export-fixture", var profileExportFixture])
{
    HubProfileExportTests.Run(Path.GetFullPath(profileExportFixture));
    return;
}
if (args is ["--ad-profile-export-fixture", var localProfile, var directoryProfile])
{
    HubProfileExportTests.Run(Path.GetFullPath(localProfile), directoryOutput: Path.GetFullPath(directoryProfile));
    return;
}
if (args is ["--ad-group-profile-export-fixture", var baselineProfile, var groupMemberProfile])
{
    HubProfileExportTests.Run(Path.GetFullPath(baselineProfile), groupOutput: Path.GetFullPath(groupMemberProfile));
    return;
}
if (args is ["--hub-profile-export-fixture", var serverAuthorityProfile, var splitAuthorityProfile])
{
    HubProfileExportTests.Run(Path.GetFullPath(serverAuthorityProfile), Path.GetFullPath(splitAuthorityProfile));
    return;
}

if (args is ["--radsec-fixture"])
{
    await RadSecClientTests.RunAsync();
    return;
}
if (args is ["--radsec-fixture", var brokerScratch])
{
    await RadSecClientTests.RunAsync(Path.GetFullPath(brokerScratch));
    return;
}
if (args is ["--browser-radius-provider-fixture", var browserFixture, var fixtureOrganization, var fixtureHub])
{
    string fixture = Path.GetFullPath(browserFixture);
    if (!File.Exists(Path.Combine(fixture, "browser-fixture.token")))
        throw new InvalidDataException("Browser test data directory required");
    var product = new ConfigurationStore(fixture);
    new RadiusHubSettingsStore(fixture).Commit(product, fixtureOrganization, fixtureHub, 0,
        new RadiusHubProvider("localhost", 65534, "browser-fixture", new string('a', 64)),
        "fixture", "Configure an isolated browser test provider");
    return;
}
if (args is ["--browser-client-certificate-fixture", var certificateFixture])
{
    string fixture = Path.GetFullPath(certificateFixture);
    if (!File.Exists(Path.Combine(fixture, "browser-fixture.token")))
        throw new InvalidDataException("Browser test data directory required");
    using var key = RSA.Create(2048);
    var request = new CertificateRequest("CN=Client browser fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, true));
    using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    using var file = new FileStream(Path.Combine(fixture, "browser-client.cer"), FileMode.CreateNew, FileAccess.Write, FileShare.None);
    file.Write(certificate.Export(X509ContentType.Cert));
    return;
}
if (args is ["--admission-client-contract"])
{
    await AdmissionClientContractTests.RunAsync();
    return;
}
if (args is ["--checkpoint-client-fixture"])
{
    await CheckpointClientTests.RunAsync();
    return;
}
if (args is ["--local-rights-recovery-fixture", var localRightsFixture])
{
    CheckpointClientTests.CheckLocalRightsReceipt(Path.GetFullPath(localRightsFixture));
    return;
}
if (args is ["--initial-protection-prepare-fixture", var signer])
{
    await InitialProtectionSignerFixture.RunAsync(Path.GetFullPath(signer));
    return;
}
if (args is ["--organization-renewal-fixture", var renewalFixture])
{
    await OrganizationRenewalTests.RunAsync(Path.GetFullPath(renewalFixture));
    return;
}
if (args is ["--compile-managed-console-fixture", var baselinePolicy, var fixtureOutput])
{
    await ManagedPolicyConsoleFixture.Export(Path.GetFullPath(baselinePolicy), Path.GetFullPath(fixtureOutput));
    return;
}
if (args is ["--ha-external-exclusion"])
{
    await CommercialHaExternalExclusionTests.RunAsync();
    return;
}
if (args is ["--zabbix-transport"])
{
    await CommercialHaZabbixTests.RunAsync();
    return;
}
if (args is ["--ha-configuration-read-regression"])
{
    await HaConfigurationReadRegression.RunAsync();
    return;
}
if (args is ["--observe-ingress-vip-fixture"])
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
    var assembly = typeof(CommercialControl).Assembly;
    var settingsType = assembly.GetType("CommercialIngressVip", throwOnError: true)!;
    var addressType = assembly.GetType("WindowsHaAddress", throwOnError: true)!;
    var settings = Activator.CreateInstance(settingsType, "192.0.2.23", 24, Guid.NewGuid());
    var observe = addressType.GetMethod("Observe", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    var task = (Task)observe.Invoke(null, [settings, deadline.Token])!;
    await task;
    if (task.GetType().GetProperty("Result")?.GetValue(task)?.ToString() != "Absent")
        throw new InvalidOperationException("The read-only reserved VIP fixture did not verify absence.");
    Console.WriteLine("PASS Windows read-only observation of absent TEST-NET-1 ingress VIP; no network changes");
    return;
}
if(args.Length==2&&args[0]=="--initialize-browser-fixture")
{
 // Non-distributed fixture helper. This deliberately does not exercise or
 // imitate elevated machine-administrator provisioning under LocalSystem.
 string fixture=Path.GetFullPath(args[1]);StorageSecurity.EnsurePrivateDirectory(fixture);
 string tokenFile=Path.Combine(fixture,"browser-fixture.token");
 using var file=new FileStream(tokenFile,FileMode.CreateNew,FileAccess.Write,FileShare.None);
 file.Write(System.Text.Encoding.ASCII.GetBytes(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32))));
 Console.WriteLine("Independent current-user browser credential fixture; no machine provisioning proof");return;
}
int checks=0;void Check(bool result){checks++;if(!result)throw new Exception("Commercial HTTP invariant failed");}
ManagedPolicyCompilationTests.Run(Check);
{
    var select = typeof(EnginePreparationApi).GetMethod("SelectLocalControlPort",
        System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
    int automatic = (int)select.Invoke(null, [null, 443, 444])!;
    Check(automatic is >= 1 and <= 65535 and not (443 or 444));
    Check((int)select.Invoke(null, [9443, 443, 444])! == 9443);
    foreach (int invalid in new[] { 0, 443, 444, 65536 })
    {
        try { _ = select.Invoke(null, [invalid, 443, 444]); Check(false); }
        catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException)
        { Check(true); }
    }
}
{
    var catalog = typeof(EngineProvisionApi).GetMethod("CatalogAuthorityForHistory",
        System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
    string root = Path.Combine(Path.GetTempPath(), "policy-catalog-fixture");
    string authority = Path.Combine(root, "policy-authority", "authorities", "fixture-owner");
    object? Find(string path) => catalog.Invoke(null, [root, path]);
    Check((string?)Find(Path.Combine(authority, "custody", "publications", "revision.json")) == "fixture-owner");
    Check((string?)Find(Path.Combine(authority, "publications", "revision.json")) == "fixture-owner");
    Check(Find(Path.Combine(authority, "export", "publications", "revision.json")) is null);
    Check(Find(Path.Combine(root, "independent", "publications", "revision.json")) is null);
}
if (OperatingSystem.IsWindows())
{
 var read = typeof(EngineProvisionApi).GetMethod("ReadIngressRuntimeFrame",
    System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)!;
 using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
 int processId = Environment.ProcessId;
 int mismatchedId = processId == int.MaxValue ? processId - 1 : processId + 1;
 foreach (int claimedId in new[] { processId, mismatchedId })
 {
    string digest = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    bool match = claimedId == processId;
    using var relay = new System.IO.Pipes.NamedPipeServerStream(IngressRuntimeProtocol.PipeName(digest, claimedId),
        System.IO.Pipes.PipeDirection.InOut, 1, System.IO.Pipes.PipeTransmissionMode.Byte,
        System.IO.Pipes.PipeOptions.Asynchronous | System.IO.Pipes.PipeOptions.CurrentUserOnly);
    var fixture = ReplyFromFixture();
    try
    {
        var frame = await (Task<byte[]?>)read.Invoke(null, [digest, claimedId, deadline.Token])!;
        Check(match && frame is not null);
        var status = IngressRuntimeProtocol.Parse(frame!, digest, ["fixture"], DateTimeOffset.UtcNow);
        Check(status.ListenerBound && status.SelectionReady && status.Backends[0].ActiveRelays == 1);
    }
    catch (Exception e) when (!match && e.Message == "ingress_runtime_unavailable") { Check(true); }
    await fixture;

    async Task ReplyFromFixture()
    {
        await relay.WaitForConnectionAsync(deadline.Token);
        if (!match)
        {
            var received = new byte[1];
            Check(await relay.ReadAsync(received, deadline.Token) == 0);
            return;
        }
        await IngressRuntimeProtocol.ReadRequestAsync(relay, deadline.Token);
        var observation = new IngressRuntimeStatus(IngressRuntimeProtocol.Schema, digest,
            DateTimeOffset.UtcNow, true, true, "fixture", null, [new("fixture", true, 1, 25)]);
        await IngressRuntimeProtocol.WriteFrameAsync(relay, observation, deadline.Token);
    }
 }
}
{
 var type = typeof(EngineProvisionApi);
 const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.NonPublic;
 var contextType = type.GetNestedType("PreferenceContext", flags)!;
 var requestType = type.GetNestedType("PreferenceRequest", flags)!;
 var plan = type.GetMethod("PlanPreference", flags | System.Reflection.BindingFlags.Static)!;
 string digest = new('a', 64), scope = new('b', 64);
 string[] allowed = ["one", "two"];
 var context = Activator.CreateInstance(contextType, [digest, scope, allowed, "fixture-path"])!;
 var key1 = Guid.Parse("10000000-0000-4000-8000-000000000001");
 var key2 = Guid.Parse("10000000-0000-4000-8000-000000000002");
 object Request(ulong revision, string backend, Guid key, string reviewedScope) =>
    Activator.CreateInstance(requestType, [revision, backend, key, reviewedScope])!;
 IngressPreferenceState Plan(object request, IngressPreferenceState? state, string reason = "reviewed", string actor = "fixture") =>
    (IngressPreferenceState)plan.Invoke(null, [context, request, state, actor, reason])!;
 bool Refused(object request, IngressPreferenceState? state, string result, string reason = "reviewed", string actor = "fixture")
 {
    try { _ = Plan(request, state, reason, actor); return false; }
    catch (System.Reflection.TargetInvocationException e) { return e.InnerException?.Message == result; }
 }
 var initial = Request(0, "one", key1, scope);
 var first = Plan(initial, null);
 Check(first.Revision == 1 && first.PreferredBackendId == "one" && first.OperationId == key1);
 Check(ReferenceEquals(Plan(initial, first), first));
 Check(Refused(initial, first, "operation_key_conflict", reason: "changed"));
 Check(Refused(initial, first, "operation_key_conflict", actor: "other"));
 Check(Refused(Request(0, "two", key2, scope), first, "revision_conflict"));
 Check(Refused(Request(1, "two", key2, new string('c', 64)), first, "stale_scope"));
 Check(Refused(Request(1, "ONE", key2, scope), first, "backend_not_allowed"));
 var second = Plan(Request(1, "two", key2, scope), first);
 Check(second.Revision == 2 && second.PreferredBackendId == "two" && second.RequestSha256 != first.RequestSha256);
 Check(Refused(initial, second, "revision_conflict"));
 Check(Refused(Request(ulong.MaxValue, "two", key2, scope), first with { Revision = ulong.MaxValue }, "revision_exhausted"));
}
{
 var type = typeof(EngineProvisionApi);
 const System.Reflection.BindingFlags methods = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic;
 var derive = type.GetMethod("AdmissionScope", methods)!;
 var require = type.GetMethod("RequireAdmissionScope", methods)!;
 var parse = type.GetMethod("ParseAdmissionInput", methods)!;
 string id = new('1', 32), nextId = new('2', 32), config = new('A', 64);
 string Scope(string operation, string digest, string organization) =>
    (string)derive.Invoke(null, [operation, digest, organization])!;
 string scope = Scope(id, config, "fixture");
 Check(scope.Length == 64 && scope.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'));
 Check(scope == Scope(id, config.ToLowerInvariant(), "fixture"));
 Check(scope != Scope(nextId, config, "fixture") && scope != Scope(id, new string('B', 64), "fixture") &&
    scope != Scope(id, config, "other"));
 require.Invoke(null, [scope, scope]);
 require.Invoke(null, [null, scope]);
 try
 {
    require.Invoke(null, [Scope(nextId, config, "fixture"), scope]);
    Check(false);
 }
 catch (System.Reflection.TargetInvocationException e)
 {
    Check(e.InnerException?.Message == "engine_admission_scope_changed");
 }
 const string body = """{"baseRevision":0,"admission":"draining","key":"00112233-4455-6677-8899-aabbccddeeff"}""";
 string WithScope(string expected) => body[..^1] + "," + JsonSerializer.Serialize("expectedScope") + ":" + JsonSerializer.Serialize(expected) + "}";
 object? InputScope(string payload)
 {
    object value = parse.Invoke(null, [System.Text.Encoding.UTF8.GetBytes(payload)])!;
    return value.GetType().GetProperty("ExpectedScope")!.GetValue(value);
 }
 Check(InputScope(body) is null && (string?)InputScope(WithScope(scope)) == scope);
 foreach (string malformed in new[] { WithScope("short"), WithScope(new string('A', 64)), body[..^1] + ",\"expectedScope\":null}" })
 {
    try { _ = InputScope(malformed); Check(false); }
    catch (System.Reflection.TargetInvocationException e) { Check(e.InnerException?.Message == "invalid_request"); }
 }
}
// These fixtures validate the projected MSI rollback without opening live files.
{
    var method = typeof(EngineProvisionApi).GetMethod("ReadMsiRestorePlan", System.Reflection.BindingFlags.Static |
        System.Reflection.BindingFlags.NonPublic)!;
    const string transaction = "00112233445566778899aabbccddeeff";
    byte[] previous = [1, 2, 3], updated = [4, 5, 6], changed = [7];
    string Digest(byte[] data) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));
    var entry = new { name = "host.json", oldSha256 = Digest(previous), newSha256 = Digest(updated) };
    byte[] Record(string id = transaction, bool owned = true, string? file = null, bool duplicate = false) =>
        JsonSerializer.SerializeToUtf8Bytes(new { schema = "kermaria-engine-package-refresh-v1", operation = id,
            installerManaged = owned, replayJournalsMustNotBeRestored = true,
            files = duplicate ? new[] { entry, entry } : new[] { entry with { name = file ?? entry.name } } });
    var destinations = new Dictionary<string, string> { ["host.json"] = "fixture-host" };
    object[] Plan(byte[] pending, byte[] backup, byte[] current) =>
        ((System.Collections.IEnumerable)method.Invoke(null, [pending, transaction, destinations,
            (Func<string, byte[]>)(_ => backup), (Func<string, byte[]>)(_ => current)])!).Cast<object>().ToArray();
    void Reject(byte[] record, byte[] backup, byte[] current, string reason)
    {
        try { _ = Plan(record, backup, current); Check(false); }
        catch (System.Reflection.TargetInvocationException error) { Check(error.InnerException?.Message == reason); }
    }
    var change = Plan(Record(), previous, updated).Single();
    Check((string?)change.GetType().GetProperty("Path")!.GetValue(change) == "fixture-host");
    Check(((byte[])change.GetType().GetProperty("Next")!.GetValue(change)!).SequenceEqual(previous));
    Check(Plan(Record(), previous, previous).Length == 0);
    Reject(Record(), changed, updated, "msi_package_rollback_backup_changed");
    Reject(Record(), previous, changed, "msi_package_rollback_current_changed");
    Reject(Record(id: new string('1', 32)), previous, updated, "msi_package_rollback_record_invalid");
    Reject(Record(owned: false), previous, updated, "msi_package_rollback_record_invalid");
    Reject(Record(file: "replay.json"), previous, updated, "msi_package_rollback_record_invalid");
    Reject(Record(duplicate: true), previous, updated, "msi_package_rollback_record_invalid");
}
// Software binding projects only the new package hashes. Policy and journal
// paths in this fixture deliberately do not refer to any existing files.
{
    const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic;
    var api = typeof(EngineProvisionApi);
    var payload = Activator.CreateInstance(api.GetNestedType("Payload", System.Reflection.BindingFlags.NonPublic)!,
        ["fixture-host", "fixture-engine", "fixture-manifest", "fixture-signer", "new-host", "new-engine",
            "new-manifest", "fixture-broker", "new-broker"])!;
    var host = JsonSerializer.SerializeToUtf8Bytes(new { schema = "kermaria-commercial-engine-host-v1", enginePath = "fixture-engine",
        manifestPath = "fixture-manifest", signerSha256 = "fixture-signer", engineSha256 = "old-engine", manifestSha256 = "old-manifest" });
    var rebound = (System.Text.Json.Nodes.JsonObject)api.GetMethod("RepinHost", flags)!.Invoke(null, [host, payload])!;
    Check((string?)rebound["engineSha256"] == "new-engine" && (string?)rebound["manifestSha256"] == "new-manifest");
    Check((string?)rebound["signerSha256"] == "fixture-signer");
    var engine = JsonSerializer.SerializeToUtf8Bytes(new { policy_document = "missing-policy", policy_signature = "missing-signature",
        administration = new { journal_file = "missing-journal" }, authentication = new { type = "directory_broker",
            broker_executable = "fixture-broker", broker_executable_sha256 = "old-broker" } });
    byte[] next = (byte[])api.GetMethod("RepinExistingBroker", flags)!.Invoke(null, [engine, payload])!;
    var expected = System.Text.Json.Nodes.JsonNode.Parse(engine)!;
    expected["authentication"]!["broker_executable_sha256"] = "new-broker";
    Check(System.Text.Json.Nodes.JsonNode.DeepEquals(expected, System.Text.Json.Nodes.JsonNode.Parse(next)));
}
// The package handshake parser is exercised without SCM or a real engine.
{
 var parse=typeof(EngineProvisionApi).GetMethod("ValidJournalCheck",System.Reflection.BindingFlags.Static|System.Reflection.BindingFlags.NonPublic)!;
 string fixtureHash=new string('a',64);
 bool Accept(string json,string org="fixture",string digest="") => (bool)parse.Invoke(null,[json,org,digest==""?fixtureHash:digest])!;
 string valid=JsonSerializer.Serialize(new {schema="kermaria-engine-control-journal-check-v1",organization="fixture",journalSha256=fixtureHash,recordCount=0UL,admissionRevision=0UL,admission="open"});
 Check(Accept(valid));
 Check(!Accept(valid.Replace("\"open\"","\"draining\"")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":18446744073709551615")));
 Check(Accept(valid.Replace("\"recordCount\":0","\"recordCount\":1").Replace("\"admissionRevision\":0","\"admissionRevision\":1").Replace("\"open\"","\"draining\"")));
 Check(Accept(valid.Replace("\"recordCount\":0","\"recordCount\":10000").Replace("\"admissionRevision\":0","\"admissionRevision\":10000")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":10001")));
 Check(!Accept(valid.Replace("\"admissionRevision\":0","\"admissionRevision\":1")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":1").Replace("\"admissionRevision\":0","\"admissionRevision\":1")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":2").Replace("\"admissionRevision\":0","\"admissionRevision\":2").Replace("\"open\"","\"draining\"")));
 Check(!Accept(valid,"other") && !Accept(valid,"fixture",new string('b',64)));
 Check(!Accept(valid.Replace(fixtureHash,fixtureHash.ToUpperInvariant()),"fixture",fixtureHash.ToUpperInvariant()));
 Check(!Accept(valid.Replace("\"open\"","\"closed\"")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":-1")));
 Check(!Accept(valid.Replace("\"recordCount\":0","\"recordCount\":18446744073709551616")));
 Check(!Accept(valid.Replace("\"admissionRevision\":0","\"admissionRevision\":1.0")));
 Check(!Accept(valid.Replace("\"admission\":\"open\"","\"admission\":null")));
 Check(!Accept(valid.Replace("\"admission\":\"open\"","\"admission\":\"open\",\"extra\":1")));
 Check(!Accept(valid.Replace("\"admission\":\"open\"","\"admission\":\"open\",\"admission\":\"open\"")));
 Check(!Accept(valid.Replace(",\"recordCount\":0","")) && !Accept("{}") && !Accept("ok") && !Accept(valid+valid));
 Check(!Accept(valid.Replace("kermaria-engine-control-journal-check-v1","old")));
 var ownerType=typeof(EngineProvisionApi);
 var payloadType=ownerType.GetNestedType("Payload",System.Reflection.BindingFlags.NonPublic)!;
 var payload=Activator.CreateInstance(payloadType,["fixture","fixture","fixture","fixture","fixture","fixture","fixture","fixture","fixture"])!;
 var preflight=ownerType.GetMethod("VerifyRefreshJournal",System.Reflection.BindingFlags.Static|System.Reflection.BindingFlags.NonPublic)!;
 byte[] Config(string org,string journal) => JsonSerializer.SerializeToUtf8Bytes(new {policy_organization=org,administration=new {journal_file=journal}});
 async Task<bool> Refused(byte[] oldConfig,byte[] newConfig)
 {
  try { await (Task)preflight.Invoke(null,[payload,"unused",oldConfig,newConfig])!; return false; }
  catch(Exception e) { return e.Message=="package_refresh_journal_preflight_failed"; }
 }
 Check(await Refused(Config("fixture","not-absolute"),Config("fixture","not-absolute")));
 Check(await Refused(Config("fixture","not-absolute"),Config("other","not-absolute")));
 Check(await Refused(Config("fixture","first"),Config("fixture","second")));
 Check(await Refused("{}"u8.ToArray(),"{}"u8.ToArray()));
}
if (!(args.Length == 1 && args[0] == "--parse-only"))
{
string root=Path.GetFullPath(args[0]);Directory.CreateDirectory(root);string directory=Path.Combine(root,Guid.NewGuid().ToString("N"));StorageSecurity.EnsurePrivateDirectory(directory);
string tokenPath=Path.Combine(directory,"test-admin-token.txt");string token=Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));File.WriteAllText(tokenPath,token);
await using var app=CommercialControl.Build(["--data-dir",directory,"--management-url","http://127.0.0.1:0","--admin-token-file",tokenPath,"--administrator-id","fixture-admin"]);
await app.StartAsync();
try{
 string address=app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();using var client=new HttpClient{BaseAddress=new Uri(address)};
 using(var response=await client.GetAsync("/api/v1/product")){var data=JsonDocument.Parse(await response.Content.ReadAsStringAsync());Check(response.IsSuccessStatusCode&&!data.RootElement.GetProperty("networkObjectsCreatedAutomatically").GetBoolean()&&data.RootElement.GetProperty("dataAdmission").GetString()=="denied_until_independently_authorized_policy");}
 Check((await client.GetAsync("/api/v1/configuration")).StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.GetAsync("/api/v1/admin/session")).StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.GetAsync("/api/v1/local-hub-accounts/fixture/fixture")).StatusCode==HttpStatusCode.Unauthorized);
 using(var managedReview=await client.PostAsync("/api/v1/policy-authoring/local-rights/prepare-current",null))
    Check(managedReview.StatusCode==HttpStatusCode.Unauthorized);
 using(var engineEvidence=await client.GetAsync("/api/v1/policy-authoring/authorities/fixture/engine-policy"))
    Check(engineEvidence.StatusCode==HttpStatusCode.Unauthorized);
 using(var attachments=await client.GetAsync("/api/v1/policy-authoring/managed-attachments/fixture/fixture-hub"))
    Check(attachments.StatusCode==HttpStatusCode.Unauthorized);
 using(var audit=await client.GetAsync("/api/v1/policy-authoring/authorities/fixture/history"))
    Check(audit.StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.GetAsync("/api/v1/ha")).StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.GetAsync("/api/v1/ha/configuration")).StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.GetAsync("/api/v1/ha/coordination")).StatusCode==HttpStatusCode.Unauthorized);
 using(var externalConfig=await client.PostAsync("/api/v1/ha/configuration/acquire-after-exclusion",null))
    Check(externalConfig.StatusCode==HttpStatusCode.Unauthorized);
 using(var externalVip=await client.PostAsync("/api/v1/ha/ingress-vip/acquire-after-exclusion",null))
    Check(externalVip.StatusCode==HttpStatusCode.Unauthorized);
 const string maintenanceRoute = "/api/v1/engine-setup/admission-maintenance";
 using(var maintenance=await client.GetAsync(maintenanceRoute))
    Check(maintenance.StatusCode==HttpStatusCode.Unauthorized);
 using(var maintenance=await client.PutAsync(maintenanceRoute,null))
    Check(maintenance.StatusCode==HttpStatusCode.Unauthorized);
 const string preferenceRoute = "/api/v1/engine-setup/ingress/relay/preference";
 const string runtimeRoute = "/api/v1/engine-setup/ingress/relay/runtime";
 using(var runtime=await client.GetAsync(runtimeRoute))
    Check(runtime.StatusCode==HttpStatusCode.Unauthorized);
 using(var preference=await client.GetAsync(preferenceRoute))
    Check(preference.StatusCode==HttpStatusCode.Unauthorized);
 using(var preference=await client.PutAsync(preferenceRoute,null))
    Check(preference.StatusCode==HttpStatusCode.Unauthorized);
 using(var vipStatus=await client.GetAsync("/api/v1/ha/ingress-vip"))
    Check(vipStatus.StatusCode==HttpStatusCode.Unauthorized);
 const string migrationRoute = "/api/v1/ha/configuration/local-accounts-migration";
 using(var previewMigration=await client.GetAsync(migrationRoute))
    Check(previewMigration.StatusCode==HttpStatusCode.Unauthorized);
 using(var attemptMigration=await client.PostAsync(migrationRoute,null))
    Check(attemptMigration.StatusCode==HttpStatusCode.Unauthorized);
 using(var catchUp=await client.PostAsync("/api/v1/ha/configuration/catch-up",null))
    Check(catchUp.StatusCode==HttpStatusCode.Unauthorized);
 using(var confirm=await client.PostAsync("/api/v1/ha/configuration/confirm-replica",null))
    Check(confirm.StatusCode==HttpStatusCode.Unauthorized);
 Check((await client.PostAsync("/internal/ha/v1/ownership",null)).StatusCode==HttpStatusCode.NotFound);
 foreach (var role in new[] { "relay", "observation" })
 {
    var route = "/api/v1/engine-setup/ingress/" + role;
    using var info = await client.GetAsync(route);
    Check(info.StatusCode == HttpStatusCode.Unauthorized);
    foreach (var operation in new[] { "prepare", "register", "start", "stop", "remove" })
    {
        using var response = await client.PostAsync(route + "/" + operation,
            new StringContent("{}", System.Text.Encoding.UTF8, "application/json"));
        Check(response.StatusCode == HttpStatusCode.Unauthorized);
    }
 }
 client.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",token);
 using(var audit=await client.GetAsync("/api/v1/policy-authoring/authorities/fixture/history"))
 {
    using var state = JsonDocument.Parse(await audit.Content.ReadAsStringAsync());
    Check(audit.StatusCode==HttpStatusCode.Conflict && !state.RootElement.TryGetProperty("publications",out _));
 }
 var filesBeforeRuntime = Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
    .ToDictionary(path => path, path => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))));
 using(var runtime=await client.GetAsync(runtimeRoute))
 {
    using var result = JsonDocument.Parse(await runtime.Content.ReadAsStringAsync());
    Check(runtime.StatusCode == HttpStatusCode.ServiceUnavailable && runtime.Headers.CacheControl?.NoStore == true &&
        result.RootElement.GetProperty("available").ValueKind == JsonValueKind.False &&
        !result.RootElement.TryGetProperty("backends", out _) && !Directory.Exists(Path.Combine(directory, "ingress-provision")));
 }
 var filesAfterRuntime = Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
    .ToDictionary(path => path, path => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))));
 Check(filesBeforeRuntime.Count == filesAfterRuntime.Count && filesBeforeRuntime.All(pair =>
    filesAfterRuntime.TryGetValue(pair.Key, out var digest) && digest == pair.Value));
 if (OperatingSystem.IsWindows())
 {
    using (var response = await client.GetAsync(preferenceRoute))
    {
        using var status = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Check(response.StatusCode == HttpStatusCode.Conflict &&
            response.Headers.CacheControl?.NoStore == true &&
            status.RootElement.GetProperty("reason").GetString() == "ingress_ownership_missing" &&
            status.RootElement.GetProperty("error").GetString() == "ingress_ownership_missing" &&
            !Directory.Exists(Path.Combine(directory, "ingress-provision")));
    }
    foreach (string body in new[] {
        "{}",
        "{\"baseRevision\":0,\"preferredBackendId\":\"fixture\",\"key\":\"00112233-4455-6677-8899-AABBCCDDEEFF\",\"expectedScope\":\"" + new string('a',64) + "\"}",
        "{\"baseRevision\":0,\"preferredBackendId\":\"fixture\",\"key\":\"00112233-4455-6677-8899-aabbccddeeff\",\"expectedScope\":\"" + new string('A',64) + "\"}"
    })
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, preferenceRoute);
        request.Headers.Add("X-Change-Reason", "fixture");
        request.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(request);
        using var result = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Check(response.StatusCode == HttpStatusCode.Conflict && result.RootElement.GetProperty("reason").GetString() == "invalid_request");
    }
 }
 using(var maintenance=await client.GetAsync(maintenanceRoute))
 {
    using var result = JsonDocument.Parse(await maintenance.Content.ReadAsStringAsync());
    Check(maintenance.StatusCode==HttpStatusCode.ServiceUnavailable &&
        !result.RootElement.TryGetProperty("activeSessions",out _) && !result.RootElement.TryGetProperty("pendingSessions",out _));
 }
 using(var vipAcquire=await client.PostAsync("/api/v1/ha/ingress-vip/acquire",null))
    Check(vipAcquire.StatusCode==HttpStatusCode.NotFound);
 using(var session = JsonDocument.Parse(await client.GetStringAsync("/api/v1/admin/session")))
    Check(session.RootElement.GetProperty("haAdministrationMode").GetString()=="windows-engine" &&
        !session.RootElement.GetProperty("ingressVipAdministrationEnabled").GetBoolean() &&
        session.RootElement.GetProperty("engineAdmissionMaintenanceEnabled").GetBoolean() &&
        session.RootElement.GetProperty("ingressPreferenceAdministrationEnabled").GetBoolean() &&
        session.RootElement.GetProperty("ingressRuntimeObservationEnabled").GetBoolean());
 using(var attemptMigration=await client.PostAsync(migrationRoute,null))
    Check(attemptMigration.StatusCode==HttpStatusCode.NotFound);
 Check((await client.GetAsync("/api/v1/ha/configuration")).StatusCode==HttpStatusCode.MethodNotAllowed);
 using(var catchUp=await client.PostAsync("/api/v1/ha/configuration/catch-up",null))
    Check(catchUp.StatusCode==HttpStatusCode.NotFound);
 using(var confirm=await client.PostAsync("/api/v1/ha/configuration/confirm-replica",null))
    Check(confirm.StatusCode==HttpStatusCode.NotFound);
 foreach (var role in new[] { "relay", "observation" })
 {
    var route = "/api/v1/engine-setup/ingress/" + role;
    using var info = await client.GetAsync(route);
    using var state = JsonDocument.Parse(await info.Content.ReadAsStringAsync());
    Check(info.IsSuccessStatusCode && state.RootElement.GetProperty("role").GetString() == role &&
        state.RootElement.GetProperty("serviceName").GetString() ==
            (role == "relay" ? "KermariaVpnTcpIngress" : "KermariaVpnIngressObservation"));
    using var crossOrigin = new HttpRequestMessage(HttpMethod.Post, route + "/register");
    crossOrigin.Headers.Add("Origin", "https://different.example");
    crossOrigin.Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
    using var forbidden = await client.SendAsync(crossOrigin);
    Check(forbidden.StatusCode == HttpStatusCode.Forbidden);
    if (OperatingSystem.IsWindows())
    {
        var body = JsonSerializer.Serialize(new { configPath = Path.Combine(directory, "fixture.json"), reason = "Registration review fixture" });
        using var unreviewed = await client.PostAsync(route + "/register", new StringContent(body, System.Text.Encoding.UTF8, "application/json"));
        using var rejected = JsonDocument.Parse(await unreviewed.Content.ReadAsStringAsync());
        Check(unreviewed.StatusCode == HttpStatusCode.Conflict &&
            rejected.RootElement.GetProperty("reason").GetString() == "ingress_review_required");
    }
 }
 Check(!Directory.Exists(Path.Combine(directory, "ingress-provision")));
 if(OperatingSystem.IsWindows())
 {
    using var response=await client.GetAsync("/api/v1/ha");
    using var data=JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    Check(response.IsSuccessStatusCode&&data.RootElement.GetProperty("state").GetString()=="unconfigured");
    Check(!File.Exists(Path.Combine(directory,WindowsHaStorage.SettingsName))&&
        !File.Exists(Path.Combine(directory,WindowsHaStorage.OwnershipName)));
 }
 using(var response=await client.GetAsync("/api/v1/configuration")){using var data=JsonDocument.Parse(await response.Content.ReadAsStringAsync());Check(response.IsSuccessStatusCode&&data.RootElement.GetProperty("revision").GetUInt64()==0&&data.RootElement.GetProperty("hubs").GetArrayLength()==0&&data.RootElement.GetProperty("modules").GetArrayLength()==0);}
 var fixture=ProductConfiguration.Empty with{Organizations=[new("fixture","Explicit fixture")],Hubs=[new("fixture-hub","fixture","L3")]};
 async Task<HttpResponseMessage> Put(string expected,string? origin=null){using var request=new HttpRequestMessage(HttpMethod.Put,"/api/v1/configuration");request.Headers.TryAddWithoutValidation("If-Match",expected);request.Headers.Add("X-Change-Reason","independent HTTP fixture");request.Headers.Add("X-Administrator","spoofed-untrusted-actor");if(origin is not null)request.Headers.Add("Origin",origin);request.Content=new StringContent(JsonSerializer.Serialize(fixture,new JsonSerializerOptions{PropertyNamingPolicy=JsonNamingPolicy.CamelCase}),System.Text.Encoding.UTF8,"application/json");return await client.SendAsync(request);}
 Check((await Put("0","https://different.example")).StatusCode==HttpStatusCode.Forbidden);
 Check((await Put("0",address)).IsSuccessStatusCode);
 Check((await Put("0")).StatusCode==HttpStatusCode.Conflict);
 const string managedAttachmentsRoute = "/api/v1/policy-authoring/managed-attachments/fixture/fixture-hub";
 using(var initial = JsonDocument.Parse(await client.GetStringAsync(managedAttachmentsRoute)))
    Check(initial.RootElement.GetProperty("revision").GetString()=="0" &&
        initial.RootElement.GetProperty("attachments").GetArrayLength()==0);
 async Task<HttpResponseMessage> SaveAttachments(string revision, object[] attachments)
 {
    using var request=new HttpRequestMessage(HttpMethod.Put,managedAttachmentsRoute);
    request.Headers.Add("X-Change-Reason","managed access fixture");
    request.Content=new StringContent(JsonSerializer.Serialize(new { expectedRevision=revision, attachments }),
        System.Text.Encoding.UTF8,"application/json");
    return await client.SendAsync(request);
 }
 var adAttachment = new { kind="ad", identityId="S-1-5-21-1-2-3-1001",groupSid="S-1-5-21-1-2-3-1201",
     vlanId=44,sourceMac="02:00:00:00:00:02",allowedModes=new[] { "l2" },joinedEthernet=true };
 using(var edited=await SaveAttachments("0",[adAttachment]))
 {
    using var state=JsonDocument.Parse(await edited.Content.ReadAsStringAsync());
    Check(edited.IsSuccessStatusCode && state.RootElement.GetProperty("revision").GetString()=="1" &&
        state.RootElement.GetProperty("attachments")[0].GetProperty("groupSid").GetString()==adAttachment.groupSid);
 }
 using(var stale = await SaveAttachments("0",[])) Check(stale.StatusCode==HttpStatusCode.Conflict);
 using(var removedAttachment = await SaveAttachments("1",[])) Check(removedAttachment.IsSuccessStatusCode);
 using(var saved = JsonDocument.Parse(await client.GetStringAsync(managedAttachmentsRoute)))
    Check(saved.RootElement.GetProperty("revision").GetString()=="2" && saved.RootElement.GetProperty("attachments").GetArrayLength()==0);
 const string managedReviewRoute = "/api/v1/policy-authoring/local-rights/prepare-current";
 using(var review=await client.PostAsync(managedReviewRoute,new StringContent(
     """{"organizationId":"fixture","hubId":"fixture-hub","accountRevision":"0"}""",System.Text.Encoding.UTF8,"application/json")))
 {
    using var body=JsonDocument.Parse(await review.Content.ReadAsStringAsync());
    Check(review.StatusCode==HttpStatusCode.Conflict &&
        body.RootElement.GetProperty("error").GetString()=="local_rights_engine_unavailable");
 }
 using(var review=await client.PostAsync(managedReviewRoute,new StringContent(
     """{"organizationId":"foreign","hubId":"fixture-hub","accountRevision":"0"}""",System.Text.Encoding.UTF8,"application/json")))
     Check(review.StatusCode==HttpStatusCode.NotFound);
 Check(File.ReadAllText(Path.Combine(directory,"configuration-history.json")).Contains("fixture-admin")&&!File.ReadAllText(Path.Combine(directory,"configuration-history.json")).Contains("spoofed-untrusted-actor"));
 Check((await client.PostAsync("/api/v1/modules/unknown/activate",null)).StatusCode==HttpStatusCode.BadRequest);
 Check((await client.DeleteAsync("/api/v1/modules/unknown/package")).StatusCode==HttpStatusCode.BadRequest);
 async Task<HttpStatusCode> Uninstall(string revision){using var request=new HttpRequestMessage(HttpMethod.Delete,"/api/v1/modules/unknown/package");request.Headers.TryAddWithoutValidation("If-Match",revision);request.Headers.Add("X-Change-Reason","uninstall fixture");using var response=await client.SendAsync(request);return response.StatusCode;}
 Check(await Uninstall("0")==HttpStatusCode.Conflict);
 Check(await Uninstall("1")==HttpStatusCode.BadRequest);

 using var reopened=new HttpClient{BaseAddress=new Uri(address)};reopened.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",token);
 Check((await reopened.GetAsync("/api/v1/configuration")).IsSuccessStatusCode);

 // Enrollment while an older runtime is still serving must close its write path.
 Directory.CreateDirectory(ConfigurationStore.AuthorityDirectory(directory));
 using var enrolledWrite = await Put("1", address);
 using var enrolledBody = JsonDocument.Parse(await enrolledWrite.Content.ReadAsStringAsync());
 Check(enrolledWrite.StatusCode == HttpStatusCode.ServiceUnavailable &&
    enrolledBody.RootElement.GetProperty("error").GetString() == "configuration_authority_restart_required");
 Check(new ConfigurationStore(directory).Read().Revision == 1);
 bool startupRefused = false;
 try
 {
    await using var invalid = CommercialControl.Build(["--data-dir",directory,"--management-url","http://127.0.0.1:0",
        "--admin-token-file",tokenPath,"--administrator-id","fixture-admin"]);
 }
 catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException)
 {
    startupRefused = true;
 }
 Check(startupRefused);
}
finally{await app.StopAsync();}
}
WindowsHaTests.CheckInvariants(Check);
var parser = typeof(CommercialControl).Assembly.GetType("CommercialHaConfiguration", throwOnError: true)!
    .GetMethod("Parse", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
var validHa = JsonSerializer.Serialize(new
{
    schema = "kermaria-configuration-ha-v1",
    topology = new { clusterId="fixture", generation=1, localNode="a", peerNode="b", configurationOwner="a", ingressOwner="b" },
    listenAddress="127.0.0.1", listenPort=19443, peerAddress="127.0.0.2", peerPort=19443, peerServerName="node.example.test",
    serverCertificateSha256=new string('a',64), clientCertificateSha256=new string('b',64),
    peerServerSha256=new string('c',64), peerClientSha256=new string('d',64), maxConcurrentClients=4, timeoutMs=3000
});
var parsedHa = parser.Invoke(null,[System.Text.Encoding.UTF8.GetBytes(validHa)])!;
var forwarding = parsedHa.GetType().GetProperty("ForwardPeerMutations")!;
var localAccounts = parsedHa.GetType().GetProperty("ReplicateLocalHubAccounts")!;
Check(forwarding.GetValue(parsedHa) is false);
Check(forwarding.GetValue(parser.Invoke(null,[System.Text.Encoding.UTF8.GetBytes(validHa[..^1] + ",\"forwardPeerMutations\":true}")])) is true);
Check(localAccounts.GetValue(parsedHa) is false);
Check(localAccounts.GetValue(parser.Invoke(null,[System.Text.Encoding.UTF8.GetBytes(validHa[..^1] + ",\"replicateLocalHubAccounts\":true}")])) is true);
string WithVip(string vip) => validHa[..^1] + ",\"ingressVip\":" + vip + "}";
object ParseHa(string json) => parser.Invoke(null, [System.Text.Encoding.UTF8.GetBytes(json)])!;
string vipId = "11111111-1111-1111-1111-111111111111";
string vipJson = "{\"serviceAddress\":\"192.0.2.10\",\"prefixLength\":24,\"interfaceId\":\"" + vipId + "\"}";
var vipProperty = parsedHa.GetType().GetProperty("IngressVip")!;
Check(vipProperty.GetValue(parsedHa) is null && vipProperty.GetValue(ParseHa(WithVip("null"))) is null);
object vip = vipProperty.GetValue(ParseHa(WithVip(vipJson)))!;
var identity = vip.GetType().GetProperty("IdentitySha256", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
string hash = (string)identity.GetValue(vip)!;
Check(hash.Length == 64 && hash == (string)identity.GetValue(vipProperty.GetValue(ParseHa(WithVip(vipJson.Replace(vipId, "22222222-2222-2222-2222-222222222222"))))!)!);
Check(hash != (string)identity.GetValue(vipProperty.GetValue(ParseHa(WithVip(vipJson.Replace("24", "25"))))!)!);
Check(hash != (string)identity.GetValue(vipProperty.GetValue(ParseHa(WithVip(vipJson.Replace("192.0.2.10", "192.0.2.11"))))!)!);
var adapterType = typeof(CommercialControl).Assembly.GetType("WindowsHaAddress", true)!;
object badAdapterSettings = Activator.CreateInstance(vip.GetType(), "192.0.2.10'; throw 'injected", 24, Guid.NewGuid())!;
foreach (string method in new[] { "Observe", "Assign", "Withdraw" })
{
    var operation = adapterType.GetMethod(method, System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static,
        null, [vip.GetType(), typeof(CancellationToken)], null)!;
    bool refused = false;
    try { await (Task)operation.Invoke(null, [badAdapterSettings, CancellationToken.None])!; }
    catch (InvalidDataException) { refused = true; }
    Check(refused);
}
foreach (string badVip in new[] {
    vipJson.Replace("192.0.2.10", "0.0.0.0"), vipJson.Replace("192.0.2.10", "127.0.0.1"),
    vipJson.Replace("192.0.2.10", "127.0.0.2"), vipJson.Replace("192.0.2.10", "169.254.1.1"),
    vipJson.Replace("192.0.2.10", "224.0.0.1"), vipJson.Replace("192.0.2.10", "192.0.2.0"),
    vipJson.Replace("192.0.2.10", "192.0.2.255"), vipJson.Replace("192.0.2.10", "192.000.2.10"),
    vipJson.Replace("192.0.2.10", "::ffff:192.0.2.10"), vipJson.Replace("\"prefixLength\":24", "\"prefixLength\":0"),
    vipJson.Replace("\"prefixLength\":24", "\"prefixLength\":33"), vipJson.Replace(vipId, Guid.Empty.ToString()),
    vipJson.Replace(",\"interfaceId\":\"" + vipId + "\"", ""),
    vipJson.Replace("\"prefixLength\":24", "\"prefixLength\":24,\"prefixLength\":25"),
    vipJson[..^1] + ",\"unexpected\":true}"
})
{
    bool refused = false;
    try { ParseHa(WithVip(badVip)); }
    catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException or JsonException) { refused = true; }
    Check(refused);
}
// Compare endpoint addresses, not only endpoint socket pairs.
foreach (string endpoint in new[] { "192.0.2.10", "::ffff:192.0.2.10" })
foreach (string field in new[] { "listenAddress", "peerAddress" })
{
    string original = field == "listenAddress" ? "127.0.0.1" : "127.0.0.2";
    bool refused = false;
    try { ParseHa(WithVip(vipJson).Replace("\"" + field + "\":\"" + original + "\"", "\"" + field + "\":\"" + endpoint + "\"")); }
    catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException or JsonException) { refused = true; }
    Check(refused);
}
foreach (var interval in new[] { "null", "250", "60000" })
    Check(parser.Invoke(null,[System.Text.Encoding.UTF8.GetBytes(validHa[..^1] + ",\"replicationIntervalMs\":" + interval + "}")]) is not null);
foreach (var invalid in new[]
{
    validHa.Replace("\"listenPort\":19443", "\"listenPort\":19443,\"ListenPort\":19444"),
    validHa.Replace("\"listenAddress\":\"127.0.0.1\"", "\"listenAddress\":\"0.0.0.0\""),
    validHa.Replace("\"peerNode\":\"b\"", "\"peerNode\":\"a\""),
    validHa.Replace("\"generation\":1", "\"generation\":0"),
    validHa.Replace(new string('c',64), new string('a',64)),
    validHa[..^1] + ",\"unknown\":true}",
    validHa[..^1] + ",\"replicationIntervalMs\":249}",
    validHa[..^1] + ",\"replicationIntervalMs\":60001}",
    validHa[..^1] + ",\"replicationIntervalMs\":\"250\"}",
    validHa[..^1] + ",\"replicationIntervalMs\":250,\"replicationIntervalMs\":500}",
    validHa[..^1] + ",\"forwardPeerMutations\":\"true\"}",
    validHa[..^1] + ",\"forwardPeerMutations\":true,\"ForwardPeerMutations\":false}",
    validHa[..^1] + ",\"replicateLocalHubAccounts\":\"true\"}"
})
{
    bool refused = false;
    try { _ = parser.Invoke(null,[System.Text.Encoding.UTF8.GetBytes(invalid)]); }
    catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException or JsonException)
    { refused = true; }
    Check(refused);
}
// Scheduler fixture uses injected work and a real timer; it does not exercise a native HA listener.
var scheduler = typeof(CommercialControl).Assembly.GetType("CommercialConfigurationAuthority", true)!
    .GetMethod("RunPeriodicAsync", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
using (var schedulerStop = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
{
    int ticks = 0, active = 0, maxActive = 0;
    Func<CancellationToken, Task> tick = async cancellation =>
    {
        maxActive = Math.Max(maxActive, Interlocked.Increment(ref active));
        await Task.Delay(30, cancellation);
        Interlocked.Decrement(ref active);
        if (Interlocked.Increment(ref ticks) == 2) schedulerStop.Cancel();
    };
    var run = (Task)scheduler.Invoke(null, [TimeSpan.FromMilliseconds(10), tick, schedulerStop.Token])!;
    try { await run; } catch (OperationCanceledException) when (schedulerStop.IsCancellationRequested) { }
    Check(ticks == 2 && maxActive == 1 && run.IsCanceled);
}
Console.WriteLine(args.Length == 1 && args[0] == "--parse-only"
    ? $"PASS {checks} HA parser and guard checks; no HTTP or native VPN test"
    : $"PASS {checks} commercial HTTP and Windows HA guard checks; no VPN, PKI or business defaults created");
