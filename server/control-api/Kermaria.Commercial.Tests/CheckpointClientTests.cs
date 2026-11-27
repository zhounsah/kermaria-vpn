using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal static class CheckpointClientTests
{
    internal static async Task RunAsync()
    {
        CheckIndexedAdmissionRecovery();
        CheckConfirmedRightsRecovery();
        const BindingFlags allConstructors = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        const BindingFlags methods = BindingFlags.Instance | BindingFlags.NonPublic;
        var assembly = typeof(CommercialControl).Assembly;
        var type = assembly.GetType("CommercialCheckpointClient", throwOnError: true)!;
        var settingsType = assembly.GetType("CommercialCheckpointSettings", throwOnError: true)!;
        var checkpointType = assembly.GetType("IndexedCheckpoint", throwOnError: true)!;
        string first = new('a', 64), second = new('b', 64);
        const string endpoint = "https://custodian.example.invalid/v1/checkpoint";
        object settings = Activator.CreateInstance(settingsType, allConstructors, null,
            ["fixture-org", "fixture-authority", endpoint, first, second, Path.GetFullPath("checkpoint.json")], null)!;
        object current = Activator.CreateInstance(checkpointType, allConstructors, null, [1UL, first], null)!;
        object successor = Activator.CreateInstance(checkpointType, allConstructors, null, [2UL, second], null)!;
        string? previousNonce = null;
        bool stale = false, wrongCheckpoint = false;
        using var handler = new FixtureHandler(async (request, stop) =>
        {
            if (request.RequestUri?.AbsoluteUri != endpoint || request.Method != HttpMethod.Post ||
                request.Headers.CacheControl?.NoStore != true)
                throw new InvalidOperationException("Checkpoint request exceeded its configured scope");
            using var document = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(stop));
            var input = document.RootElement;
            string nonce = input.GetProperty("nonce").GetString()!;
            if (nonce.Length != 64 || nonce == previousNonce) throw new InvalidOperationException("No fresh nonce");
            string echoed = stale ? previousNonce! : nonce;
            previousNonce = nonce;
            string action = input.GetProperty("action").GetString()!;
            object response;
            if (action == "advance")
            {
                if (input.GetProperty("expected").GetProperty("revision").GetUInt64() != 1 ||
                    input.GetProperty("expected").GetProperty("publication_sha256").GetString() != first ||
                    input.GetProperty("history").ValueKind != JsonValueKind.Array)
                    throw new InvalidOperationException("Checkpoint request lost the exact predecessor");
                response = new { nonce = echoed, checkpoint = new { revision = 2, publication_sha256 = wrongCheckpoint ? first : second }, advanced = false };
            }
            else
                response = new { nonce = echoed, checkpoint = new { revision = 1, publication_sha256 = first } };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = System.Net.Http.Json.JsonContent.Create(response) };
        });
        using var client = (IDisposable)Activator.CreateInstance(type, allConstructors, null, [settings, handler], null)!;
        var read = type.GetMethod("ReadAsync", methods)!;
        var advance = type.GetMethod("AdvanceAsync", methods)!;
        Task Read() => (Task)read.Invoke(client, [CancellationToken.None])!;
        Task Advance() => (Task)advance.Invoke(client, [current, successor, "[{},{}]"u8.ToArray(), CancellationToken.None])!;
        var readResult = Read();
        await readResult;
        if (!Equals(readResult.GetType().GetProperty("Result")!.GetValue(readResult), current))
            throw new InvalidOperationException("Exact observed checkpoint not returned");
        await Advance(); // Exact idempotent retry.
        stale = true;
        try { await Read(); throw new InvalidOperationException("Stale response accepted"); }
        catch (InvalidDataException) { }
        stale = false;
        wrongCheckpoint = true;
        try { await Advance(); throw new InvalidOperationException("Different successor accepted"); }
        catch (InvalidDataException) { }

        var unchanged = typeof(EngineProvisionApi).GetMethod("UnchangedIndexedRenewal", BindingFlags.Static | BindingFlags.NonPublic)!;
        static int[] Entry(ulong revision, ulong issue, ulong expiry, string acl) =>
            JsonSerializer.SerializeToUtf8Bytes(new
            {
                policy_document = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    revision, issued_at = issue, expires_at = expiry, ip_access_rules = new[] { acl }
                }).Select(item => (int)item).ToArray()
            }).Select(item => (int)item).ToArray();
        static byte[] History(int[] first, int[] second) => JsonSerializer.SerializeToUtf8Bytes(new[]
        {
            new { document = first }, new { document = second }
        });
        var original = Entry(1, 10, 100, "allow");
        bool Automatic(byte[] history, ulong now) => (bool)unchanged.Invoke(null, [history, now])!;
        if (!Automatic(History(original, Entry(2, 50, 150, "allow")), 50) ||
            Automatic(History(original, Entry(2, 50, 150, "deny")), 50) ||
            Automatic(History(original, Entry(2, 99, 150, "allow")), 100) ||
            Automatic(History(original, Entry(3, 50, 150, "allow")), 50))
            throw new InvalidOperationException("Only a time-only successor may request advancement automatically");
        Console.WriteLine("PASS independent checkpoint client binds its endpoint, exact predecessor, successor and fresh nonce");
    }

    private static void CheckIndexedAdmissionRecovery()
    {
        var type = typeof(EngineProvisionApi);
        var snapshotType = type.GetNestedType("IndexedAdmissionSnapshot", BindingFlags.NonPublic)!;
        var nextStep = type.GetMethod("IndexedAdmissionNextStep", BindingFlags.Static | BindingFlags.NonPublic)!;
        string scope = new('a', 64), otherScope = new('b', 64);
        object Snapshot(ulong revision, string mode, ulong active, ulong pending, string scopeHash) =>
            Activator.CreateInstance(snapshotType, revision, mode, active, pending, scopeHash)!;
        void Check(object baseline, object observed, bool mirrored, string expected)
        {
            if (nextStep.Invoke(null, [baseline, observed, mirrored])?.ToString() != expected)
                throw new InvalidOperationException("Unexpected indexed admission recovery step " + expected);
        }
        var open = Snapshot(8, "open", 1, 1, scope);
        var drained = Snapshot(9, "draining", 0, 0, scope);
        var reopened = Snapshot(10, "open", 1, 0, scope);
        Check(open, open, false, "Drain");
        Check(open, open, true, "Conflict");
        Check(open, drained, false, "Drain");
        Check(open, reopened, false, "Conflict");
        Check(open, reopened, true, "ReopenWasAttempted");
        Check(open, Snapshot(9, "draining", 0, 0, otherScope), false, "Conflict");
        Check(open, Snapshot(11, "draining", 0, 0, scope), true, "Conflict");
        Check(drained, drained, false, "Hold");
        Check(drained, Snapshot(9, "draining", 1, 0, scope), false, "Conflict");
        Check(drained, reopened, true, "Conflict");
    }

    private static void CheckConfirmedRightsRecovery()
    {
        const BindingFlags methods = BindingFlags.NonPublic | BindingFlags.Static;
        const BindingFlags constructors = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        var engine = typeof(EngineProvisionApi);
        var intentType = engine.GetNestedType("ConfirmedRightsApplication", BindingFlags.NonPublic)!;
        var headType = typeof(CommercialPolicyAuthoringApi).GetNestedType("ConfirmedPublicationHead", BindingFlags.NonPublic)!;
        var checkpointType = engine.Assembly.GetType("IndexedCheckpoint", throwOnError: true)!;
        var decide = engine.GetMethod("DecideRightsApplication", methods)!;
        string baseline = new('a', 64), policy = new('b', 64), trust = new('c', 64), publication = new('d', 64);
        object checkpoint = Activator.CreateInstance(checkpointType, constructors, null, [4UL, publication], null)!;
        object intent = Activator.CreateInstance(intentType, constructors, null,
            ["kermaria-confirmed-rights-application-v1", "org", "authority", "actor", "approved access", new string('e', 64),
                checkpoint, baseline, 5UL, policy, trust, new string('f', 64), 100UL, null, false, null, null, null], null)!;
        void Check(ulong revision, string digest, string anchor, string floor, bool artifacts, ulong now, string expected)
        {
            object head = Activator.CreateInstance(headType, constructors, null, [revision, digest, anchor, floor, artifacts], null)!;
            if (decide.Invoke(null, [intent, head, now])?.ToString() != expected)
                throw new InvalidOperationException("Confirmed rights recovery refused the expected outcome " + expected);
        }
        Check(4, baseline, trust, publication, false, 99, "WaitForSigner");
        Check(4, baseline, trust, publication, false, 100, "NotPublished");
        Check(4, baseline, trust, publication, true, 100, "Conflict");
        Check(4, baseline, trust, new string('0', 64), false, 100, "Conflict");
        Check(5, policy, trust, new string('0', 64), true, 200, "Apply");
        Check(5, baseline, trust, publication, true, 200, "Conflict");
        Check(5, policy, baseline, publication, true, 200, "Conflict");
        Check(6, policy, trust, publication, true, 200, "Conflict");
        var groupRefresh = typeof(CommercialPolicyAuthoringApi).GetNestedType("DirectoryGroupRefresh", BindingFlags.NonPublic)!;
        var members = new[] { new CommercialPolicyAuthoringApi.ManagedAttachment("ad", "S-1-5-21-1-2-3-1001", 7,
            "02:00:00:00:00:01", ["l2"], GroupSid: "S-1-5-21-1-2-3-2001", JoinedEthernet: true) };
        object refresh = Activator.CreateInstance(groupRefresh, constructors, null, ["hub", "1", 1UL, members, null], null)!;
        object groupIntent = Activator.CreateInstance(intentType, constructors, null,
            ["kermaria-confirmed-rights-application-v1", "org", "authority", "actor", "approved groups", new string('e', 64),
                checkpoint, baseline, 5UL, policy, trust, null, 100UL, null, false, null, null, refresh], null)!;
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var restored = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(groupIntent, options))!.AsObject();
        restored["outcome"] = "applied";
        var update = engine.GetMethod("RightsApplicationUpdateAllowed", methods)!;
        if (update.Invoke(null, [groupIntent, restored.Deserialize(intentType, options)]) is not true)
            throw new InvalidOperationException("A restored group member snapshot did not match its queued application");
        restored["directoryRefresh"]!["members"]![0]!["sourceMac"] = "02:00:00:00:00:03";
        if (update.Invoke(null, [groupIntent, restored.Deserialize(intentType, options)]) is not false)
            throw new InvalidOperationException("The completed application allowed an altered group member snapshot");
        Console.WriteLine("PASS confirmed rights resumes the exact publication, fences foreign and partial candidates, and waits out signing");
    }

    internal static void CheckLocalRightsReceipt(string scratch)
    {
        const BindingFlags methods = BindingFlags.NonPublic | BindingFlags.Static;
        const BindingFlags constructors = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        var engine = typeof(EngineProvisionApi);
        object Make(string name, params object?[] values)
        {
            var type = engine.GetNestedType(name, BindingFlags.NonPublic) ?? engine.Assembly.GetType(name, throwOnError: true)!;
            return Activator.CreateInstance(type, constructors, null, values, null)!;
        }
        string Scope(string id, string engineDigest) =>
            (string)engine.GetMethod("AdmissionScope", methods)!.Invoke(null, [id, engineDigest, "org"])!;
        static string Digest(byte[] value) => Convert.ToHexString(SHA256.HashData(value));
        byte[] oldEngine = "{\"config\":\"old\"}"u8.ToArray(), newEngine = "{\"config\":\"new\"}"u8.ToArray();
        byte[] oldHost = "{\"host\":\"old\"}"u8.ToArray(), newHost = "{\"host\":\"new\"}"u8.ToArray();
        string oldId = new('a', 32), newId = new('b', 32), policy = new('c', 64), trust = new('d', 64);
        object Owner(string id, byte[] config, byte[] host) => Make("Owned", id, "fixture service",
            Digest(host), Digest(config), null, null);
        object oldOwner = Owner(oldId, oldEngine, oldHost), newOwner = Owner(newId, newEngine, newHost);
        byte[] oldMarker = JsonSerializer.SerializeToUtf8Bytes(oldOwner), newMarker = JsonSerializer.SerializeToUtf8Bytes(newOwner);
        object before = Make("IndexedCheckpoint", 4UL, new string('e', 64)), after = Make("IndexedCheckpoint", 5UL, new string('f', 64));
        object Application(string scope, string actor = "actor") => Make("ConfirmedRightsApplication",
            "kermaria-confirmed-rights-application-v1", "org", "authority", actor, "confirmed access", scope,
            before, new string('a', 64), 5UL, policy, trust, null, 100UL, null, false, null, null, null);
        object Source(string hash) => Make("InstalledLocalRightsSource", "fixture trust", trust, "fixture checkpoint",
            new byte[] { 1 }, after, new string('b', 64), hash, 12345, "fixture control path");
        var read = engine.GetMethod("ReadInstalledLocalTransition", methods)!;
        string root = Path.Combine(scratch, "kvp-local-application-" + Guid.NewGuid().ToString("N"));
        string provision = Path.Combine(root, "engine-provision"), directory = Path.Combine(provision, "transition-" + newId);
        StorageSecurity.EnsurePrivateDirectory(directory);
        void Write(string target, byte[] bytes)
        {
            using var file = DirectoryAuthenticationStore.PrivateFile(target);
            file.Write(bytes);
        }
        string receiptPath = Path.Combine(directory, "pending.json");
        void Receipt(bool wasRunning, string oldHostHash)
        {
            File.Delete(receiptPath);
            Write(receiptPath, JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = "kermaria-policy-transition-intent-v1", reviewId = newId, actor = "actor", wasRunning,
                confirmedLocalRights = true, policyRevision = 5UL, policySha256 = policy, startWhenStopped = false,
                oldEngineSha256 = Digest(oldEngine), oldHostSha256 = oldHostHash, oldMarkerSha256 = Digest(oldMarker),
                newEngineSha256 = Digest(newEngine), newHostSha256 = Digest(newHost), newMarkerSha256 = Digest(newMarker),
                replayJournalsMustNotBeRestored = true
            }));
        }
        try
        {
            Write(Path.Combine(provision, "ownership.json"), newMarker);
            Write(Path.Combine(directory, "ownership.previous.json"), oldMarker);
            Write(Path.Combine(directory, "engine.previous.json"), oldEngine);
            Write(Path.Combine(directory, "host.previous.json"), oldHost);
            string scope = Scope(oldId, Digest(oldEngine));
            object? Read(object application, object source) => read.Invoke(null, [root, application, newOwner, source]);
            bool Restart(object? receipt) => receipt is not null &&
                (bool)receipt.GetType().GetProperty("RestartAuthorized")!.GetValue(receipt)!;
            Receipt(wasRunning: true, Digest(oldHost));
            if (!Restart(Read(Application(scope), Source(policy))) ||
                Read(Application(new string('a', 64)), Source(policy)) is not null ||
                Read(Application(scope, "another-actor"), Source(policy)) is not null ||
                Read(Application(scope), Source(trust)) is not null)
                throw new InvalidOperationException("Local resume accepted mismatched intent or lost restart consent");
            Receipt(wasRunning: false, Digest(oldHost));
            var stopped = Read(Application(scope), Source(policy));
            if (stopped is null || Restart(stopped))
                throw new InvalidOperationException("A previously stopped engine gained restart consent");
            Receipt(wasRunning: true, Digest(newHost));
            if (Read(Application(scope), Source(policy)) is not null)
                throw new InvalidOperationException("A changed protected host backup was accepted for recovery");
            Console.WriteLine("PASS protected local transition receipt binds both configurations and the approved restart scope");
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(directory)) File.Delete(file);
            Directory.Delete(directory);
            File.Delete(Path.Combine(provision, "ownership.json"));
            Directory.Delete(provision);
            Directory.Delete(root);
        }
    }

    private sealed class FixtureHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
}
