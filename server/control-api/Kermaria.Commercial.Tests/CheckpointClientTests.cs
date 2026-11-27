using System.Net;
using System.Reflection;
using System.Text.Json;

internal static class CheckpointClientTests
{
    internal static async Task RunAsync()
    {
        CheckIndexedAdmissionRecovery();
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

    private sealed class FixtureHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
}
