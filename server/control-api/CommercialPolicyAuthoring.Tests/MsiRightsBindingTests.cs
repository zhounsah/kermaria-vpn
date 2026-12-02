using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

internal static class MsiRightsBindingTests
{
    internal static void Run()
    {
        const BindingFlags Static = BindingFlags.Static | BindingFlags.NonPublic;
        var product = typeof(EngineProvisionApi);
        var type = product.GetNestedType("MsiRightsBinding", BindingFlags.NonPublic)!;
        var envelope = product.GetNestedType("AuthenticatedMsiRightsBinding", BindingFlags.NonPublic)!;
        var sign = product.GetMethod("ComputeMsiRightsMac", Static)!;
        var verify = product.GetMethod("ValidMsiRightsBinding", Static)!;
        byte[] key = Enumerable.Repeat((byte)9, 32).ToArray();
        string id = new('a', 32);
        string scope = new('b', 64), engine = new('c', 64), marker = new('d', 64), manifest = new('e', 64);
        object Message(string receipt, string target, bool restart, bool atTarget = false) => Activator.CreateInstance(type,
            "kermaria-msi-local-rights-binding-v1", id, receipt, scope, engine, marker, manifest, target, restart, atTarget)!;
        object original = Message(new('1', 64), new('2', 64), true);
        string mac = (string)sign.Invoke(null, [original, key])!;
        object Wrap(object body) => Activator.CreateInstance(envelope, body, mac)!;
        bool Accept(object record, byte[] material, string transaction, string priorScope,
            string engineHash, string markerHash, string packageHash) =>
            (bool)verify.Invoke(null, [record, material, transaction, priorScope, engineHash, markerHash, packageHash])!;
        int checks = 0;
        void Check(bool condition, string detail)
        {
            if (!condition) throw new InvalidDataException(detail);
            checks++;
        }
        object valid = Wrap(original);
        Check(Accept(valid, key, id, scope, engine, marker, manifest), "MSI continuity proof was rejected.");
        Check(!Accept(Wrap(Message(new('3', 64), new('2', 64), true)), key, id, scope, engine, marker, manifest),
            "A different receipt must invalidate the proof.");
        Check(!Accept(Wrap(Message(new('1', 64), new('3', 64), true)), key, id, scope, engine, marker, manifest),
            "A different publication must invalidate the proof.");
        Check(!Accept(Wrap(Message(new('1', 64), new('2', 64), false)), key, id, scope, engine, marker, manifest),
            "The original service startup decision must be authenticated.");
        Check(!Accept(Wrap(Message(new('1', 64), new('2', 64), true, atTarget: true)), key, id, scope, engine, marker, manifest),
            "A predecessor binding cannot be reused for a written target.");
        var oldMessage = JsonSerializer.SerializeToElement(original, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Check(!oldMessage.TryGetProperty("atTarget", out _), "The authenticated predecessor envelope must keep its original bytes.");
        Check(!Accept(valid, new byte[32], id, scope, engine, marker, manifest), "A different journal key was accepted.");
        Check(!Accept(valid, key, new('3', 32), scope, engine, marker, manifest), "A second installer transaction reused the proof.");
        Check(!Accept(valid, key, id, new('3', 64), engine, marker, manifest), "A different prior scope reused the proof.");
        Check(!Accept(valid, key, id, scope, new('3', 64), marker, manifest), "A different engine configuration reused the proof.");
        Check(!Accept(valid, key, id, scope, engine, new('3', 64), manifest), "A different ownership marker reused the proof.");
        Check(!Accept(valid, key, id, scope, engine, marker, new('3', 64)), "A different installed manifest reused the proof.");
        checks += CheckInterruptedRebind();
        checks += CheckTransitionStartIntent();
        Console.WriteLine($"PASS : {checks} MSI rights continuity binding checks");
    }

    private static int CheckTransitionStartIntent()
    {
        var reader = typeof(EngineProvisionApi).GetMethod("ReadLocalRightsStartWhenStopped",
            BindingFlags.Static | BindingFlags.NonPublic)!;
        bool Read(string json) => (bool)reader.Invoke(null, [JsonDocument.Parse(json).RootElement])!;
        if (Read("""{"StartWhenStopped":false}""") || !Read("""{"startWhenStopped":true}"""))
            throw new InvalidDataException("A legacy or current transition intent was misread.");
        foreach (string invalid in new[] { "{}", """{"startWhenStopped":false,"StartWhenStopped":true}""",
            """{"startWhenStopped":"true"}""" })
        {
            try { _ = Read(invalid); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == "confirmed_rights_transition_start_intent_invalid")
            { continue; }
            throw new InvalidDataException("An ambiguous or malformed startup intent was accepted.");
        }
        return 5;
    }

    private static int CheckInterruptedRebind()
    {
        const string operation = "00112233445566778899aabbccddeeff";
        var rollback = typeof(EngineProvisionApi).GetMethod("ReadMsiRestorePlan", BindingFlags.Static | BindingFlags.NonPublic)!;
        var paths = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["engine.json"] = "engine.json", ["host.json"] = "host.json", ["ownership.json"] = "ownership.json"
        };
        var original = paths.Keys.ToDictionary(name => name, name => System.Text.Encoding.UTF8.GetBytes("before " + name));
        var next = paths.Keys.ToDictionary(name => name, name => System.Text.Encoding.UTF8.GetBytes("after " + name));
        string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
        byte[] receipt = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-engine-package-refresh-v1", operation, installerManaged = true, replayJournalsMustNotBeRestored = true,
            files = paths.Keys.Select(name => new { name, oldSha256 = Digest(original[name]), newSha256 = Digest(next[name]) })
        });
        var current = new Dictionary<string, byte[]>(original)
        {
            ["engine.json"] = next["engine.json"], ["host.json"] = next["host.json"]
        };
        object[] Plan() => ((System.Collections.IEnumerable)rollback.Invoke(null, [receipt, operation, paths,
            (Func<string, byte[]>)(name => original[name]), (Func<string, byte[]>)(path => current[path])])!).Cast<object>().ToArray();
        var interrupted = Plan();
        var names = interrupted.Select(item => (string)item.GetType().GetProperty("Path")!.GetValue(item)!).ToArray();
        if (!names.SequenceEqual(["engine.json", "host.json"]))
            throw new InvalidDataException("A mixed binding may restore exactly the files the MSI already replaced.");
        foreach (string name in names) current[name] = original[name];
        if (Plan().Length != 0) throw new InvalidDataException("Repeated rollback of the same binding must be a no-op.");
        current["ownership.json"] = [42];
        try { _ = Plan(); }
        catch (TargetInvocationException error) when (error.InnerException?.Message == "msi_package_rollback_current_changed")
        { return 3; }
        throw new InvalidDataException("An unreviewed ownership state must block rollback.");
    }
}
