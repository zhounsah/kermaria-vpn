using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json;

internal static class AdmissionClientContractTests
{
    internal static async Task RunAsync()
    {
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var type = typeof(EngineProvisionApi);
        var parseInput = type.GetMethod("ParseAdmissionInput", flags)!;
        var parseState = type.GetMethod("ParseAdmissionState", flags)!;
        var content = type.GetMethod("AdmissionContent", flags)!;
        var snapshotMethod = type.GetMethod("Snapshot", flags)!;
        var set = type.GetMethod("SetIndexedAdmission", flags)!;
        string scope = new('a', 64);
        object input = parseInput.Invoke(null, [Encoding.UTF8.GetBytes("""{"baseRevision":4,"admission":"draining","key":"00112233-4455-6677-8899-aabbccddeeff"}""")])!;
        using var ordinary = (HttpContent)content.Invoke(null, ["org", input, "reason-hash"])!;
        using var ordinaryJson = JsonDocument.Parse(await ordinary.ReadAsStringAsync());
        Check(!ordinaryJson.RootElement.TryGetProperty("disconnectExisting", out _));
        var inputType = input.GetType();
        object draining = Activator.CreateInstance(inputType, [4UL, "draining", "00112233-4455-6677-8899-aabbccddeeff", scope, true, null])!;
        using var drainingContent = (HttpContent)content.Invoke(null, ["org", draining, "reason-hash"])!;
        using var drainingJson = JsonDocument.Parse(await drainingContent.ReadAsStringAsync());
        Check(drainingJson.RootElement.GetProperty("disconnectExisting").GetBoolean());
        Check(drainingJson.RootElement.GetProperty("baseRevision").GetUInt64() == 4);
        var expectedPolicy = Activator.CreateInstance(type.GetNestedType("IndexedAdmissionPolicy", BindingFlags.NonPublic)!, 9UL, scope)!;
        object reopening = Activator.CreateInstance(inputType, [5UL, "open", "00112233-4455-6677-8899-aabbccddeeff", scope, false, expectedPolicy])!;
        using var reopeningContent = (HttpContent)content.Invoke(null, ["org", reopening, "reason-hash"])!;
        using var reopeningJson = JsonDocument.Parse(await reopeningContent.ReadAsStringAsync());
        Check(reopeningJson.RootElement.GetProperty("expectedPolicy").GetProperty("revision").GetUInt64() == 9);
        Check(reopeningJson.RootElement.GetProperty("expectedPolicy").GetProperty("sha256").GetString() == scope);
        object state = parseState.Invoke(null, [Encoding.UTF8.GetBytes("""{"version":1,"mode":"COMMERCIAL","organization":"org","revision":4,"admission":"open","activeSessions":3,"pendingSessions":2}"""), "org"])!;
        object snapshot = snapshotMethod.Invoke(null, [state, scope])!;
        var snapshotType = snapshot.GetType();
        Check((ulong)snapshotType.GetProperty("Revision")!.GetValue(snapshot)! == 4);
        Check((string)snapshotType.GetProperty("Mode")!.GetValue(snapshot)! == "open");
        Check((ulong)snapshotType.GetProperty("ActiveSessions")!.GetValue(snapshot)! == 3);
        Check((ulong)snapshotType.GetProperty("PendingSessions")!.GetValue(snapshot)! == 2);
        Check((string)snapshotType.GetProperty("Scope")!.GetValue(snapshot)! == scope);
        async Task Refused(object value, string mode, Guid key, string reason, bool disconnect)
        {
            var task = (Task)set.Invoke(null, ["unused", value, mode, key, "actor", reason, disconnect, CancellationToken.None, null])!;
            try { await task; throw new Exception("request accepted"); }
            catch (Exception e) when (e.Message is "invalid_request" or "Explicit audit reason required") { }
        }
        await Refused(snapshot, "open", Guid.NewGuid(), "reason", true);
        await Refused(snapshot, "draining", Guid.Empty, "reason", true);
        await Refused(snapshot, "draining", Guid.NewGuid(), " ", true);
        object badScope = Activator.CreateInstance(snapshotType, [4UL, "open", 0UL, 0UL, "bad"])!;
        await Refused(badScope, "draining", Guid.NewGuid(), "reason", true);
        Console.WriteLine("Admission client contract checks passed.");
    }

    private static void Check(bool condition)
    {
        if (!condition) throw new Exception("Admission client contract check failed.");
    }
}
