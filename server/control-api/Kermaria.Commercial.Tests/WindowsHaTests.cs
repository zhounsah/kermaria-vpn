using System.Reflection;
using System.Text.Json;
using Kermaria.Configuration;

internal static class WindowsHaTests
{
    internal static void CheckInvariants(Action<bool> check)
    {
        var primary = new WindowsHaSettings(Guid.NewGuid(), "primary", "192.0.2.20", 24, Guid.NewGuid(), null);
        var standby = primary with
        {
            Role = "standby", InterfaceId = Guid.NewGuid(),
            Peer = new("https://primary.example/internal/ha/v1/ownership", new string('A', 64),
                "https://monitoring.example/api_jsonrpc.php", "112")
        };
        WindowsHaStorage.Validate(primary);
        WindowsHaStorage.Validate(standby);
        var released = new WindowsHaOwnership(primary.PairId, "released", primary.ServiceAddress,
            primary.PrefixLength, primary.InterfaceId, Guid.NewGuid());
        var acquired = released with { InterfaceId = standby.InterfaceId, State = "active" };
        check(WindowsHaStorage.CanStart(null, null, primary.ServiceAddress));
        check(WindowsHaStorage.CanStart(primary, null, primary.ServiceAddress));
        check(!WindowsHaStorage.CanStart(primary, released, primary.ServiceAddress));
        check(!WindowsHaStorage.CanStart(null, released, primary.ServiceAddress));
        check(!WindowsHaStorage.CanStart(standby, null, standby.ServiceAddress));
        check(!WindowsHaStorage.CanStart(standby, acquired with { State = "blocked" }, standby.ServiceAddress));
        check(!WindowsHaStorage.CanStart(standby, acquired with { State = "starting" }, standby.ServiceAddress));
        check(WindowsHaStorage.CanStart(standby, acquired with { State = "starting" }, standby.ServiceAddress, livePermit: true));
        check(!WindowsHaStorage.CanStart(standby, acquired, "192.0.2.21"));
        check(WindowsHaStorage.CanStart(standby, acquired, standby.ServiceAddress));

        var observations = typeof(EngineProvisionApi).Assembly.GetType("WindowsHaObservations", throwOnError: true)!;
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var readTrigger = observations.GetMethod("ReadTrigger", flags)!;
        bool Trigger(string value, string state = "0", string id = "112")
        {
            using var json = JsonDocument.Parse($$"""
                {"jsonrpc":"2.0","id":1,"result":[{"triggerid":"{{id}}","value":"{{value}}","status":"0","state":"{{state}}"}]}
                """);
            return (bool)readTrigger.Invoke(null, [json.RootElement, "112"])!;
        }
        check(Trigger("1"));
        check(!Trigger("0"));
        try { Trigger("1", "1"); check(false); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { check(true); }
        try { Trigger("1", id: "113"); check(false); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { check(true); }

        var matches = observations.GetMethod("MatchesRelease", flags)!;
        var receiptType = observations.GetNestedType("Release", BindingFlags.NonPublic)!;
        string nonce = new('A', 64), generation = new('B', 64);
        object? Receipt(Guid pair, string challenge, string vpn) =>
            Activator.CreateInstance(receiptType, pair, standby.ServiceAddress, standby.PrefixLength, challenge, released.Operation, vpn);
        bool IsProof(object? receipt) => (bool)matches.Invoke(null, [receipt, standby, nonce, generation])!;
        check(!IsProof(null));
        check(!IsProof(Receipt(Guid.NewGuid(), nonce, generation)));
        check(!IsProof(Receipt(standby.PairId, new string('C', 64), generation)));
        check(!IsProof(Receipt(standby.PairId, nonce, new string('D', 64))));
        check(IsProof(Receipt(standby.PairId, nonce, generation)));
    }
}
