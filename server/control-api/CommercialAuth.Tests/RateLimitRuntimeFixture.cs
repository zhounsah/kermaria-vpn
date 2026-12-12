using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class RateLimitRuntimeFixture
{
    internal static void Run()
    {
        var wire = JsonNode.Parse("""
            {
              "version":2,"mode":"COMMERCIAL","organization":"qa-org","engineState":"available",
              "hubs":[{
                "id":"hub",
                "ports":[{"id":1,"state":"disconnected"}],
                "counters":{"received":"20","receivedBytes":"280","forwarded":"10","forwardedBytes":"140",
                            "dropped":"10","rateLimited":"10","macFlaps":"0"},
                "rateLimitedIngressPorts":[
                  {"portId":1,"policyRevision":"5","refusedFrames":"9","lastRefusalUnixMs":1100},
                  {"portId":9,"policyRevision":"5","refusedFrames":"1","lastRefusalUnixMs":1200}
                ]
              }],
              "sessions":[],"localPorts":[]
            }
            """)!;
        var parse = typeof(CommercialSessionsApi).GetMethod("ParseRuntime", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("Engine runtime reader missing");
        object? Parse() => parse.Invoke(null, [Encoding.UTF8.GetBytes(wire.ToJsonString()), "qa-org", false]);
        var renderOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        using (var observed = JsonDocument.Parse(JsonSerializer.Serialize(Parse(), renderOptions)))
        {
            var rates = observed.RootElement.GetProperty("hubs")[0].GetProperty("rateLimitedIngressPorts");
            if (rates.GetArrayLength() != 2 || rates[1].GetProperty("portId").GetUInt32() != 9 ||
                rates[1].GetProperty("policyRevision").GetString() != "5" ||
                rates[1].GetProperty("refusedFrames").GetString() != "1" ||
                rates[1].GetProperty("lastRefusalUnixMs").GetUInt64() != 1200)
                throw new InvalidOperationException("Ingress refusal attribution was lost in the management response");
        }

        JsonObject hub = wire["hubs"]![0]!.AsObject();
        JsonArray input = hub["rateLimitedIngressPorts"]!.AsArray();
        input.Add(input[0]!.DeepClone());
        if (Parse() is not null) throw new InvalidOperationException("Duplicate ingress port was accepted");
        input.RemoveAt(2);
        input[0]!["refusedFrames"] = "01";
        if (Parse() is not null) throw new InvalidOperationException("Inexact counter was accepted");
        hub.Remove("rateLimitedIngressPorts");
        using var legacy = JsonDocument.Parse(JsonSerializer.Serialize(Parse(), renderOptions));
        if (legacy.RootElement.GetProperty("hubs")[0].TryGetProperty("rateLimitedIngressPorts", out _))
            throw new InvalidOperationException("Legacy engine response changed");
        Console.WriteLine("PASS per-port quota attribution, malformed counters and legacy engine runtime");
    }
}
