using System.Reflection;
using System.Text.Json;

internal static class BrokerWireCompatibility
{
    internal static void Run()
    {
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var type = typeof(CommercialDirectoryAuthenticationApi).GetNestedType("PipeLogin", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("Broker input contract unavailable");
        var options = (JsonSerializerOptions)(typeof(CommercialDirectoryAuthenticationApi).GetField("Json", flags)?.GetValue(null)
            ?? throw new InvalidOperationException("Broker JSON options unavailable"));
        object Parse(string json) => JsonSerializer.Deserialize(json, type, options) ?? throw new InvalidOperationException("Missing input");
        object? Property(object value, string name) => type.GetProperty(name)?.GetValue(value);
        var legacyAd = Parse("""{"token":"fixture","organizationId":"org","username":"alice","password":"fixture"}""");
        var scopedAd = Parse("""{"token":"fixture","organizationId":"org","username":"alice","password":"fixture","hubId":"hub"}""");
        var local = Parse("""{"token":"fixture","organizationId":"org","username":"local\\alice","password":"fixture","hubId":"hub","layer":2}""");
        if (Property(legacyAd, "HubId") is not null || Property(scopedAd, "HubId") is not "hub" ||
            Property(scopedAd, "Layer") is not null || Property(local, "HubId") is not "hub" ||
            Property(local, "Layer") is not int layer || layer != 2)
            throw new InvalidOperationException("Local or directory input compatibility changed");
        try { _ = Parse("""{"token":"fixture","organizationId":"org","username":"alice","password":"fixture","hubId":"hub","unexpected":true}"""); }
        catch (JsonException) { Console.WriteLine("PASS broker JSON compatibility: legacy AD, scoped AD, local and unknown-field refusal"); return; }
        throw new InvalidOperationException("Unknown broker input accepted");
    }
}
