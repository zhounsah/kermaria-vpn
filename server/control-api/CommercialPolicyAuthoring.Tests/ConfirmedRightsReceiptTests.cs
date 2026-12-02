using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class ConfirmedRightsReceiptTests
{
    internal static void Run()
    {
        const BindingFlags Internal = BindingFlags.NonPublic | BindingFlags.Instance;
        var product = typeof(EngineProvisionApi);
        var receiptType = product.GetNestedType("ConfirmedRightsApplication", BindingFlags.NonPublic)!;
        var options = (JsonSerializerOptions)product.Assembly.GetType("CommercialCheckpointClient", throwOnError: true)!
            .GetField("Json", BindingFlags.Static | BindingFlags.NonPublic)!.GetValue(null)!;
        var valid = receiptType.GetProperty("Valid", Internal)!;
        var localCustody = receiptType.GetProperty("LocalCustody", Internal)!;
        var payload = JsonSerializer.SerializeToNode(new
        {
            schema = "kermaria-confirmed-rights-application-v1",
            organizationId = "fixture-org",
            authorityId = "fixture-authority",
            actor = "fixture-operator",
            reason = "Review L2 rights",
            scope = new string('a', 64),
            before = new Dictionary<string, object> { ["revision"] = 1, ["publication_sha256"] = new string('b', 64) },
            previousPolicySha256 = new string('c', 64),
            revision = 2,
            policySha256 = new string('d', 64),
            trustSha256 = new string('e', 64),
            signingApprovalExpires = 1800000000
        }, options)!.AsObject();
        int checks = 0;
        void Check(bool condition, string detail)
        {
            if (!condition) throw new InvalidDataException(detail);
            checks++;
        }
        object Read(JsonNode node) => node.Deserialize(receiptType, options)!;

        var legacyReceipt = Read(payload);
        Check(valid.GetValue(legacyReceipt) is true && localCustody.GetValue(legacyReceipt) is true,
            "The local-custody receipt written without a pin must remain readable.");
        var roundTrip = JsonSerializer.SerializeToNode(legacyReceipt, receiptType, options)!.AsObject();
        Check(!roundTrip.ContainsKey("custodianPin") && valid.GetValue(Read(roundTrip)) is true,
            "The writer and reader must agree after a local-custody round trip.");
        payload["custodianPin"] = null;
        Check(valid.GetValue(Read(payload)) is true, "An explicit null pin must remain readable.");
        payload["custodianPin"] = new string('f', 64);
        var indexedReceipt = Read(payload);
        Check(valid.GetValue(indexedReceipt) is true && localCustody.GetValue(indexedReceipt) is false,
            "An independently guarded receipt must preserve its custody kind.");
        payload["custodianPin"] = "invalid";
        Check(valid.GetValue(Read(payload)) is false, "A malformed custodian pin must still be rejected.");
        payload.Remove("signingApprovalExpires");
        try { _ = Read(payload); }
        catch (JsonException)
        {
            checks++;
            Console.WriteLine($"PASS : {checks} confirmed rights receipt contract checks");
            return;
        }
        throw new InvalidDataException("A missing required signing approval must still be rejected.");
    }
}
