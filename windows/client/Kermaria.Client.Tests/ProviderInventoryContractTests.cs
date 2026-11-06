using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Client;
using Kermaria.Client.Services;

public static class ProviderInventoryContractTests
{
    public static async Task RunAsync()
    {
        var now = DateTimeOffset.UtcNow;
        var request = Guid.NewGuid();
        JsonNode Fixture() => JsonSerializer.SerializeToNode(new {
            version = 2, requestId = request, profileId = "profile-a", organization = "org-a", mode = "LAB_ONLY", source = "engine",
            observedAtUtc = now.ToString("O"), fallback = false,
            providers = new[] {
                new { id = "quic", state = "unavailable", l2 = true, l3 = true },
                new { id = "ikev2", state = "unsupported", l2 = false, l3 = false },
                new { id = "openvpn", state = "unsupported", l2 = false, l3 = false },
                new { id = "sstp", state = "unsupported", l2 = false, l3 = false },
                new { id = "wireguard", state = "unsupported", l2 = false, l3 = false }
            }
        })!;
        void Validate(string json, Guid? expected = null, string profile = "profile-a", string organization = "org-a") =>
            ProviderInventoryContract.Validate(json, expected ?? request, profile, organization, now);
        void Reject(string json, Guid? expected = null, string profile = "profile-a", string organization = "org-a")
        {
            try { Validate(json, expected, profile, organization); }
            catch (Exception ex) when (ex is InvalidDataException or JsonException or DecoderFallbackException) { return; }
            throw new Exception("Contrat d'inventaire invalide accepté");
        }
        var valid = Fixture().ToJsonString();
        Validate(valid);
        Reject(valid, Guid.NewGuid()); Reject(valid, Guid.Empty); Reject(valid, profile: "other"); Reject(valid, organization: "org-b");
        Reject(valid.Replace("\"version\":2", "\"version\":2,\"version\":2"));
        Reject(valid.Replace("\"fallback\":false", "\"fallback\":false,\"Fallback\":false"));
        Reject(valid[..^1]); Reject(new string('x', 8192));
        foreach (Action<JsonNode> mutate in new Action<JsonNode>[] {
            n => n["version"] = 1, n => n["version"] = "2", n => n["source"] = "web",
            n => n["mode"] = "PRODUCTION", n => n["profileId"] = "profile-b", n => n["organization"] = "org-b",
            n => n["fallback"] = true, n => n["observedAtUtc"] = now.AddSeconds(-31).ToString("O"),
            n => n["observedAtUtc"] = now.AddSeconds(6).ToString("O"), n => n["observedAtUtc"] = (string?)null,
            n => n["providers"]!.AsArray().RemoveAt(0), n => n["providers"]![0]!["id"] = "sstp",
            n => n["providers"]![0]!["id"] = "other", n => n["providers"]![0]!["state"] = "connected",
            n => n["providers"]![0]!["l2"] = false, n => n["providers"]![1]!["state"] = "ready",
            n => n["providers"]![1]!["l3"] = true, n => n["providers"]![1]!["operation"] = "connect",
            n => n["operation"] = "disconnect", n => n.AsObject().Remove("fallback")
        }) { var node = Fixture(); mutate(node); Reject(node.ToJsonString()); }
        // The actual v1 client still refuses the proposed operation before touching a pipe.
        try { await PilotControlClient.SendAsync("providers"); throw new Exception("Opération IPC ouverte"); }
        catch (ArgumentException) { }
        Console.WriteLine("Sprint 12.7 : contrat candidat strict, source non branchée, refus IPC OK");
    }
}
