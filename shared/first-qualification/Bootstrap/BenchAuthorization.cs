using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kermaria.FirstQualification;

// Distinct from a production receipt or data policy. Nothing here issues either.
public sealed record GuestObservation(string Name, string SmbiosUuid, string Manufacturer, string Model,
    string[] Ipv4Addresses, bool DefaultRoutePresent, bool ForwardingEnabled, bool NonLinkLocalIpv6Present,
    string[] KermariaServiceNames);
public sealed record BenchDecision(string Status, string Purpose, string Role, string Guest, bool ProductionGo,
    bool DataAdmission, string[] Missing);

public static class BenchAuthorization
{
    public const string Schema = "kermaria-first-qualification-authorization-v1";
    public const string AuthorityKeySha256 = "20d68a6cf372cc6295d8f5a8fb687a8b9cc611603062861510add19c9c1eb149";
    public static bool Hash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    public const string HyperVHost = "KERMARIA-SRV-01.home.bzh";
    public const string SwitchId = "610823e6-33aa-49dd-9772-bb9251439b64";
    public static (string Name, string VmName, string VmId, string Uuid, string Mac) Identity(string role) => role switch {
        "server" => ("KVP-MCTRL-LAB", "KVP-MANAGED-CTRL-LAB", "0634154f-b832-42cd-8d81-d556349e5a4f", "28A326A2-2BB1-4480-899E-71825C2B9405", "00155D00D46A"),
        "client" => ("KVP-SPEED8-CLI", "KVP-SPEED8-CLIENT-20261110", "d65dce9c-1f70-4285-b57d-f2cbeb847b72", "AD8B4D49-9FC3-420A-885F-636D2980675C", "00155D77AA10"),
        _ => throw new InvalidDataException("Unknown bench role") };
    public static bool BenchName(string name) => new[] { Identity("server").Name, Identity("client").Name }.Contains(name, StringComparer.OrdinalIgnoreCase);
    public static bool BenchIp(string value) => IPAddress.TryParse(value, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.GetAddressBytes() is var bytes &&
        ((bytes[0] == 198 && bytes[1] is 18 or 19) || bytes[0] == 10 || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) || (bytes[0] == 192 && bytes[1] == 168)) &&
        value != "192.168.100.225" && ip.ToString() == value;
    public static bool ActiveCompatible(string value) => BenchIp(value) && !(IPAddress.Parse(value).GetAddressBytes() is var bytes && bytes[0] == 198 && bytes[1] is 18 or 19);
    public static void RejectProduction(string name)
    {
        if (!BenchName(name.ToUpperInvariant())) throw new InvalidDataException("Isolated qualification guest required; production machines refused");
    }
    public static void Unique(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in value.EnumerateObject()) { if (!names.Add(item.Name)) throw new InvalidDataException("Duplicate authorization field"); Unique(item.Value); }
        }
        else if (value.ValueKind == JsonValueKind.Array) foreach (var item in value.EnumerateArray()) Unique(item);
    }

    // Pure receipt/config binding; authenticity and chain verification belong to the Rust inspector.
    public static bool BindPolicyAuthority(JsonElement receipt, JsonElement config)
    {
        Unique(receipt); Unique(config);
        string keyHash = receipt.GetProperty("policyPublicKeySha256").GetString() ?? "";
        if (!Hash(keyHash)) throw new InvalidDataException("Policy public key hash required");
        if (!receipt.TryGetProperty("productionAuthority", out var authority))
        {
            if (!string.Equals(keyHash, AuthorityKeySha256, StringComparison.OrdinalIgnoreCase) ||
                config.TryGetProperty("production_authority", out var legacyConfig) && legacyConfig.ValueKind != JsonValueKind.Null)
                throw new InvalidDataException("Historical authority identity/config changed");
            return false;
        }
        if (authority.ValueKind != JsonValueKind.Object || authority.GetProperty("mode").GetString() != "PRODUCTION_NEW_INSTALLATION" ||
            string.Equals(keyHash, AuthorityKeySha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Explicit independent production authority required");
        var production = config.GetProperty("production_authority");
        if (production.ValueKind != JsonValueKind.Object || production.EnumerateObject().Count() != 5)
            throw new InvalidDataException("Exact production authority configuration required");
        string profile = authority.GetProperty("profile_sha256").GetString() ?? "";
        if (!Hash(profile) || profile != profile.ToLowerInvariant() ||
            !string.Equals(profile, receipt.GetProperty("installedProfileSha256").GetString(), StringComparison.OrdinalIgnoreCase) ||
            production.GetProperty("profile_sha256").GetString() != profile)
            throw new InvalidDataException("Production authority profile binding differs");
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, configName) in new[] { ("history", "history"), ("trustAnchor", "trust_anchor"), ("checkpoint", "checkpoint") })
        {
            string path = authority.GetProperty(name + "Path").GetString() ?? "";
            string hash = authority.GetProperty(name + "Sha256").GetString() ?? "";
            if (!Path.IsPathFullyQualified(path) || !Hash(hash) || production.GetProperty(configName).GetString() != path ||
                !paths.Add(Path.GetFullPath(path)))
                throw new InvalidDataException("Production authority public file binding differs");
            if (name == "trustAnchor" && (hash != hash.ToLowerInvariant() || production.GetProperty("trust_anchor_sha256").GetString() != hash))
                throw new InvalidDataException("Production authority trust anchor hash binding differs");
        }
        return true;
    }

    // Model only: the caller has already bound the authority and public checkpoint.
    public static bool JournalStateAllowed(JsonElement receipt, bool productionAuthority, long policyRevision,
        long checkpointRevision, long journalLength, long journalKeyLength)
    {
        if (journalLength < 0 || journalKeyLength < 0) return false;
        if (!receipt.TryGetProperty("initializeNewProductionJournal", out var optIn) || optIn.ValueKind == JsonValueKind.False)
            return journalLength > 0 && journalKeyLength > 0;
        return optIn.ValueKind == JsonValueKind.True && productionAuthority &&
            receipt.GetProperty("role").GetString() == "server" && receipt.GetProperty("purpose").GetString() == "data" &&
            policyRevision == 1 && checkpointRevision == 1 && journalLength == 0 && journalKeyLength == 32;
    }

    public static BenchDecision Validate(JsonElement receipt, JsonElement host, GuestObservation live, string packageHash, DateTimeOffset now)
    {
        RejectProduction(live.Name);
        Unique(receipt); Unique(host);
        string Text(JsonElement root, string key) => root.GetProperty(key).GetString() ?? "";
        bool True(JsonElement root, string key) => root.GetProperty(key).ValueKind == JsonValueKind.True;
        bool False(JsonElement root, string key) => root.GetProperty(key).ValueKind == JsonValueKind.False;
        if (Text(receipt, "schema") != Schema || Text(receipt, "scope") != "ISOLATED_BENCH_ONLY" ||
            !False(receipt, "productionDeploymentAuthorized") || !Hash(packageHash) ||
            !string.Equals(Text(receipt, "packageSha256"), packageHash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Qualification authorization binding invalid");
        var owner = receipt.GetProperty("ownerAuthorization");
        if (!True(owner, "benchExecutionApproved") || !False(owner, "dataPolicyIssuedByThisApproval") ||
            string.IsNullOrWhiteSpace(Text(owner, "identity")) || !Hash(Text(owner, "approvalRecordSha256")))
            throw new InvalidDataException("Explicit owner bench authorization missing; key custody is not owner approval");
        var issued = receipt.GetProperty("issuedAtUtc").GetDateTimeOffset();
        var expires = receipt.GetProperty("expiresAtUtc").GetDateTimeOffset();
        if (issued > now || expires <= now || expires <= issued || expires - issued > TimeSpan.FromHours(4))
            throw new InvalidDataException("Qualification authorization expired or unbounded");
        string purpose = Text(receipt, "purpose"), role = Text(receipt, "role");
        if (purpose is not ("components" or "data") || role is not ("server" or "client")) throw new InvalidDataException("Qualification purpose/role invalid");
        var target = receipt.GetProperty("target");
        string expectedName = Text(target, "guestName"), uuid = Text(target, "smbiosUuid");
        var known = Identity(role);
        if (expectedName != known.Name || !string.Equals(Text(target, "vmId"), known.VmId, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(uuid, known.Uuid, StringComparison.OrdinalIgnoreCase) ||
            !BenchName(expectedName) || !string.Equals(live.Name, expectedName, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParse(uuid, out var parsed) || parsed == Guid.Empty || !string.Equals(uuid, live.SmbiosUuid, StringComparison.OrdinalIgnoreCase) ||
            live.Manufacturer != "Microsoft Corporation" || live.Model != "Virtual Machine")
            throw new InvalidDataException("Actual Hyper-V guest identity mismatch");
        var addresses = target.GetProperty("guestIpv4Addresses").EnumerateArray().Select(x => x.GetString() ?? "").ToArray();
        string peer = Text(target, "peerIpv4Address");
        if (addresses.Length is < 1 or > 4 || addresses.Distinct().Count() != addresses.Length || !addresses.All(BenchIp) || !BenchIp(peer) || addresses.Contains(peer) ||
            !addresses.Order().SequenceEqual(live.Ipv4Addresses.Order()) || live.DefaultRoutePresent || live.ForwardingEnabled || live.NonLinkLocalIpv6Present)
            throw new InvalidDataException("Guest routing is not confined to the isolated bench");
        if (receipt.GetProperty("tcpPort").GetInt32() != 9443 || !False(receipt, "allowPortFallback")) throw new InvalidDataException("Explicit TCP9443 required");
        if (purpose == "components" && live.KermariaServiceNames.Length != 0) throw new InvalidDataException("Fresh component installation requires no existing Kermaria service; no automatic replacement");
        if (Text(host, "schema") != "kermaria-hyperv-private-bench-observation-v1" || !False(host, "productionGo") || !True(host, "readOnly"))
            throw new InvalidDataException("Private Hyper-V observation required");
        var observed = host.GetProperty("capturedAtUtc").GetDateTimeOffset();
        if (observed > now || now - observed > TimeSpan.FromMinutes(5)) throw new InvalidDataException("Hyper-V isolation evidence stale");
        if (Text(host, "switchType") != "Private" || !Guid.TryParse(Text(host, "switchId"), out _) ||
            Text(host, "switchId") != SwitchId || Text(host, "switchId") != Text(target, "switchId") ||
            Text(host, "switchName") != "KVP-SPEED8" || Text(host, "host") != HyperVHost || Text(host, "host") != Text(target, "hyperVHost"))
            throw new InvalidDataException("Private-switch/host binding mismatch");
        var machines = host.GetProperty("virtualMachines").EnumerateArray().ToArray();
        if (machines.Length != 2) throw new InvalidDataException("Exactly the approved isolated pair is required");
        foreach (var vm in machines)
            if (!new[] { Identity("server"), Identity("client") }.Any(x => x.VmName == Text(vm, "name") && x.VmId == Text(vm, "id") && x.Mac == Text(vm, "mac")) ||
                Text(vm, "state") != "Running" || Text(vm, "checkpointName") != "KVP-S11S12-PRE-20261113-2245" ||
                !Guid.TryParse(Text(vm, "checkpointId"), out var checkpoint) || checkpoint == Guid.Empty ||
                vm.GetProperty("adapterSwitchIds").GetArrayLength() != 1 || vm.GetProperty("adapterSwitchIds")[0].GetString() != Text(host, "switchId"))
                throw new InvalidDataException("Unapproved VM or second network adapter on private bench");
        var expectedVmIds = receipt.GetProperty("approvedVmIds").EnumerateArray().Select(x => x.GetString() ?? "").Order().ToArray();
        if (expectedVmIds.Length != 2 || expectedVmIds.Distinct().Count() != 2 || !expectedVmIds.SequenceEqual(machines.Select(x => Text(x, "id")).Order()) ||
            !machines.Any(x => Text(x, "id") == Text(target, "vmId"))) throw new InvalidDataException("VM pair identity mismatch");
        // Component bootstrap never asks for pre-existing native qualification
        // success. The production guard still requires all its original gates.
        var missing = new List<string>();
        if (purpose == "data")
        {
            if (!addresses.All(ActiveCompatible) || !ActiveCompatible(peer)) missing.Add("approvedActiveCompatibleBenchAddresses");
            foreach (string field in new[] { "productionIssuerIdentity", "authorizedCustodian", "ownerDataScopeApproval", "independentCheckpoint", "verifiedProfile", "nativeRevocationAndServiceKeyAcl", "monotoneStatePreservation" })
            {
                if (!receipt.TryGetProperty("dataPrerequisites", out var data) || !data.TryGetProperty(field, out var item) ||
                    Text(item, "status") != "VERIFIED" || !Hash(Text(item, "evidenceSha256")) ||
                    !item.TryGetProperty("evidencePath", out var path) || string.IsNullOrWhiteSpace(path.GetString())) missing.Add(field);
            }
        }
        return new BenchDecision(missing.Count == 0 ? "BENCH_EXECUTION_SCOPE_VERIFIED_NOT_PRODUCTION_GO" : "NO_GO_DATA_PREREQUISITES_MISSING",
            purpose, role, live.Name, false, false, missing.ToArray());
    }
}
