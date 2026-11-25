using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

// LAB ONLY: all mutations are synthetic, through the actual product management API.
internal sealed class ConfigurationScenario
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly Organization First = new("lab-organization-1", "LAB organization 1");
    private static readonly Organization Second = new("lab-organization-2", "LAB organization 2");
    private static readonly TimeSpan PollLimit = TimeSpan.FromSeconds(45);
    private readonly ProductServices product;
    private readonly string node;
    private Guid? releasedTransfer;
    private int? stoppedPid;
    private DateTimeOffset? stoppedStartedUtc;

    internal ConfigurationScenario(ProductServices product, string node)
    {
        this.product = product ?? throw new ArgumentNullException(nameof(product));
        this.node = node is "a" or "b" ? node : throw new ArgumentException("Expected lab node a or b.", nameof(node));
    }

    internal async Task<object> InitializeAsync(CancellationToken ct)
    {
        var config = await product.ReadConfigurationAsync(ct);
        AssertConfiguration(config, Expected(0));
        var before = await product.ReadConfigurationRoleAsync(ct);
        AssertCommon(before);
        Require(!Bool(before, "journalInitialized") && !Bool(before, "localPermit"), "Expected a new journal without a permit.");
        var result = await TransitionAsync("initialize", ct);
        var state = Property(result.Body, "state");
        AssertState(state, 1, "a", 1, Guid.Empty);
        var role = await product.ReadConfigurationRoleAsync(ct);
        AssertRole(role, state, false);
        return new { node, operation = "initialize", status = result.Status, result = result.Body, role, configuration = config };
    }

    internal async Task<object> ExecuteAsync(string command, CancellationToken ct)
    {
        switch (command)
        {
            case "config-acquire":
            {
                ulong epoch = node == "a" ? 1UL : 2UL;
                var result = await TransitionAsync("acquire", ct);
                var state = Property(result.Body, "state");
                AssertState(state, epoch, node, 2, node == "a" ? Guid.Empty : null);
                if (node == "b") Require(Transfer(state) != Guid.Empty, "B acquisition requires a transfer.");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRole(role, state, true);
                return new { node, operation = command, status = result.Status, result = result.Body, role, transfer = Transfer(state) };
            }
            case "config-write-1": Guard("a"); return await WriteAsync(command, 0, 1, ct);
            case "config-await-1": Guard("b"); return await AwaitAsync(command, 1, ct);
            case "config-confirm-1": Guard("a"); return await ConfirmAsync(command, 1, 1, ct);
            case "config-release":
            {
                Guard("a");
                var prior = await product.ReadConfigurationRoleAsync(ct);
                AssertRoleShape(prior, 1, "a", 2, true);
                var result = await TransitionAsync("release", ct);
                var state = Property(result.Body, "state");
                AssertState(state, 2, "b", 4, null);
                var transfer = Transfer(state);
                Require(transfer != Guid.Empty && transfer != Transfer(Property(prior, "state")), "Release must create a new transfer.");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRole(role, state, false);
                releasedTransfer = transfer;
                return new { node, operation = command, status = result.Status, result = result.Body, role, epoch = 2, holder = "b", transfer };
            }
            case "config-offline":
            {
                Guard("a");
                Require(releasedTransfer.HasValue, "A must release in this scenario before stopping.");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRoleShape(role, 2, "b", 4, false);
                Require(Transfer(Property(role, "state")) == releasedTransfer, "Release transfer changed.");
                int oldPid = product.ManagementPid;
                var oldStartedUtc = product.ManagementStartedUtc;
                Require(oldPid > 0 && oldStartedUtc.HasValue, "Management process identity is required before stop.");
                await product.StopManagementAsync(ct);
                Require(product.ManagementPid == 0 && product.ManagementStartedUtc is null, "Management identity was not cleared after stop.");
                stoppedPid = oldPid;
                stoppedStartedUtc = oldStartedUtc;
                return new { node, operation = command, oldPid, oldStartedUtc, managementPid = product.ManagementPid, portsAbsent = true };
            }
            case "config-write-2": Guard("b"); return await WriteAsync(command, 1, 2, ct);
            case "config-online":
            {
                Guard("a");
                Require(stoppedPid.HasValue && stoppedStartedUtc.HasValue && product.ManagementPid == 0, "Expected previously stopped management service.");
                int pid = await product.RestartManagementAsync(ct);
                var managementStartedUtc = product.ManagementStartedUtc;
                Require(pid > 0 && pid == product.ManagementPid && managementStartedUtc.HasValue &&
                    (pid != stoppedPid || managementStartedUtc != stoppedStartedUtc), "Restart must report a new process identity.");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRoleShape(role, 2, "b", 4, false);
                Require(releasedTransfer.HasValue && Transfer(Property(role, "state")) == releasedTransfer, "Restart changed the persisted transfer.");
                return new { node, operation = command, oldPid = stoppedPid, oldStartedUtc = stoppedStartedUtc, managementPid = pid, managementStartedUtc, role };
            }
            case "config-await-2": Guard("a"); return await AwaitAsync(command, 2, ct);
            case "config-confirm-2": Guard("b"); return await ConfirmAsync(command, 2, 2, ct);
            case "config-stale-write":
            {
                Guard("a");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRoleShape(role, 2, "b", 4, false);
                AssertConfiguration(await product.ReadConfigurationAsync(ct), Expected(2));
                // A single stale mutation: an ambiguous response is never retried.
                var result = await product.WriteConfigurationAsync(Expected(1), 0, ct);
                Require(result.Status == 409 && String(result.Body, "error") == "configuration_authority_unavailable",
                    $"Follower write was not refused by the authority guard (HTTP {result.Status}).");
                var config = await product.ReadConfigurationAsync(ct);
                AssertConfiguration(config, Expected(2));
                return new { node, operation = command, status = result.Status, result = result.Body, role, configuration = config,
                    historySha256 = product.PersistedHistorySha256() };
            }
            case "config-stale-leader":
            {
                Guard("b");
                var role = await product.ReadConfigurationRoleAsync(ct);
                AssertRoleShape(role, 2, "b", 2, true);
                var result = await product.WriteConfigurationAsync(Expected(1), 1, ct);
                Require(result.Status == 409 && String(result.Body, "error") == "revision_or_module_state_conflict",
                    $"Stale leader write was not refused by the revision guard (HTTP {result.Status}).");
                var config = await product.ReadConfigurationAsync(ct);
                AssertConfiguration(config, Expected(2));
                return new { node, operation = command, status = result.Status, result = result.Body, role, configuration = config,
                    historySha256 = product.PersistedHistorySha256() };
            }
            default: throw new ArgumentException("Unknown configuration scenario command.", nameof(command));
        }
    }

    private async Task<object> WriteAsync(string command, ulong previous, ulong revision, CancellationToken ct)
    {
        var role = await product.ReadConfigurationRoleAsync(ct);
        AssertRoleShape(role, revision == 1 ? 1UL : 2UL, node, 2, true);
        AssertConfiguration(await product.ReadConfigurationAsync(ct), Expected(previous));
        var desired = Expected(revision) with { Revision = previous };
        var result = await product.WriteConfigurationAsync(desired, previous, ct);
        Require(result.Status == 200, $"Configuration write returned HTTP {result.Status}.");
        AssertConfiguration(result.Body, Expected(revision));
        var config = await product.ReadConfigurationAsync(ct);
        AssertConfiguration(config, Expected(revision));
        return new { node, operation = command, status = result.Status, result = result.Body, configuration = config, role };
    }

    private async Task<object> AwaitAsync(string command, ulong revision, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(PollLimit);
        try
        {
            while (true)
            {
                var role = await product.ReadConfigurationRoleAsync(timeout.Token);
                AssertRoleShape(role, revision == 1 ? 1UL : 2UL, revision == 1 ? "a" : "b", revision == 1 ? 1 : 4, false);
                var periodic = Property(role, "periodicReplication");
                if (periodic.ValueKind == JsonValueKind.Object &&
                    (String(periodic, "status") is "applied" or "current") &&
                    Number(periodic, "revision") == revision && Number(role, "localRevision") == revision)
                {
                    var config = await product.ReadConfigurationAsync(timeout.Token);
                    AssertConfiguration(config, Expected(revision));
                    string historySha256 = product.PersistedHistorySha256() ?? throw new InvalidDataException("Replicated history file is missing.");
                    return new { node, operation = command, role, configuration = config, historySha256 };
                }
                await Task.Delay(200, timeout.Token);
            }
        }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested && timeout.IsCancellationRequested)
        { throw new TimeoutException($"Periodic replication did not confirm revision {revision} within {PollLimit}.", e); }
    }

    private async Task<object> ConfirmAsync(string command, ulong epoch, ulong revision, CancellationToken ct)
    {
        var role = await product.ReadConfigurationRoleAsync(ct);
        AssertRoleShape(role, epoch, node, 2, true);
        AssertConfiguration(await product.ReadConfigurationAsync(ct), Expected(revision));
        var result = await TransitionAsync("confirm-replica", ct);
        Require(Number(result.Body, "epoch") == epoch && Number(result.Body, "revision") == revision && Bool(result.Body, "peerHistoryConfirmed"), "Replica confirmation does not match expected revision/epoch.");
        string digest = String(result.Body, "sha256");
        Require(digest.Length == 64 && digest.All(Uri.IsHexDigit), "Replica confirmation has invalid SHA-256.");
        Require(digest == product.PersistedHistorySha256(), "Replica confirmation digest differs from the persisted local history.");
        return new { node, operation = command, status = result.Status, result = result.Body, epoch, revision, sha256 = digest, role };
    }

    private async Task<(int Status, JsonElement Body)> TransitionAsync(string operation, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            while (true)
            {
                var result = await product.ConfigurationTransitionAsync(operation, timeout.Token);
                if (result.Status == 200) return result;
                if (result.Status != 409 || result.Body.ValueKind != JsonValueKind.Object ||
                    !result.Body.TryGetProperty("error", out var error) || error.ValueKind != JsonValueKind.String ||
                    error.GetString() != "configuration_authority_busy")
                    throw new InvalidOperationException($"Configuration {operation} returned HTTP {result.Status}: {result.Body}");
                await Task.Delay(200, timeout.Token);
            }
        }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested && timeout.IsCancellationRequested)
        { throw new TimeoutException($"Configuration {operation} remained busy or exceeded its deadline; no ambiguous request was retried.", e); }
    }

    private static ProductConfiguration Expected(ulong revision) => ProductConfiguration.Empty with
    {
        Revision = revision,
        Organizations = revision switch { 0 => [], 1 => [First], 2 => [First, Second], _ => throw new ArgumentOutOfRangeException(nameof(revision)) }
    };

    private static void AssertConfiguration(JsonElement value, ProductConfiguration expected)
    {
        // Compare all product fields, not just revision or organization names.
        var actual = value.Deserialize<ProductConfiguration>(Json) ?? throw new InvalidDataException("Missing configuration.");
        ProductConfiguration.Validate(actual);
        Require(JsonNode.DeepEquals(JsonSerializer.SerializeToNode(actual, Json), JsonSerializer.SerializeToNode(expected, Json)), "Stored configuration differs from the exact synthetic payload.");
    }

    private void AssertCommon(JsonElement role)
    {
        Require(String(role, "scope") == "configuration-history" && Bool(role, "peerListenerRunning"), "Configuration HA listener unavailable.");
        Require(Number(role, "replicationIntervalMs") == 1500, "Explicit 1500 ms periodic replication required.");
    }

    private void AssertRoleShape(JsonElement role, ulong epoch, string holder, int phase, bool permit)
    {
        AssertCommon(role);
        Require(Bool(role, "journalInitialized") && Bool(role, "localPermit") == permit, "Unexpected journal or live permit.");
        AssertState(Property(role, "state"), epoch, holder, phase, null);
    }

    private void AssertRole(JsonElement role, JsonElement expectedState, bool permit)
    {
        AssertCommon(role);
        Require(Bool(role, "journalInitialized") && Bool(role, "localPermit") == permit, "Unexpected journal or live permit.");
        Require(JsonNode.DeepEquals(JsonNode.Parse(Property(role, "state").GetRawText()), JsonNode.Parse(expectedState.GetRawText())), "Transition receipt and current state differ.");
    }

    private void AssertState(JsonElement state, ulong epoch, string holder, int phase, Guid? transfer)
    {
        Require(Number(state, "role") == 1 && Number(state, "epoch") == epoch && String(state, "holder") == holder &&
            Number(state, "phase") == (ulong)phase && String(state, "localNode") == node &&
            String(state, "peerNode") == (node == "a" ? "b" : "a") && Number(state, "generation") == 1,
            "Unexpected configuration authority state.");
        var actual = Transfer(state);
        if (transfer.HasValue) Require(actual == transfer.Value, "Unexpected transfer ID.");
    }

    private void Guard(string expected) => Require(node == expected, $"Command requires node {expected}.");
    private static Guid Transfer(JsonElement state) => Guid.TryParse(String(state, "transfer"), out var value) ? value : throw new InvalidDataException("Invalid transfer ID.");
    private static JsonElement Property(JsonElement value, string name) => value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var result) ? result : throw new InvalidDataException($"Missing {name}.");
    private static string String(JsonElement value, string name) => Property(value, name).GetString() ?? throw new InvalidDataException($"Missing string {name}.");
    private static ulong Number(JsonElement value, string name) => Property(value, name).GetUInt64();
    private static bool Bool(JsonElement value, string name) => Property(value, name).GetBoolean();
    private static void Require(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
