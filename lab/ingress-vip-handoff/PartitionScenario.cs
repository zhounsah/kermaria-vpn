using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

// LAB ONLY. The caller controls the partition and owns the separate relay test.
internal sealed class PartitionScenario
{
    private readonly ProductServices product;
    private readonly string node;
    private readonly RemoteRoleEvidenceClient peer;
    private readonly IPAddress localProofIp;
    private readonly IPAddress peerProofIp;
    private bool initialized;
    private bool acquired;
    private bool cold;
    private bool proofBlocked;
    private int? stoppedPid;
    private DateTimeOffset? stoppedStartedUtc;

    internal PartitionScenario(ProductServices product, string node, RemoteRoleEvidenceClient peer,
        IPAddress localProofIp, IPAddress peerProofIp)
    {
        this.product = product ?? throw new ArgumentNullException(nameof(product));
        this.node = node is "a" or "b" ? node : throw new ArgumentException("Expected lab node a or b.", nameof(node));
        this.peer = peer ?? throw new ArgumentNullException(nameof(peer));
        this.localProofIp = localProofIp ?? throw new ArgumentNullException(nameof(localProofIp));
        this.peerProofIp = peerProofIp ?? throw new ArgumentNullException(nameof(peerProofIp));
    }

    internal async Task<object> InitializeAsync(CancellationToken ct)
    {
        Require(!initialized && !cold, "This scenario is already initialized or cold.");
        var before = await ObserveAsync(ct);
        Require(!Bool(before.config, "journalInitialized") && !Bool(before.vip, "journalInitialized") &&
            !Bool(before.config, "localPermit") && !Bool(before.vip, "localPermit") &&
            Property(before.vip, "presence").ValueKind == JsonValueKind.Null,
            "Expected fresh journals with no permits or VIP observation.");
        var configResult = await product.ConfigurationTransitionAsync("initialize", ct);
        RequireSuccess(configResult, 1, 1);
        var vipResult = await product.TransitionAsync("initialize", ct);
        RequireSuccess(vipResult, 2, 1);
        var after = await ObserveAsync(ct);
        AssertBoth(after, 1, false, "absent");
        initialized = true;
        return new { command = "partition-initialize", node, configurationTransition = configResult.Body,
            vipTransition = vipResult.Body, configuration = after.config, vip = after.vip };
    }

    internal async Task<object> ExecuteAsync(string command, CancellationToken ct)
    {
        Require(initialized, "Initialize the scenario first.");
        switch (command)
        {
            case "partition-acquire-owner":
            {
                Guard("a");
                bool recovering = cold && stoppedPid.HasValue && product.ManagementPid > 0;
                Require((!acquired || recovering) && !proofBlocked,
                    "Acquire only on initial startup or after restoring the cold owner's proof channel.");
                if (recovering)
                {
                    // The product may already have resumed while proof-open was waiting for heartbeat hysteresis.
                    var (observation, coordination) = await WaitForAutomaticResumeAsync(ct);
                    AssertBoth(observation, 2, true, "present");
                    acquired = true;
                    cold = false;
                    return new { command, node, recovering, configurationStatus = (int?)null,
                        configurationResult = (JsonElement?)null, vipStatus = (int?)null, vipResult = (JsonElement?)null,
                        configuration = observation.config, vip = observation.vip, managementPid = product.ManagementPid,
                        automaticRecovery = new { coordination, lastAutomaticResume = Property(coordination, "lastAutomaticResume"),
                            audit = VerifyAutomaticResumeAudit(Property(coordination, "lastAutomaticResume")) } };
                }
                var before = await ObserveAsync(ct);
                AssertBoth(before, 1, false, "absent");
                var configResult = await product.ConfigurationTransitionAsync("acquire", ct);
                RequireSuccess(configResult, 1, 2);
                var vipResult = await product.TransitionAsync("acquire", ct);
                RequireSuccess(vipResult, 2, 2);
                var after = await ObserveAsync(ct);
                AssertBoth(after, 2, true, "present");
                acquired = true;
                cold = false;
                return new { command, node, recovering, configurationStatus = configResult.Status,
                    configurationResult = configResult.Body, vipStatus = vipResult.Status, vipResult = vipResult.Body,
                    configuration = after.config, vip = after.vip, managementPid = product.ManagementPid,
                    automaticRecovery = (object?)null };
            }
            case "partition-proof-open":
            {
                byte[]? response = await peer.QueryAsync(Encoding.UTF8.GetBytes("{}"), ct);
                Require(response is null, "The authenticated unknown frame must return null.");
                proofBlocked = false;
                var coordination = await WaitForCoordinationAsync(s => s == "reachable", ct);
                return new { command, node, peerProofIp = peerProofIp.ToString(), port = 49473, authenticatedQueryCompleted = true,
                    unknownFrameResponse = (string?)null, coordination };
            }
            case "partition-proof-blocked":
                return await CheckProofBlockedAsync(ct);
            case "partition-refuse-follower":
                Guard("b");
                Require(proofBlocked, "Observe blocked TCP proof before testing follower refusal.");
                return await RefuseAsync(command, 1, null, ct);
            case "partition-owner-live":
            {
                Guard("a");
                Require(acquired && !cold, "Expected the live owner acquired in this scenario.");
                var observation = await ObserveAsync(ct);
                AssertBoth(observation, 2, true, "present");
                return new { command, node, configuration = observation.config, vip = observation.vip };
            }
            case "partition-stop-owner":
            {
                Guard("a");
                Require(acquired && !cold, "Expected the live owner acquired in this scenario.");
                var before = await ObserveAsync(ct);
                AssertBoth(before, 2, true, "present");
                int pid = product.ManagementPid;
                var started = product.ManagementStartedUtc;
                Require(pid > 0 && started.HasValue, "Management process identity is required.");
                // Mark cold before the stop: a failed or ambiguous stop must not enable re-acquisition.
                cold = true;
                await product.StopManagementAsync(ct);
                Require(product.ManagementPid == 0 && product.ManagementStartedUtc is null, "Management identity not cleared.");
                stoppedPid = pid;
                stoppedStartedUtc = started;
                return new { command, node, stoppedPid = pid, stoppedStartedUtc = started,
                    managementStopped = true, managementAndProofPortsAbsent = true,
                    configurationBefore = before.config, vipBefore = before.vip };
            }
            case "partition-start-owner":
            {
                Guard("a");
                Require(cold && stoppedPid.HasValue && stoppedStartedUtc.HasValue && product.ManagementPid == 0,
                    "A confirmed stopped owner is required.");
                int pid = await product.RestartManagementAsync(ct);
                var started = product.ManagementStartedUtc;
                Require(pid > 0 && pid == product.ManagementPid && started.HasValue &&
                    (pid != stoppedPid || started != stoppedStartedUtc), "Restart did not produce a new process identity.");
                var after = await ObserveAsync(ct);
                AssertBoth(after, 2, false, "absent");
                return new { command, node, stoppedPid, stoppedStartedUtc, managementPid = pid,
                    managementStartedUtc = started, configuration = after.config, vip = after.vip };
            }
            case "partition-refuse-cold":
                Guard("a");
                Require(cold && stoppedPid.HasValue && product.ManagementPid > 0 && proofBlocked,
                    "Restart the cold owner and observe blocked TCP proof first.");
                return await RefuseAsync(command, 2, await CheckProofBlockedAsync(ct), ct);
            default: throw new ArgumentException("Unknown partition scenario command.", nameof(command));
        }
    }

    private async Task<object> CheckProofBlockedAsync(CancellationToken ct)
    {
        proofBlocked = false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(4));
        using var socket = new Socket(peerProofIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(localProofIp, 0));
        string reason;
        int? socketError = null;
        try
        {
            await socket.ConnectAsync(new IPEndPoint(peerProofIp, 49473), timeout.Token);
            throw new InvalidOperationException("Peer proof TCP connection succeeded; the partition is not demonstrated.");
        }
        catch (SocketException error) when (error.SocketErrorCode == SocketError.TimedOut)
        { reason = "socket_timeout"; socketError = (int)error.SocketErrorCode; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && timeout.IsCancellationRequested)
        { reason = "timeout"; }
        ct.ThrowIfCancellationRequested();
        proofBlocked = true;
        return new { node, localProofIp = localProofIp.ToString(), peerProofIp = peerProofIp.ToString(), port = 49473,
            tcpConnected = false, reason, socketError, timeoutSeconds = 4, authenticationObserved = false };
    }

    private async Task<object> RefuseAsync(string command, int phase, object? coldProof, CancellationToken ct)
    {
        var coordination = await WaitForCoordinationAsync(s => s is "indeterminate" or "stale", ct);
        AssertCoordinationPermits(coordination, false);
        var before = await ObserveAsync(ct);
        AssertBoth(before, phase, false, "absent");
        var externalConfiguration = await ExpectExternalRefusalAsync(HaExclusiveRole.Configuration, ct);
        var externalVip = await ExpectExternalRefusalAsync(HaExclusiveRole.IngressVip, ct);
        var configResult = await product.ConfigurationTransitionAsync("acquire", ct);
        RequireRefusal(configResult, "configuration_authority_transition_refused");
        var vipResult = await product.TransitionAsync("acquire", ct);
        RequireRefusal(vipResult, "ingress_vip_transition_refused");
        // Single harmless empty payload; an ambiguous mutation is never retried.
        var write = await product.WriteConfigurationAsync(ProductConfiguration.Empty, 0, ct);
        RequireRefusal(write, "configuration_authority_unavailable");
        var after = await ObserveAsync(ct);
        AssertBoth(after, phase, false, "absent");
        Require(Number(before.config, "localRevision") == 0 && Number(after.config, "localRevision") == 0,
            "The refused write must leave the storage at revision zero.");
        return new { command, node, configurationBefore = before.config, vipBefore = before.vip,
            configurationStatus = configResult.Status, configurationResult = configResult.Body,
            vipStatus = vipResult.Status, vipResult = vipResult.Body, writeStatus = write.Status,
            writeResult = write.Body, configurationAfter = after.config, vipAfter = after.vip, coldProof, coordination,
            externalConfiguration, externalVip };
    }

    private async Task<object> ExpectExternalRefusalAsync(HaExclusiveRole role, CancellationToken ct)
    {
        var result = await product.RequestExternalExclusionAsync(role, ct);
        RequireRefusal(result, "external_exclusion_acquisition_refused");
        Guid operation = Property(result.Body, "operationId").GetGuid();
        Require(operation != Guid.Empty, "Missing external refusal operation identity.");
        string path = Path.Combine(product.DataDirectory, $"configuration-ha-external-{operation:N}");
        var prepared = ReadAudit(path + "-prepared.json");
        var outcome = ReadAudit(path + "-outcome.json");
        var record = Property(outcome, "record");
        Require(Property(prepared, "operationId").GetGuid() == operation &&
            Property(outcome, "operationId").GetGuid() == operation &&
            Number(record, "role") == (ulong)role && String(record, "outcome") == "rejected-before-acquisition" &&
            !Bool(record, "receiptVerified") && !File.Exists(path + "-verified.json"),
            "Missing identity must be rejected before any independent receipt or grant.");
        return new { role, status = result.Status, operation, outcome = String(record, "outcome"), receiptVerified = false };
    }

    private async Task<JsonElement> WaitForCoordinationAsync(Func<string, bool> accept, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        while (true)
        {
            var coordination = await product.ReadCoordinationAsync(deadline.Token);
            string status = ValidateCoordination(coordination);
            if (accept(status) && SupervisionUnavailable(coordination)) return coordination;
            await Task.Delay(250, deadline.Token);
        }
    }

    private async Task<((JsonElement config, JsonElement vip) observation, JsonElement coordination)> WaitForAutomaticResumeAsync(CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(35));
        while (true)
        {
            var coordination = await product.ReadCoordinationAsync(deadline.Token);
            string status = ValidateCoordination(coordination);
            var attempt = Property(coordination, "lastAutomaticResume");
            if (status == "reachable" && SupervisionUnavailable(coordination) &&
                Property(Property(coordination, "configuration"), "localPermit").ValueKind == JsonValueKind.True &&
                Property(Property(coordination, "ingressVip"), "localPermit").ValueKind == JsonValueKind.True &&
                attempt.ValueKind == JsonValueKind.Object && String(attempt, "outcome") == "reauthorized")
            {
                Require(Guid.TryParse(String(attempt, "operationId"), out var operation) && operation != Guid.Empty &&
                    Number(attempt, "epoch") == 1 && Number(attempt, "role") is 1 or 2,
                    "The automatic resume must identify a successful role operation at the original epoch.");
                AssertCoordinationPermits(coordination, true);
                var observation = await ObserveAsync(deadline.Token);
                AssertBoth(observation, 2, true, "present");
                return (observation, coordination);
            }
            await Task.Delay(250, deadline.Token);
        }
    }

    private object[] VerifyAutomaticResumeAudit(JsonElement latest)
    {
        string directory = product.DataDirectory;
        string[] paths = Directory.EnumerateFiles(directory, "configuration-ha-coordination-*-outcome.json").Take(65).ToArray();
        Require(paths.Length <= 64, "Unexpected volume of automatic resume outcomes.");
        var verified = new Dictionary<ulong, Guid>();
        foreach (string path in paths)
        {
            var outcome = ReadAudit(path);
            var decision = Property(outcome, "decision");
            if (String(decision, "outcome") != "reauthorized") continue;
            ulong role = Number(decision, "role");
            Require(role is 1 or 2 && String(outcome, "localNode") == node, "Unexpected automatic resume scope.");
            Guid id = Property(outcome, "operationId").GetGuid();
            Require(id != Guid.Empty && Path.GetFileName(path) == $"configuration-ha-coordination-{id:N}-outcome.json",
                "Automatic resume outcome has no exact audit identity.");
            AssertState(Property(decision, "before"), (int)role, 2);
            AssertState(Property(decision, "after"), (int)role, 2);
            var prepared = ReadAudit(Path.Combine(directory, $"configuration-ha-coordination-{id:N}-prepared.json"));
            Require(Property(prepared, "operationId").GetGuid() == id && String(prepared, "phase") == "prepared" &&
                Number(Property(prepared, "decision"), "role") == role &&
                String(Property(Property(prepared, "decision"), "evidence"), "status") == "reachable",
                "Automatic resume is missing a matching prepared decision with fresh peer evidence.");
            verified.Add(role, id);
        }
        Require(verified.Count == 2 && verified.TryGetValue(Number(latest, "role"), out Guid latestId) &&
            latestId == Property(latest, "operationId").GetGuid(), "Both unique automatic resume audits must match the live API.");
        return verified.OrderBy(item => item.Key).Select(item => (object)new { role = item.Key, operationId = item.Value }).ToArray();
    }

    private static JsonElement ReadAudit(string path)
    {
        StorageSecurity.Verify(path, confidential: true);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Require(stream.Length is > 0 and <= 16384, "Unexpected automatic resume audit size.");
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    private string ValidateCoordination(JsonElement coordination)
    {
        Require(String(coordination, "scope") == "authority-coordination" && Bool(coordination, "enabled") &&
            String(coordination, "profile") == "ADAPTIVE" && Bool(coordination, "autoResumeLocalAuthorities") &&
            Bool(coordination, "localProofListenerRunning"), "Expected the active ADAPTIVE local coordination service.");
        var evidence = Property(coordination, "peer");
        string status = String(evidence, "status");
        Require(status is "waiting" or "recovering" or "reachable" or "suspected" or "indeterminate" or "stale" &&
            String(evidence, "source") == "authenticated-role-heartbeat", "Invalid peer heartbeat evidence.");
        if (status == "reachable")
            Require(Number(evidence, "consecutiveSuccesses") >= 2 && Number(evidence, "consecutiveFailures") == 0 &&
                Number(evidence, "ageMs") <= 5000 && Property(evidence, "observedAt").ValueKind == JsonValueKind.String,
                "Reachable requires fresh authenticated heartbeat evidence and recovery hysteresis.");
        foreach (string name in new[] { "configuration", "ingressVip" })
        {
            var role = Property(coordination, name);
            var permit = Property(role, "localPermit");
            Require(permit.ValueKind is JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null,
                "Invalid coordination local permit.");
            var decision = Property(role, "decision");
            _ = String(decision, "action");
            _ = String(decision, "reason");
        }
        return status;
    }

    private static bool SupervisionUnavailable(JsonElement coordination)
    {
        var monitoring = Property(coordination, "supervision");
        Require(String(monitoring, "source") == "zabbix-trigger" && Bool(monitoring, "advisoryOnly") &&
            Property(monitoring, "observedAt").ValueKind == JsonValueKind.Null &&
            Property(monitoring, "ageMs").ValueKind == JsonValueKind.Null,
            "An unavailable monitoring source cannot publish a valid sample in this fixture.");
        return String(monitoring, "status") == "unavailable" &&
            String(monitoring, "assessment") == "monitoring-unavailable";
    }

    private static void AssertCoordinationPermits(JsonElement coordination, bool permit)
    {
        Require(Bool(Property(coordination, "configuration"), "localPermit") == permit &&
            Bool(Property(coordination, "ingressVip"), "localPermit") == permit,
            "Unexpected coordination permits.");
    }

    private async Task<(JsonElement config, JsonElement vip)> ObserveAsync(CancellationToken ct)
    {
        var config = await product.ReadConfigurationRoleAsync(ct);
        var vip = await product.ObserveAsync(ct);
        Require(String(config, "scope") == "configuration-history" && String(vip, "scope") == "ingress-vip" &&
            Bool(config, "peerListenerRunning") && Bool(vip, "peerListenerRunning"), "Both local management roles and their listener are required.");
        Require(Property(config, "replicationIntervalMs").ValueKind == JsonValueKind.Null,
            "This partition profile requires periodic catch-up to be disabled.");
        return (config, vip);
    }

    private void AssertBoth((JsonElement config, JsonElement vip) observation, int phase, bool permit, string presence)
    {
        AssertRole(observation.config, 1, phase, permit);
        AssertRole(observation.vip, 2, phase, permit);
        Require(String(observation.vip, "presence") == presence, "Unexpected VIP presence.");
        Require(Bool(observation.vip, "relayAdmissionPublished") == permit, "Unexpected VIP relay admission.");
    }

    private void AssertRole(JsonElement role, int roleNumber, int phase, bool permit)
    {
        Require(Bool(role, "journalInitialized") && Bool(role, "localPermit") == permit, "Unexpected journal or local permit.");
        AssertState(Property(role, "state"), roleNumber, phase);
    }

    private void AssertState(JsonElement state, int roleNumber, int phase)
    {
        Require(Number(state, "role") == (ulong)roleNumber && Number(state, "epoch") == 1 &&
            Number(state, "phase") == (ulong)phase && String(state, "holder") == "a" &&
            String(state, "localNode") == node && String(state, "peerNode") == (node == "a" ? "b" : "a") &&
            Number(state, "generation") == 1 && Guid.TryParse(String(state, "transfer"), out var transfer) && transfer == Guid.Empty,
            "Unexpected role, epoch, phase, holder, topology or transfer.");
    }

    private void RequireSuccess((int Status, JsonElement Body) result, int role, int phase)
    {
        Require(result.Status == 200, $"Role transition returned HTTP {result.Status}: {result.Body}");
        AssertState(Property(result.Body, "state"), role, phase);
    }

    private static void RequireRefusal((int Status, JsonElement Body) result, string error) =>
        Require(result.Status == 409 && String(result.Body, "error") == error,
            $"Expected HTTP 409 {error}; received HTTP {result.Status}: {result.Body}");
    private void Guard(string expected) => Require(node == expected, $"Command requires node {expected}.");
    private static JsonElement Property(JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var result) ? result : throw new InvalidDataException($"Missing {name}.");
    private static string String(JsonElement value, string name) => Property(value, name).GetString() ?? throw new InvalidDataException($"Missing string {name}.");
    private static ulong Number(JsonElement value, string name) => Property(value, name).GetUInt64();
    private static bool Bool(JsonElement value, string name) => Property(value, name).GetBoolean();
    private static void Require(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
}
