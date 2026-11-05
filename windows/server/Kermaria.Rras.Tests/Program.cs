using Kermaria.Rras;

var now = DateTimeOffset.Parse("2026-11-06T12:00:00Z");
var inventory = new FakeInventory { Status = ServiceObservation.Running };
int checks = 0;
foreach (var protocol in new[] { RrasProtocol.Ikev2, RrasProtocol.Sstp })
{
    var adapter = new RrasAdapter(protocol, inventory);
    var observation = new RrasObservation(protocol, "session-1", "principal-1", SessionState.Active, now);
    var binding = new RrasBinding(protocol, "session-1", "principal-1", "org-1", "policy-1", "10.2.0.0/16", "acl-1");
    var policy = new PolicyEvidence("org-1", "policy-1", 7, now.AddMinutes(-1), now.AddMinutes(1), "principal-1", "10.2.0.0/16", "acl-1", true, true, true, true, true);
    Evaluation Eval(RrasObservation o, RrasBinding b, PolicyEvidence p, DateTimeOffset time) => adapter.Evaluate(o, b, p, time, TimeSpan.FromSeconds(30));
    void Check(DecisionReason expected, RrasObservation o, RrasBinding b, PolicyEvidence p, DateTimeOffset time)
    {
        var result = Eval(o, b, p, time);
        if (result.Reason != expected || (expected == DecisionReason.Candidate ? result.PolicyRevision != 7 : result.PolicyRevision != null))
            throw new Exception($"{protocol}: expected {expected}, got {result}");
        checks++;
    }
    Check(DecisionReason.Candidate, observation, binding, policy, now);
    if (adapter.Evaluate(null, binding, policy, now, TimeSpan.FromSeconds(30)).Reason != DecisionReason.InvalidInput ||
        adapter.Evaluate(observation, binding, null, now, TimeSpan.FromSeconds(30)).Reason != DecisionReason.InvalidInput)
        throw new Exception("Missing evidence must be refused");
    checks += 2;
    Check(DecisionReason.ScopeMismatch, observation with { Principal = "other" }, binding, policy, now);
    Check(DecisionReason.ScopeMismatch, observation with { SessionId = "other" }, binding, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { Organization = "other" }, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { PolicyId = "other" }, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { Protocol = protocol == RrasProtocol.Sstp ? RrasProtocol.Ikev2 : RrasProtocol.Sstp }, policy, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { SignatureVerified = false }, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { IsCurrent = false }, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { Revision = 0 }, now);
    Check(DecisionReason.PolicyInvalid, observation with { ObservedAt = now.AddMinutes(1) }, binding, policy, now.AddMinutes(1));
    Check(DecisionReason.Revoked, observation, binding, policy with { RevocationKnownGood = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { RouteGranted = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { Route = "10.3.0.0/16" }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { AclGranted = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { AclId = "other" }, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "0.0.0.0/0" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "10.2.1.1/16" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "172.0.0.0/8" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Principal = "" }, policy, now);
    Check(DecisionReason.Stale, observation with { ObservedAt = now.AddSeconds(1) }, binding, policy, now);
    Check(DecisionReason.Stale, observation with { ObservedAt = now.AddSeconds(-31) }, binding, policy, now);
    Check(DecisionReason.Unavailable, observation with { State = SessionState.Unknown }, binding, policy, now);
    inventory.Status = ServiceObservation.Unavailable;
    Check(DecisionReason.Unavailable, observation, binding, policy, now);
    inventory.Status = ServiceObservation.Running;
    if (adapter.Provision() != ProvisioningResult.Unavailable || adapter.Provision() != ProvisioningResult.Unavailable) throw new Exception("Provisioning must remain closed");
    checks++;
}
Console.WriteLine($"RRAS doubles: {checks} checks passed; no native session or provisioning tested.");
if (args.Contains("--local-scm"))
{
    var actual = new WindowsRrasInventory().Read();
    Console.WriteLine($"Local SCM observation: {actual.Service}; error: {actual.ErrorCode?.ToString() ?? "none"}.");
}

sealed class FakeInventory : IRrasInventory
{
    public ServiceObservation Status { get; set; }
    public RrasInventory Read() => new(Status, null);
}
