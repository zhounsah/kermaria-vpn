using System.Security.Cryptography;
using Kermaria.NativeGateway.Transport;
using Kermaria.NetworkAccess;
using Kermaria.Rras;

internal static class LifecycleTests
{
    internal static int Run()
    {
        int count = 0;
        void Check(bool ok, string name) { if (!ok) throw new Exception(name); count++; }
        var plan = new RrasTransportPlan("LAB-SERVER", Guid.NewGuid(), "lab", "10.254.84.0/26", "10.254.84.1", 500, 1701,
            new string('A', 40), "LAB_ONLY-borrowed", "10.254.84.0/24");
        var platform = new Platform(plan); var authority = new Authority();
        var lifecycle = new RrasLifecycle(plan, authority, platform, TimeProvider.System);
        var context = new NativeBackendContext(Guid.NewGuid(), "org", "client", "lab", "l2tp_ipsec", Guid.NewGuid(),
            "S-1-5-21-1-2-3-1001", new string('B', 64), 1, ["192.168.0.0/16"], [], DateTimeOffset.UtcNow.AddMinutes(1), "198.18.90.2");
        foreach (var protocol in new[] { "ikev2", "l2tp_ipsec" })
        {
            var allowed = context with { Protocol = protocol, DnsServers = ["192.168.2.53"] };
            RrasTransportValidation.Context(allowed, plan, DateTimeOffset.UtcNow);
            Check(true, "signed DNS inside native grant");
            try
            {
                RrasTransportValidation.Context(allowed with { DnsServers = ["10.20.1.1"] }, plan, DateTimeOffset.UtcNow);
                throw new Exception("DNS outside native grant");
            }
            catch (InvalidDataException) { count++; }
        }
        NativeBackendRequest Request(string op, NativeBackendContext? c = null, string? ip = null) => new(op, Guid.NewGuid(), context.LeaseId, c, ip, plan.GatewayIp);
        NativeBackendReply Handle(NativeBackendRequest r) => lifecycle.HandleAsync(r, CancellationToken.None).GetAwaiter().GetResult();
        try
        {
            var req = Request("stage", context);
            var staged = Handle(req);
            Check(staged.Success && staged.Stage?.Domain == plan.ServerMachineName && staged.Stage.UserName == platform.Account.UserName, "SAM stage contract");
            Check(staged.Stage!.SecretMaterial.Length > 0 && staged.Stage.AssignedClientIp is null, "password only once, no invented allocation");
            CryptographicOperations.ZeroMemory(staged.Stage.SecretMaterial);
            Check(!Handle(req).Success && platform.Created == 1, "request replay does not create another account");
            Check(!Handle(Request("confirm", ip: "10.254.84.2")).Success, "confirm without parent proof fails");
        }
        catch (UnauthorizedAccessException) { count++; }
        var owned = new RrasConnectionEvidence(Guid.NewGuid(), new(platform.Account.UserName, plan.ServerMachineName),
            "10.254.84.2", plan.GatewayIp, 1, 1, 0, 42, "ProtocolNotProven")
        { PppLocalAuthenticationProtocol = 0xC223, PppLocalAuthenticationData = 0x81,
          PppRemoteAuthenticationProtocol = 0, PppRemoteAuthenticationData = 0, PppLcpError = 0 };
        var legacy = owned with { SessionId = Guid.NewGuid(), ReportedIdentity = new("legacy", "DOMAIN"), ClientIp = "10.254.84.3" };
        platform.Connections.Add(owned); platform.Connections.Add(legacy);
        var proof = new RrasCryptoAssociation(context.LeaseId, owned.SessionId, context.Protocol, context.SubjectSid,
            context.ClientCertificateSha256, "parent-verified-proof-1", context.ExpiresAt);
        try
        {
            Check(lifecycle.QueryAuthenticatedConnections().Count == 0, "IP/PPP/technical account alone is never authenticated");
            authority.AllowProof = false;
            try { _ = lifecycle.CallbackAuth(proof); throw new Exception("unverified proof accepted"); } catch (UnauthorizedAccessException) { count++; }
            authority.AllowProof = true;
            Check(lifecycle.CallbackAuth(proof).Success, "parent verifier associates exact session");
            Check(Handle(Request("confirm", ip: "10.254.84.2")).Success, "confirm after crypto");
            Check(lifecycle.QueryAuthenticatedConnections().Single().Connection.SessionId == owned.SessionId, "exclude legacy sessions");
            var next = context with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(2) };
            Check(!Handle(Request("renew", next)).Success, "never extend old crypto proof");
            Check(lifecycle.Renew(Request("renew", next), proof with { EvidenceId = "parent-verified-proof-2", ExpiresAt = next.ExpiresAt }).Success, "renew fresh proof and SAM expiry");
            Check(platform.Renewed == 1, "SAM expiry renewed");
            platform.NatPresent = false;
            Check(lifecycle.QueryAuthenticatedConnections().Count == 0, "NAT disappearance removes authenticated leases");
            Check(platform.Deleted == 1 && platform.Disabled > 0 && authority.Revoked > 0, "revoke and remove owned local SAM");
            Check(platform.Connections.Count == 1 && platform.Connections[0] == legacy, "legacy connection preserved");
            Check(lifecycle.Stop(Request("stop")).Success && platform.Deleted == 1, "stop idempotent, no external deletion");
            return count;
        }
        finally { lifecycle.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    }
    private sealed class Authority : IRrasLifecycleAuthority
    {
        internal bool AllowProof = true; internal int Revoked;
        public void CheckOperation(NativeBackendRequest request, RrasTransportPlan plan) { }
        public void VerifyCryptoAssociation(NativeBackendContext context, RrasConnectionEvidence connection, RrasCryptoAssociation association)
        { if (!AllowProof) throw new UnauthorizedAccessException("fixture rejected"); }
        public void RevokeAdmission(NativeBackendContext context, string reason) => Revoked++;
    }
    private sealed class Platform(RrasTransportPlan plan) : IRrasLifecyclePlatform
    {
        internal LocalSamAccount Account = new("kvp_fixture", "S-1-5-21-4-5-6-1001", "fixture");
        internal int Created, Renewed, Deleted, Disabled; internal bool NatPresent = true;
        internal List<RrasConnectionEvidence> Connections = [];
        public void CheckLocalMachine(RrasTransportPlan p) { }
        public BorrowedNatObservation? ReadBorrowedNat(string name) => NatPresent ? new(name, plan.BorrowedNatPrefix, true) : null;
        public CreatedLocalSamAccount CreateLocalAccount(Guid id, DateTimeOffset expiry) { Created++; return new(Account, [1,2,3]); }
        public void RenewLocalAccount(LocalSamAccount account, DateTimeOffset expiry) => Renewed++;
        public void DisableLocalAccount(LocalSamAccount account) => Disabled++;
        public void DeleteLocalAccount(LocalSamAccount account) => Deleted++;
        public IReadOnlyList<RrasConnectionEvidence> ReadConnections() => Connections.ToArray();
        public void DisconnectOwnedConnection(Guid id, RrasReportedIdentity? expected) => Connections.RemoveAll(r => r.SessionId == id);
    }
}
