using System.Text.Json;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal static class OpenVpnPeerEvidenceTests
{
    internal static void Run()
    {
        var now = DateTimeOffset.UtcNow;
        var lease = Guid.NewGuid();
        var clientHash = new string('A', 64);
        var stageHash = OpenVpnPeerEvidence.StageSecretDigest(new string('A', 43).Select(c => (byte)c).ToArray());
        var context = new NativeBackendContext(lease, "fixture", "client", "hub", "openvpn",
            Guid.NewGuid(), "S-1-5-21-1-2-3-1000", clientHash, 1, ["192.168.9.0/24"], [],
            now.AddSeconds(40), "192.0.2.2");
        var sample = new OpenVpnPeerEvidence(Guid.NewGuid(), 42, 3, 0, 0, lease,
            context.Organization, context.Hub, context.PolicyRevision, clientHash, stageHash,
            Guid.NewGuid(), 37, "10.253.0.2", "10.253.0.1");
        var proof = new NativeHostCryptoBinding(lease, sample.AssignedClientIp, sample.GatewayIp,
            sample.InterfaceLuid, sample.InterfaceGuid, context.Protocol, "owned", true, true, now)
            { OpenVpnPeer = sample };
        OpenVpnPeerEvidence.Verify(context, proof, null, sample.AssignedClientIp, stageHash);
        OpenVpnPeerEvidence.Verify(context, proof with { ObservedAt = now.AddSeconds(1) }, proof, sample.AssignedClientIp, stageHash);

        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer = null }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { Authenticated = false }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof, null, "10.253.0.3", stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { PeerCertificateSha256 = new string('B', 64) } }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { InterfaceGuid = Guid.NewGuid() } }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { LeaseId = Guid.NewGuid() } }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { PolicyRevision = 2 } }, null, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { ProcessCreationTime = 4 } }, proof, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof with { OpenVpnPeer =
            sample with { CommunityClientId = 1 } }, proof, sample.AssignedClientIp, stageHash));
        Reject(() => OpenVpnPeerEvidence.Verify(context with { Protocol = "wireguard" }, proof, null, null, null));
        if (JsonSerializer.Serialize(proof, ManagedNativeContract.Json).Contains(clientHash, StringComparison.Ordinal))
            throw new InvalidOperationException("The private peer proof entered the journal format.");
        Reject(() => OpenVpnPeerEvidence.Verify(context, proof, null, sample.AssignedClientIp, new string('B', 64)));
        Reject(() => OpenVpnPeerEvidence.StageSecretDigest("short"u8));
        Console.WriteLine("PASS 15 contrôles de la preuve OpenVPN côté Host");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException("La preuve OpenVPN incohérente a été acceptée.");
    }
}
