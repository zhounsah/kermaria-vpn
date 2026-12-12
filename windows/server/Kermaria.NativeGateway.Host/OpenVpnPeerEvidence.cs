using System.Buffers.Text;
using System.Security.Cryptography;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

// Produced by the owner of the authenticated Community process/management
// channel, never parsed from the local broker request or the durable ledger.
internal sealed record OpenVpnPeerEvidence(Guid ProviderInstance, uint ProcessId, ulong ProcessCreationTime,
    uint CommunityClientId, uint CommunityKeyId, Guid LeaseId, string Organization, string Hub, long PolicyRevision,
    string PeerCertificateSha256, string StageSecretSha256, Guid InterfaceGuid, ulong InterfaceLuid, string AssignedClientIp, string GatewayIp)
{
    public override string ToString() => "OpenVpnPeerEvidence";

    internal static void Verify(NativeBackendContext context, NativeHostCryptoBinding proof,
        NativeHostCryptoBinding? previous, string? authorizedClientIp, string? expectedStageSecretSha256)
    {
        if (context.Protocol != "openvpn")
        {
            if (proof.OpenVpnPeer is not null)
                throw Denied();
            return;
        }

        // Even the bootstrap permit requires the peer certificate. The later
        // machine mTLS confirmation still controls the full data permit.
        if (proof.OpenVpnPeer is not { } current || !proof.Authenticated || !proof.CreatedAfterStage ||
            proof.LeaseId != context.LeaseId || proof.Protocol != context.Protocol ||
            current.ProviderInstance == Guid.Empty || current.ProcessId == 0 || current.ProcessCreationTime == 0 ||
            current.LeaseId != context.LeaseId || current.Organization != context.Organization ||
            current.Hub != context.Hub || current.PolicyRevision != context.PolicyRevision ||
            current.InterfaceGuid == Guid.Empty || current.InterfaceLuid == 0 ||
            current.InterfaceGuid != proof.InterfaceGuid || current.InterfaceLuid != proof.InterfaceLuid ||
            current.AssignedClientIp != proof.ClientIp || current.AssignedClientIp != authorizedClientIp || current.GatewayIp != proof.PeerIp ||
            !SameFingerprint(current.PeerCertificateSha256, context.ClientCertificateSha256) ||
            !SameFingerprint(current.StageSecretSha256, expectedStageSecretSha256) ||
            previous is not null && previous.OpenVpnPeer != current)
            throw Denied();
    }

    internal static string StageSecretDigest(ReadOnlySpan<byte> secret)
    {
        // Canonical base64url characters for a 32-byte random challenge.
        // The compound stage envelope already binds this digest to the lease.
        if (secret.Length != 43 || !Base64Url.IsValid(secret, out int decodedLength) || decodedLength != 32)
            throw Denied();
        return Convert.ToHexString(SHA256.HashData(secret));
    }

    private static bool SameFingerprint(string left, string? right) =>
        ManagedNativeContract.Hash(left) && right is not null && ManagedNativeContract.Hash(right) &&
        CryptographicOperations.FixedTimeEquals(Convert.FromHexString(left), Convert.FromHexString(right));

    private static UnauthorizedAccessException Denied() =>
        new("Preuve OpenVPN pair, processus, bail ou interface incohérente.");
}
