using System.Buffers.Text;
using System.Security.Authentication;
using System.Security.Cryptography;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

// This validates wire data already authenticated by the existing managed
// authority. It does not declare the provider ready or start the native client.
internal static class ManagedNativeOpenVpnTrust
{
    internal static ManagedNativeStage VerifyStage(ManagedNativeEnvelope stageEnvelope, ManagedNativeEnvelope userEnvelope,
        byte[] secret, ManagedNativeStageRequest request, ManagedNativeTemplate template,
        ManagedNativeSettings settings, Guid machine, string subject, Uri origin)
    {
        var now = DateTimeOffset.UtcNow;
        var stage = ManagedNativeContract.Verify<ManagedNativeStage>(stageEnvelope, settings.PublicKey);
        var user = ManagedNativeContract.Verify<ManagedNativeUserAuthorization>(userEnvelope, settings.PublicKey);
        ManagedNativeContract.ValidateOpenVpnStageCandidate(stage, now);
        ManagedNativeContract.ValidateOpenVpnUserCandidate(user, now);
        ManagedNativeContract.Lifetime(stage.NotBefore, stage.ExpiresAt, now, TimeSpan.FromMinutes(2));
        ManagedNativeTrust.Identity(stage.Organization, stage.ClientId, stage.MachineId, stage.SubjectSid,
            stage.ClientCertificateSha256, stage.Hub, template, settings, machine, subject);
        ManagedNativeTrust.User(user, request, template, settings, machine, subject);

        if (template.Protocol != "openvpn" || request.Protocol != "openvpn" || request.RequestId == Guid.Empty ||
            request.LeaseId is not null || user.LeaseId is not null || stage.LeaseId != request.RequestId ||
            stage.ProfileId != template.Id || request.ProfileId != template.Id || request.ClientId != settings.ClientId ||
            request.MachineId != machine || stage.PolicyRevision != user.PolicyRevision || stage.Sequence != user.Sequence ||
            stage.ServerName != template.Base.ServerName || stage.EndpointIp != template.Base.TransportRemoteIp ||
            ManagedNativeContract.Origin(stage.Origin, template.Base.ServerName) != origin ||
            !stage.DnsServers.SequenceEqual(request.DnsServers, StringComparer.Ordinal) ||
            !stage.DnsServers.SequenceEqual(template.Base.DnsServers ?? [], StringComparer.Ordinal) ||
            secret.Length != 43 || !Base64Url.IsValid(secret, out int decodedLength) || decodedLength != 32 ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(secret), Convert.FromHexString(stage.SecretSha256)))
            throw new AuthenticationException("Stage et certificat serveur Community divergents.");
        ManagedNativeTrust.PrivateRights(stage.AllowedPrefixes, stage.DnsServers);
        ManagedNativeTrust.PrivateRights([stage.ClientPool], []);
        return stage;
    }
}
