using System.Security.Authentication;
using System.Security.Cryptography;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

// Uses the existing managed verifier/key for both envelopes. This checks signed
// expectations, never an actual EAP identity or authority to start a dial.
internal static class ManagedNativeSstpTrust
{
    internal static ManagedNativeStage VerifyStage(ManagedNativeEnvelope stageEnvelope, ManagedNativeEnvelope userEnvelope,
        byte[] secret, ManagedNativeStageRequest request,
        ManagedNativeTemplate template, ManagedNativeSettings settings, Guid machine, string subject,
        Uri origin)
    {
        var now = DateTimeOffset.UtcNow;
        var stage = ManagedNativeContract.Verify<ManagedNativeStage>(stageEnvelope, settings.PublicKey);
        var user = ManagedNativeContract.Verify<ManagedNativeUserAuthorization>(userEnvelope, settings.PublicKey);
        ManagedNativeContract.ValidateSstpStageCandidate(stage, now);
        ManagedNativeContract.ValidateSstpUserCandidate(user, now);
        ManagedNativeContract.Lifetime(stage.NotBefore, stage.ExpiresAt, now, TimeSpan.FromMinutes(2));
        ManagedNativeTrust.Identity(stage.Organization, stage.ClientId, stage.MachineId, stage.SubjectSid,
            stage.ClientCertificateSha256, stage.Hub, template, settings, machine, subject);
        ManagedNativeTrust.User(user, request, template, settings, machine, subject);
        if (template.Protocol != "sstp" || request.Protocol != "sstp" || request.RequestId == Guid.Empty ||
            request.LeaseId is not null || user.LeaseId is not null || stage.LeaseId != request.RequestId ||
            stage.ProfileId != template.Id || request.ProfileId != template.Id || request.ClientId != settings.ClientId ||
            request.MachineId != machine ||
            stage.PolicyRevision != user.PolicyRevision || stage.Sequence != user.Sequence ||
            stage.ServerName != template.Base.ServerName || stage.EndpointIp != template.Base.TransportRemoteIp ||
            ManagedNativeContract.Origin(stage.Origin, template.Base.ServerName) != origin ||
            !stage.DnsServers.SequenceEqual(request.DnsServers, StringComparer.Ordinal) ||
            !stage.DnsServers.SequenceEqual(template.Base.DnsServers ?? [], StringComparer.Ordinal) ||
            secret.Length > 65536 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(secret), Convert.FromHexString(stage.SecretSha256)))
            throw new AuthenticationException("Préparation SSTP divergente");
        ManagedNativeTrust.PrivateRights(stage.AllowedPrefixes, stage.DnsServers);
        ManagedNativeTrust.PrivateRights([stage.ClientPool], []);
        return stage;
    }

    // Called only for a verified stage. Even a failed replay checkpoint must attempt
    // to close its reservation; the stop token is independent of caller cancellation.
    internal static async Task CloseVerifiedAsync(Action checkpoint, Func<CancellationToken, Task> close)
    {
        try { checkpoint(); }
        finally
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            await close(timeout.Token);
        }
    }
}
