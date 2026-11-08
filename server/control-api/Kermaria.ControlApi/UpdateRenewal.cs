using System.Security.Cryptography;
using System.Text.Json;

// Mandat administratif durable. Les politiques dérivées restent limitées à quinze minutes.
public sealed record UpdateRenewalMandate(Guid MandateId, string Organization, DateTimeOffset ExpiresAt,
    UpdateMachineGrant[] Clients, UpdateGroup[] Groups);
public sealed record UpdateRenewalIssue(Guid MandateId, string ClientId, string CertificateSha256, string Challenge,
    DateTimeOffset ExpiresAt, SignedUpdateCatalog MachinePolicy, SignedUpdateCatalog GroupPolicy);
public sealed record UpdateRenewalReply(Guid RequestId, string Challenge, DateTimeOffset ExpiresAt);
public sealed record UpdateRenewalRequest(Guid RequestId, string Challenge);

public sealed class UpdateRenewalService
{
    private readonly UpdateStore store;
    private readonly Func<DateTimeOffset, UpdateOrderSigner> openSigner;
    internal UpdateRenewalService(UpdateStore store, Func<DateTimeOffset, UpdateOrderSigner> openSigner)
    { this.store = store; this.openSigner = openSigner; }
    internal UpdateRenewalReply Renew(string organization, string clientId, string certificateSha256, UpdateRenewalRequest request,
        UpdateEnrollmentEntry[] enrollments, DateTimeOffset now)
    {
        using var signer = openSigner(now);
        return store.Renew(organization, clientId, certificateSha256, request.RequestId, request.Challenge, enrollments, now, signer.RenewalKey, signer.RenewalSignerExpiresAt);
    }
}

public sealed partial class UpdateStore
{
    private readonly Dictionary<string, UpdateRenewalMandate> renewalMandates = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Guid> renewalIssued = new(StringComparer.Ordinal);

    private void RequireRenewalAuthority(string organization, DateTimeOffset now)
    {
        if (renewalIssued.TryGetValue(organization, out var id) &&
            (!renewalMandates.TryGetValue(organization, out var active) || active.MandateId != id || active.ExpiresAt <= now))
            throw new MachineAuthorizationDeniedException();
    }

    public object ReadRenewalStatus(string organization, DateTimeOffset now)
    {
        lock (sync) {
            CheckReady();
            if (!LabSettings.ValidId(organization)) throw new InvalidDataException("Organisation invalide.");
            var last = events.LastOrDefault(e => e.Organization == organization && (e.Operation is "renewal-mandate" or "renewal-revoke"));
            if (last is null) return new { status = "absent" };
            var mandate = last.RenewalMandate!;
            var issue = events.LastOrDefault(e => e.Organization == organization && e.RenewalIssue?.MandateId == mandate.MandateId)?.RenewalIssue;
            return new { status = last.Operation == "renewal-revoke" ? "revoked" : mandate.ExpiresAt <= now ? "expired" : "approved",
                mandate.MandateId, mandate.ExpiresAt, clients = mandate.Clients.Length, groups = mandate.Groups.Length,
                lastIssuedExpiresAt = issue?.ExpiresAt, issuance = issue is null ? "not_observed" : "recorded_historical" };
        }
    }

    private static void ValidateMandate(UpdateRenewalMandate mandate, string organization, DateTimeOffset at)
    {
        if (mandate is null || mandate.MandateId == Guid.Empty || mandate.Organization != organization ||
            mandate.ExpiresAt <= at || mandate.ExpiresAt > at.AddDays(30) || mandate.Clients is null ||
            mandate.Clients.Length is < 1 or > 1024 || mandate.Groups is null || mandate.Groups.Length > 256 ||
            mandate.Clients.Any(c => c is null || !LabSettings.ValidId(c.ClientId ?? "") || !ValidSigner(c.CertificateSha256)) ||
            mandate.Clients.Select(c => c.ClientId).Distinct(StringComparer.Ordinal).Count() != mandate.Clients.Length ||
            mandate.Clients.Select(c => c.CertificateSha256).Distinct(StringComparer.Ordinal).Count() != mandate.Clients.Length ||
            mandate.Groups.Any(g => g is null || !LabSettings.ValidId(g.Id ?? "") || g.Clients is null || g.Clients.Length is < 1 or > 1024 ||
                g.Clients.Distinct(StringComparer.Ordinal).Count() != g.Clients.Length || g.Clients.Any(c => !mandate.Clients.Any(m => m.ClientId == c))) ||
            mandate.Groups.Select(g => g.Id).Distinct(StringComparer.Ordinal).Count() != mandate.Groups.Length || mandate.Groups.Sum(g => (long)g.Clients.Length) > 4096)
            throw new InvalidDataException("Mandat de renouvellement invalide.");
    }

    public bool ApproveRenewalMandate(Principal actor, Guid key, UpdateRenewalMandate mandate, DateTimeOffset now, string reasonHash)
    {
        lock (sync) {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            var fingerprint = Fingerprint("renewal-mandate", mandate, reasonHash);
            if (Replay(actor, key, "renewal-mandate", fingerprint)) return false;
            ValidateMandate(mandate, actor.Organization, now);
            if (renewalMandates.ContainsKey(actor.Organization) || events.Any(e => e.RenewalMandate?.MandateId == mandate.MandateId))
                throw new InvalidDataException("Mandat actif ou identifiant déjà utilisé.");
            Commit(new(now, actor.Name, actor.Organization, "renewal-mandate", key, fingerprint, null, null, null, null, reasonHash, RenewalMandate: mandate));
            return true;
        }
    }

    public bool RevokeRenewalMandate(Principal actor, Guid key, Guid mandateId, DateTimeOffset now, string reasonHash)
    {
        lock (sync) {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            if (operations.TryGetValue(key, out var prior)) {
                if (prior.Operation != "renewal-revoke" || prior.Actor != actor.Name || prior.Organization != actor.Organization ||
                    prior.RenewalMandate?.MandateId != mandateId || prior.ReasonHash != reasonHash) throw new InvalidDataException("Conflit d'idempotence.");
                return false;
            }
            if (!renewalMandates.TryGetValue(actor.Organization, out var mandate) || mandate.MandateId != mandateId) throw new InvalidDataException("Mandat absent.");
            var fingerprint = Fingerprint("renewal-revoke", mandate, reasonHash);
            Commit(new(now, actor.Name, actor.Organization, "renewal-revoke", key, fingerprint, null, null, null, null, reasonHash, RenewalMandate: mandate));
            return true;
        }
    }

    internal UpdateRenewalReply Renew(string organization, string clientId, string certificateSha256, Guid requestId, string challenge,
        UpdateEnrollmentEntry[] enrollments, DateTimeOffset now, ECDsa signingKey, DateTimeOffset? signerExpiresAt = null)
    {
        lock (sync) {
            CheckReady();
            if (requestId == Guid.Empty || !LabSettings.ValidId(clientId) || !ValidSigner(certificateSha256)) throw new InvalidDataException("Requête invalide.");
            byte[] nonce;
            try { nonce = Convert.FromBase64String(challenge); } catch (Exception e) when (e is FormatException or ArgumentNullException) { throw new InvalidDataException("Défi invalide.", e); }
            if (nonce.Length != 32 || Convert.ToBase64String(nonce) != challenge) throw new InvalidDataException("Défi invalide.");
            if (!renewalMandates.TryGetValue(organization, out var mandate) || mandate.ExpiresAt <= now ||
                !mandate.Clients.Any(c => c.ClientId == clientId && c.CertificateSha256 == certificateSha256)) throw new MachineAuthorizationDeniedException();
            foreach (var member in mandate.Clients) {
                var matches = enrollments.Where(e => e.Organization == organization && e.ClientId == member.ClientId && e.CertificateSha256 == member.CertificateSha256 && e.State == "approved" && e.NotAfter > now).ToArray();
                if (matches.Length != 1 || enrollments.Count(e => e.State == "approved" && (e.ClientId == member.ClientId || e.CertificateSha256 == member.CertificateSha256)) != 1)
                    throw new MachineAuthorizationDeniedException();
            }
            if (operations.TryGetValue(requestId, out var previous)) {
                var issue = previous.RenewalIssue;
                if (previous.Operation != "renewal-issue" || previous.Organization != organization || issue is null || issue.MandateId != mandate.MandateId ||
                    issue.ClientId != clientId || issue.CertificateSha256 != certificateSha256 || issue.Challenge != challenge || issue.ExpiresAt <= now)
                    throw new InvalidDataException("Rejeu invalide ou expiré.");
                return new(requestId, challenge, issue.ExpiresAt);
            }
            if (events.Any(e => e.RenewalIssue?.Challenge == challenge)) throw new InvalidDataException("Défi déjà utilisé.");
            UpdateOrderSigner.CheckPublicKey(signingKey, catalogKey);
            var expiry = new[] { now.AddMinutes(14), mandate.ExpiresAt, signerExpiresAt ?? DateTimeOffset.MaxValue, enrollments.Where(e => e.State == "approved" && mandate.Clients.Any(c => c.ClientId == e.ClientId && c.CertificateSha256 == e.CertificateSha256)).Min(e => e.NotAfter!.Value) }.Min();
            if (expiry <= now.AddSeconds(30)) throw new InvalidDataException("Durée de mandat insuffisante.");
            long machineRevision = checked(machinePolicies.GetValueOrDefault(organization).Policy?.Revision + 1 ?? 1);
            long groupRevision = checked(groupPolicies.GetValueOrDefault(organization).Policy?.Revision + 1 ?? 1);
            SignedUpdateCatalog Sign<T>(T value) {
                var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Json);
                return new(Convert.ToBase64String(bytes), Convert.ToBase64String(signingKey.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            }
            var machine = Sign(new UpdateMachinePolicy("kermaria-update-machine-policy-v1", organization, machineRevision, expiry, mandate.Clients));
            var groups = Sign(new UpdateGroupPolicy("kermaria-update-groups-v1", organization, groupRevision, expiry, mandate.Groups));
            var result = new UpdateRenewalIssue(mandate.MandateId, clientId, certificateSha256, challenge, expiry, machine, groups);
            string reason = new string('0', 64);
            Commit(new(now, "machine", organization, "renewal-issue", requestId, Fingerprint("renewal-issue", result, reason), null, null, null, null, reason, RenewalIssue: result));
            return new(requestId, challenge, expiry);
        }
    }

    private void ApplyRenewal(UpdateStoreEvent e)
    {
        if (e.Catalog is not null || e.Version is not null || e.CatalogRevision is not null || e.Rollout is not null) throw new InvalidDataException("Événement renouvellement invalide.");
        if (e.Operation == "renewal-mandate") {
            var m = e.RenewalMandate ?? throw new InvalidDataException("Mandat absent.");
            ValidateMandate(m, e.Organization, e.At);
            if (e.RenewalIssue is not null || renewalMandates.ContainsKey(e.Organization) || e.Fingerprint != Fingerprint(e.Operation, m, e.ReasonHash)) throw new InvalidDataException("Mandat incohérent.");
            renewalMandates[e.Organization] = m;
        } else if (e.Operation == "renewal-revoke") {
            var m = e.RenewalMandate ?? throw new InvalidDataException("Mandat absent.");
            if (!renewalMandates.TryGetValue(e.Organization, out var active) || active.MandateId != m.MandateId || e.Fingerprint != Fingerprint(e.Operation, m, e.ReasonHash)) throw new InvalidDataException("Révocation incohérente.");
            renewalMandates.Remove(e.Organization);
        } else {
            var i = e.RenewalIssue ?? throw new InvalidDataException("Émission absente.");
            if (e.Actor != "machine" || !renewalMandates.TryGetValue(e.Organization, out var m) || m.MandateId != i.MandateId || m.ExpiresAt < i.ExpiresAt || i.ExpiresAt <= e.At ||
                !m.Clients.Any(c => c.ClientId == i.ClientId && c.CertificateSha256 == i.CertificateSha256) || e.Fingerprint != Fingerprint(e.Operation, i, e.ReasonHash)) throw new InvalidDataException("Émission incohérente.");
            var machine = UpdateMachinePolicyContract.Verify(i.MachinePolicy, catalogKey, e.Organization, e.At);
            var groups = UpdateGroupPolicyContract.Verify(i.GroupPolicy, catalogKey, e.Organization, 1, e.At);
            if (machine.ExpiresAt != i.ExpiresAt || groups.ExpiresAt != i.ExpiresAt ||
                !machine.Clients.SequenceEqual(m.Clients) || !JsonSerializer.SerializeToUtf8Bytes(groups.Groups, Json).AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(m.Groups, Json)) ||
                machinePolicies.TryGetValue(e.Organization, out var oldMachine) && machine.Revision <= oldMachine.Policy.Revision ||
                groupPolicies.TryGetValue(e.Organization, out var oldGroup) && groups.Revision <= oldGroup.Policy.Revision) throw new InvalidDataException("Politiques incohérentes.");
            machinePolicies[e.Organization] = (machine, i.MachinePolicy);
            groupPolicies[e.Organization] = (groups, i.GroupPolicy);
            renewalIssued[e.Organization] = i.MandateId;
        }
    }
}
