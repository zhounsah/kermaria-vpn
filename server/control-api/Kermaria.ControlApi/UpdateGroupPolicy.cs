using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record UpdateGroup(string Id, string[] Clients);
public sealed record UpdateGroupPolicy(string Schema, string Organization, long Revision, DateTimeOffset ExpiresAt, UpdateGroup[] Groups);

// Contract only: a caller must persist the revision and recheck group membership at delivery.
internal static class UpdateGroupPolicyContract
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 8
    };

    internal static UpdateGroupPolicy Verify(SignedUpdateCatalog envelope, ECDsa key, string organization, long minimumRevision, DateTimeOffset now)
    {
        if (!LabSettings.ValidId(organization ?? "") || minimumRevision < 1 || envelope is null ||
            envelope.Payload is null || envelope.Signature is null || envelope.Payload.Length > 180000 || envelope.Signature.Length > 128 ||
            key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new InvalidDataException("Politique de groupes invalide.");
        byte[] payload, signature;
        try { payload = Convert.FromBase64String(envelope.Payload); signature = Convert.FromBase64String(envelope.Signature); }
        catch (FormatException e) { throw new InvalidDataException("Encodage invalide.", e); }
        if (Convert.ToBase64String(payload) != envelope.Payload || Convert.ToBase64String(signature) != envelope.Signature || signature.Length != 64 ||
            !key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature de groupes invalide.");
        try {
            using var document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 8 });
            UpdateStore.NoDuplicates(document.RootElement);
            var policy = document.Deserialize<UpdateGroupPolicy>(Json) ?? throw new InvalidDataException("Politique absente.");
            if (policy.Schema != "kermaria-update-groups-v1" || policy.Organization != organization || policy.Revision < minimumRevision ||
                policy.ExpiresAt <= now || policy.ExpiresAt > now.AddMinutes(15) || policy.Groups is null || policy.Groups.Length > 256 ||
                policy.Groups.Any(g => g is null || !LabSettings.ValidId(g.Id ?? "") || g.Clients is null || g.Clients.Length is < 1 or > 1024 ||
                    g.Clients.Any(c => !LabSettings.ValidId(c ?? "")) || g.Clients.Distinct(StringComparer.Ordinal).Count() != g.Clients.Length) ||
                policy.Groups.Select(g => g.Id).Distinct(StringComparer.Ordinal).Count() != policy.Groups.Length ||
                policy.Groups.Sum(g => (long)g.Clients.Length) > 4096)
                throw new InvalidDataException("Groupes expirés ou incohérents.");
            return policy;
        } catch (JsonException e) { throw new InvalidDataException("Politique de groupes invalide.", e); }
    }

    internal static string[] Resolve(SignedUpdateCatalog signedGroups, SignedUpdateCatalog signedMachinePolicy, ECDsa key,
        string organization, long minimumGroupRevision, string groupId, UpdateEnrollmentEntry[] enrollments, DateTimeOffset now)
    {
        if (!LabSettings.ValidId(groupId ?? "") || enrollments is null || enrollments.Any(e => e is null || e.Organization != organization))
            throw new InvalidDataException("Portée du groupe invalide.");
        var groups = Verify(signedGroups, key, organization, minimumGroupRevision, now);
        var machinePolicy = UpdateMachinePolicyContract.Verify(signedMachinePolicy, key, organization, now);
        var matches = groups.Groups.Where(g => g.Id == groupId).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Groupe absent ou ambigu.");
        var clients = matches[0].Clients.ToArray();
        UpdatePublicationPreflight.CheckTargets(new(organization, "0.0.0", clients, now, 1, 1), enrollments, machinePolicy, now);
        return clients;
    }
}
