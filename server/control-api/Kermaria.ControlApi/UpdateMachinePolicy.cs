using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record UpdateMachineGrant(string ClientId, string CertificateSha256);
public sealed record UpdateMachinePolicy(string Schema, string Organization, long Revision, DateTimeOffset ExpiresAt, UpdateMachineGrant[] Clients);

public static class UpdateMachinePolicyContract
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 8
    };
    public static UpdateMachinePolicy Verify(SignedUpdateCatalog envelope, ECDsa key, string organization, DateTimeOffset now)
    {
        if (envelope is null || envelope.Payload is null || envelope.Signature is null || envelope.Payload.Length > 180000 || envelope.Signature.Length > 128 ||
            key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new InvalidDataException("Politique machine invalide.");
        byte[] payload, signature;
        try { payload = Convert.FromBase64String(envelope.Payload); signature = Convert.FromBase64String(envelope.Signature); }
        catch (FormatException e) { throw new InvalidDataException("Encodage invalide.", e); }
        if (Convert.ToBase64String(payload) != envelope.Payload || Convert.ToBase64String(signature) != envelope.Signature || signature.Length != 64 ||
            !key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new InvalidDataException("Signature de politique invalide.");
        try {
            using var document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 8 });
            UpdateStore.NoDuplicates(document.RootElement);
            var policy = document.Deserialize<UpdateMachinePolicy>(Json) ?? throw new InvalidDataException("Politique absente.");
            if (policy.Schema != "kermaria-update-machine-policy-v1" || policy.Organization != organization || !LabSettings.ValidId(organization) || policy.Revision <= 0 ||
                policy.ExpiresAt <= now || policy.ExpiresAt > now.AddMinutes(15) || policy.Clients is null || policy.Clients.Length > 1024 ||
                policy.Clients.Any(c => c is null || !LabSettings.ValidId(c.ClientId ?? "") || c.CertificateSha256 is not { Length: 64 } || c.CertificateSha256.Any(ch => ch is not (>= '0' and <= '9') and not (>= 'a' and <= 'f'))) ||
                policy.Clients.Select(c => c.ClientId).Distinct(StringComparer.Ordinal).Count() != policy.Clients.Length ||
                policy.Clients.Select(c => c.CertificateSha256).Distinct(StringComparer.Ordinal).Count() != policy.Clients.Length)
                throw new InvalidDataException("Politique machine expirée ou incohérente.");
            return policy;
        } catch (JsonException e) { throw new InvalidDataException("Politique machine invalide.", e); }
    }
}
