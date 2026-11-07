using System.Security.Cryptography;

public sealed record LabPackageSignature(long Size, string Sha256, string Signature, string Authenticode);
public static class LabSigningOperations
{
    private static void CheckKey(ECDsa key) {
        if (key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new InvalidDataException("Clé P-256 requise.");
    }
    public static LabPackageSignature SignPackage(ECDsa key, Stream file) {
        CheckKey(key);
        if (!file.CanRead || !file.CanSeek || file.Position != 0 || file.Length is <= 0 or > 1073741824) throw new InvalidDataException("Taille du paquet invalide.");
        var hash = SHA256.HashData(file);
        return new(file.Length, Convert.ToHexStringLower(hash), Convert.ToBase64String(key.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), "not_checked");
    }
    public static SignedUpdateCatalog SignDocument(ECDsa key, string kind, string organization, byte[] bytes, DateTimeOffset now) {
        CheckKey(key);
        if (!LabSettings.ValidId(organization) || bytes.Length is <= 0 or > 131072) throw new InvalidDataException("Document invalide.");
        var envelope = new SignedUpdateCatalog(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        if (kind == "catalog") _ = UpdateAuthority.Verify(envelope, key, organization, 1, now);
        else if (kind == "policy") _ = UpdateMachinePolicyContract.Verify(envelope, key, organization, now);
        else if (kind == "groups") _ = UpdateGroupPolicyContract.Verify(envelope, key, organization, 1, now);
        else throw new InvalidDataException("Type invalide.");
        return envelope;
    }
}
