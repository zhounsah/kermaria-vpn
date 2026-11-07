using System.Security.Cryptography;

namespace Kermaria.Update;

public static class PackageDigest
{
    // This verifies the signed digest, but does not create a safe staging file or authorize installation.
    public static async Task VerifyAsync(Stream package, Package expected, ECDsa trustedKey, CancellationToken cancellationToken)
    {
        if (expected.Size is <= 0 or > UpdateMetadata.MaxPackageBytes || expected.Sha256 is null ||
            expected.Sha256.Length != 64 || !expected.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Description du paquet invalide");
        if (trustedKey.KeySize != 256 || trustedKey.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new InvalidDataException("Clé de paquet invalide");
        byte[] signature;
        try { signature = Convert.FromBase64String(expected.Signature); }
        catch (Exception e) when (e is FormatException or ArgumentNullException) { throw new InvalidDataException("Signature de paquet invalide", e); }
        if (signature.Length != 64 || !trustedKey.VerifyHash(Convert.FromHexString(expected.Sha256), signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature de paquet invalide");
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        long total = 0;
        int read;
        while ((read = await package.ReadAsync(buffer, cancellationToken)) != 0)
        {
            total += read;
            if (total > expected.Size) throw new InvalidDataException("Paquet trop volumineux");
            digest.AppendData(buffer, 0, read);
        }
        if (total != expected.Size || !CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), Convert.FromHexString(expected.Sha256)))
            throw new InvalidDataException("Intégrité du paquet invalide");
    }
}
