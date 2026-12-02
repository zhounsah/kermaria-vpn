using System.Security.Cryptography;

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
var settings = new CngKeyCreationParameters
{
    Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
    ExportPolicy = CngExportPolicies.None,
    KeyUsage = CngKeyUsages.Signing
};
using var key = CngKey.Create(CngAlgorithm.ECDsaP256, null, settings);
if (!key.IsEphemeral || key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing)
    throw new CryptographicException("Unexpected key scope or policy");
using var signer = new ECDsaCng(key);
byte[] digest = SHA256.HashData("Kermaria IPsec CNG isolated component fixture"u8);
byte[] signature = signer.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
if (signature.Length != 64 || !signer.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
    throw new CryptographicException("Valid signature not verified");
digest[0] ^= 1;
if (signer.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
    throw new CryptographicException("Altered digest accepted");
using var otherKey = CngKey.Create(CngAlgorithm.ECDsaP256, null, settings);
using var other = new ECDsaCng(otherKey);
digest[0] ^= 1;
if (other.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
    throw new CryptographicException("Signature accepted under another key");
Console.WriteLine("PASS: ephemeral CNG P-256 non-exportable policy; valid signature, altered digest and wrong key checked.");
Console.WriteLine("SCOPE: local component fixture; no strongSwan, peer certificate, revocation, IKE SA or traffic tested.");
