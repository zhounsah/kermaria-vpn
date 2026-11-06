using System.IO;
using System.Security.Cryptography;

namespace Kermaria.Agent;

// Verification boundary only. The pin must come from an independent, trusted
// provisioner, never the policy document or the same unverified file source.
// No installed path or identity adapter is enabled by this component.
internal sealed class AlwaysOnPinnedPolicyVerifier
{
    private readonly byte[] keyHash;
    private readonly long revisionFloor;
    private readonly IAlwaysOnRevisionJournal journal;

    internal AlwaysOnPinnedPolicyVerifier(ReadOnlySpan<byte> trustedKeyHash, long revisionFloor, IAlwaysOnRevisionJournal journal)
    {
        if (trustedKeyHash.Length != 32 || revisionFloor < 1) throw new ArgumentException("Ancrage de politique invalide");
        this.journal = journal ?? throw new ArgumentNullException(nameof(journal));
        keyHash = trustedKeyHash.ToArray();
        this.revisionFloor = revisionFloor;
    }

    internal AlwaysOnPolicy VerifyAndRecord(ReadOnlySpan<byte> document, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, DateTimeOffset now)
    {
        // Bound allocations before copying; never validate a caller-owned mutable
        // buffer and later hash different bytes into the revision journal.
        if (document.Length is < 2 or > 16384 || signature.Length != 64 || publicKey.Length is < 1 or > 2048)
            throw new InvalidDataException("Enveloppe de politique invalide");
        var documentCopy = document.ToArray();
        var signatureCopy = signature.ToArray();
        var publicKeyCopy = publicKey.ToArray();
        var actualKeyHash = SHA256.HashData(publicKeyCopy);
        if (!CryptographicOperations.FixedTimeEquals(keyHash, actualKeyHash))
            throw new InvalidDataException("Ancrage de politique invalide");
        var policy = AlwaysOnPolicyVerifier.Verify(new(documentCopy, signatureCopy, publicKeyCopy, revisionFloor), now);
        journal.Accept(policy.Revision, SHA256.HashData(documentCopy), actualKeyHash);
        return policy;
    }
}
