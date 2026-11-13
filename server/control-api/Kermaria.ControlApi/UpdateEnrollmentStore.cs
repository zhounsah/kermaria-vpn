using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

public sealed record UpdateEnrollmentEntry(string Organization, string ClientId, Guid RequestId, string State,
    string PublicKeySha256, string? CertificateSha256, DateTimeOffset? NotAfter, DateTimeOffset UpdatedAt);
public sealed class UpdateEnrollmentAuthorityUnavailableException : Exception;

internal sealed record UpdateEnrollmentEvent(DateTimeOffset At, string Actor, string Organization, string Action,
    Guid IdempotencyKey, string Fingerprint, string ReasonSha256, UpdateEnrollmentEntry Entry);

// Separate authorization and journal: a VPN enrollment can never grant update access.
public sealed class UpdateEnrollmentStore : IDisposable
{
    private readonly object sync = new();
    private readonly FileStream journal;
    private readonly string path;
    private readonly Action<string>? guard;
    private readonly Func<X509Certificate2, bool>? validateClientCertificate;
    private readonly string deploymentScope;
    private readonly EnrollmentCertificateIdentityPolicy? identityPolicy;
    private readonly Dictionary<Guid, UpdateEnrollmentEvent> operations = new();
    private readonly Dictionary<Guid, UpdateEnrollmentEntry> requests = new();
    private bool poisoned;

    public UpdateEnrollmentStore(string path, Func<X509Certificate2, bool>? validateClientCertificate, Action<string>? guard = null, string deploymentScope = "LAB_ONLY", EnrollmentCertificateIdentityPolicy? identityPolicy = null)
    {
        if (deploymentScope is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE")) throw new InvalidDataException("Portée d'enrôlement invalide.");
        this.deploymentScope = deploymentScope;
        this.identityPolicy = identityPolicy;
        this.path = path; this.guard = guard; this.validateClientCertificate = validateClientCertificate;
        guard?.Invoke(path);
        journal = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            guard?.Invoke(path);
            using var reader = new StreamReader(journal, Encoding.UTF8, true, leaveOpen: true);
            while (reader.ReadLine() is { } line)
            {
                var ev = JsonSerializer.Deserialize<UpdateEnrollmentEvent>(line) ?? throw new InvalidDataException("Journal d'enrôlement invalide.");
                if (ev.IdempotencyKey == Guid.Empty || ev.Entry.RequestId == Guid.Empty || ev.Organization != ev.Entry.Organization ||
                    !LabSettings.ValidId(ev.Organization) || !LabSettings.ValidId(ev.Entry.ClientId) ||
                    !operations.TryAdd(ev.IdempotencyKey, ev) || operations.Count > 10000 ||
                    ev.Action is not ("request" or "approve" or "revoke")) throw new InvalidDataException("Journal d'enrôlement invalide.");
                var prior = requests.GetValueOrDefault(ev.Entry.RequestId);
                if (ev.Action == "request" && (KeyBoundToDifferentIdentity(ev.Entry.PublicKeySha256, ev.Organization, ev.Entry.ClientId) ||
                    requests.Values.Any(e => e.Organization == ev.Organization && e.ClientId == ev.Entry.ClientId && e.State != "revoked")))
                    throw new InvalidDataException("Identité machine ambiguë dans le journal.");
                if (ev.Action == "request" ? prior is not null || ev.Entry.State != "requested" :
                    prior is null || prior.Organization != ev.Organization || prior.ClientId != ev.Entry.ClientId ||
                    prior.PublicKeySha256 != ev.Entry.PublicKeySha256 ||
                    (ev.Action == "approve" && (prior.State != "requested" || ev.Entry.State != "approved")) ||
                    (ev.Action == "revoke" && (prior.State is not ("requested" or "approved") || ev.Entry.State != "revoked")))
                    throw new InvalidDataException("Transition d'enrôlement invalide.");
                requests[ev.Entry.RequestId] = ev.Entry;
            }
            journal.Seek(0, SeekOrigin.End);
        }
        catch { journal.Dispose(); throw; }
    }

    public void Dispose() => journal.Dispose();
    public UpdateEnrollmentEntry[] Read(string organization)
    {
        lock (sync) { CheckReady(); return requests.Values.Where(e => e.Organization == organization).OrderBy(e => e.ClientId).ToArray(); }
    }
    public object[] ReadAudit(string organization)
    {
        lock (sync)
        {
            CheckReady();
            return operations.Values.Where(e => e.Organization == organization).OrderBy(e => e.At)
                .Select(e => (object)new { e.At, e.Actor, e.Action, e.Entry.ClientId, e.Entry.RequestId,
                    e.Entry.State, e.Entry.CertificateSha256, e.ReasonSha256, e.IdempotencyKey }).ToArray();
        }
    }
    public T WithApproved<T>(string organization, Func<UpdateEnrollmentEntry[], T> operation)
    {
        lock (sync) { CheckReady(); return operation(requests.Values.Where(e => e.Organization == organization).ToArray()); }
    }

    public (bool Created, UpdateEnrollmentEntry Entry) Request(Principal actor, Guid key, string reasonHash,
        string clientId, Guid requestId, byte[] csr, DateTimeOffset now)
    {
        if (actor.Role != "admin" || !LabSettings.ValidId(actor.Organization) || !LabSettings.ValidId(clientId) ||
            key == Guid.Empty || requestId == Guid.Empty || csr.Length is < 64 or > 8192) throw new InvalidDataException("Demande invalide.");
        // LoadSigningRequest verifies the PKCS#10 signature using the embedded public key.
        var signing = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        var extensions = signing.CertificateExtensions.Cast<X509Extension>().ToArray();
        bool ekuAllowed=HasOnlyClientAuthentication(extensions) ||
            (deploymentScope=="PREPRODUCTION_CANDIDATE" && extensions.Length==1 && extensions[0].Oid?.Value=="2.5.29.17");
        if (!(identityPolicy is null ? HasExactUri(extensions, actor.Organization, clientId, deploymentScope) && ekuAllowed :
                identityPolicy.ValidateRequest(signing, clientId, csr)) || !IsP256(signing.PublicKey))
            throw new InvalidDataException("Identité du CSR incompatible.");
        var publicKey = Convert.ToHexStringLower(SHA256.HashData(signing.PublicKey.ExportSubjectPublicKeyInfo()));
        var fingerprint = Fingerprint(new { clientId, requestId, csrSha256 = Convert.ToHexStringLower(SHA256.HashData(csr)) });
        lock (sync)
        {
            if (Replay(key, actor, "request", fingerprint, reasonHash, out var replay)) return (false, replay);
            if (requests.ContainsKey(requestId) || KeyBoundToDifferentIdentity(publicKey, actor.Organization, clientId) ||
                requests.Values.Any(e => e.Organization == actor.Organization && e.ClientId == clientId && e.State != "revoked"))
                throw new InvalidDataException("Identité déjà demandée ou active.");
            var entry = new UpdateEnrollmentEntry(actor.Organization, clientId, requestId, "requested", publicKey, null, null, now);
            Commit(new(now, actor.Name, actor.Organization, "request", key, fingerprint, reasonHash, entry));
            return (true, entry);
        }
    }

    public (bool Created, UpdateEnrollmentEntry Entry) Approve(Principal actor, Guid key, string reasonHash,
        Guid requestId, byte[] certificateDer, DateTimeOffset now)
    {
        if (validateClientCertificate is null) throw new UpdateEnrollmentAuthorityUnavailableException();
        if (actor.Role != "admin" || key == Guid.Empty || requestId == Guid.Empty || certificateDer.Length is < 128 or > 8192)
            throw new InvalidDataException("Approbation invalide.");
        using var certificate = X509CertificateLoader.LoadCertificate(certificateDer);
        var certificateSha256 = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
        var publicKeySha256 = Convert.ToHexStringLower(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
        var fingerprint = Fingerprint(new { requestId, certificateSha256 });
        lock (sync)
        {
            if (Replay(key, actor, "approve", fingerprint, reasonHash, out var replay)) return (false, replay);
            if (!requests.TryGetValue(requestId, out var prior) || prior.Organization != actor.Organization || prior.State != "requested" ||
                prior.PublicKeySha256 != publicKeySha256 || certificate.NotBefore.ToUniversalTime() > now.UtcDateTime ||
                certificate.NotAfter.ToUniversalTime() <= now.UtcDateTime ||
                !(identityPolicy is null ? HasExactIdentity(certificate, actor.Organization, prior.ClientId, deploymentScope) :
                    identityPolicy.ValidateCertificate(certificate, prior.ClientId)) || !IsP256(certificate.PublicKey) ||
                !validateClientCertificate(certificate) ||
                requests.Values.Any(e => e.Organization == actor.Organization && e.State == "approved" &&
                    (e.ClientId == prior.ClientId || e.CertificateSha256 == certificateSha256)))
                throw new InvalidDataException("Certificat client non autorisé ou incompatible.");
            var entry = prior with { State = "approved", CertificateSha256 = certificateSha256,
                NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime()), UpdatedAt = now };
            Commit(new(now, actor.Name, actor.Organization, "approve", key, fingerprint, reasonHash, entry));
            return (true, entry);
        }
    }

    public (bool Created, UpdateEnrollmentEntry Entry) Revoke(Principal actor, Guid key, string reasonHash, Guid requestId, DateTimeOffset now)
    {
        if (actor.Role != "admin" || key == Guid.Empty || requestId == Guid.Empty) throw new InvalidDataException("Révocation invalide.");
        var fingerprint = Fingerprint(new { requestId });
        lock (sync)
        {
            if (Replay(key, actor, "revoke", fingerprint, reasonHash, out var replay)) return (false, replay);
            if (!requests.TryGetValue(requestId, out var prior) || prior.Organization != actor.Organization || prior.State is not ("requested" or "approved"))
                throw new InvalidDataException("Identité absente ou non active.");
            var entry = prior with { State = "revoked", UpdatedAt = now };
            Commit(new(now, actor.Name, actor.Organization, "revoke", key, fingerprint, reasonHash, entry));
            return (true, entry);
        }
    }

    private bool Replay(Guid key, Principal actor, string action, string fingerprint, string reasonHash, out UpdateEnrollmentEntry entry)
    {
        CheckReady(); entry = null!;
        if (!operations.TryGetValue(key, out var prior)) return false;
        if (prior.Actor != actor.Name || prior.Organization != actor.Organization || prior.Action != action ||
            prior.Fingerprint != fingerprint || prior.ReasonSha256 != reasonHash) throw new InvalidDataException("Conflit d'idempotence.");
        if (!requests.TryGetValue(prior.Entry.RequestId, out var current) || current.State != prior.Entry.State)
            throw new InvalidDataException("Demande modifiée depuis le rejeu.");
        entry = prior.Entry; return true;
    }
    private void Commit(UpdateEnrollmentEvent ev)
    {
        CheckReady();
        if (operations.Count >= 10000) throw new InvalidDataException("Journal d'enrôlement plein.");
        guard?.Invoke(path);
        try
        {
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(ev) + "\n");
            journal.Write(bytes); journal.Flush(true);
            operations.Add(ev.IdempotencyKey, ev); requests[ev.Entry.RequestId] = ev.Entry;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        { poisoned = true; throw new IOException("Journal d'enrôlement indisponible.", e); }
    }
    private void CheckReady() { if (poisoned) throw new IOException("Journal d'enrôlement indisponible."); }
    // A key remains bound to its original organization and client even after revocation.
    private bool KeyBoundToDifferentIdentity(string publicKey, string organization, string clientId) =>
        requests.Values.Any(e => e.PublicKeySha256 == publicKey && (e.Organization != organization || e.ClientId != clientId));
    private static string Fingerprint<T>(T value) => Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value)));

    internal static bool HasExactIdentity(X509Certificate2 certificate, string organization, string clientId, string deploymentScope = "LAB_ONLY")
    {
        try
        {
            if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority)) return false;
            var extensions = certificate.Extensions.Cast<X509Extension>().ToArray();
            if (!HasOnlyClientAuthentication(extensions)) return false;
            var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().ToArray();
            if (keyUsage.Length > 1 || keyUsage.Any(e => (e.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)) return false;
            return HasExactUri(extensions, organization, clientId, deploymentScope);
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException or CryptographicException) { return false; }
    }

    private static bool HasOnlyClientAuthentication(X509Extension[] extensions)
    {
        try
        {
            var eku = extensions.Where(e => e.Oid?.Value == "2.5.29.37").ToArray();
            if (eku.Length != 1) return false;
            var parsed = new X509EnhancedKeyUsageExtension(eku[0], eku[0].Critical);
            return parsed.EnhancedKeyUsages.Count == 1 && parsed.EnhancedKeyUsages[0].Value == "1.3.6.1.5.5.7.3.2";
        }
        catch (CryptographicException) { return false; }
    }

    private static bool IsP256(PublicKey publicKey)
    {
        try
        {
            if (publicKey.Oid?.Value != "1.2.840.10045.2.1") return false;
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKey.ExportSubjectPublicKeyInfo(), out _);
            return key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7";
        }
        catch (CryptographicException) { return false; }
    }

    private static bool HasExactUri(X509Extension[] extensions, string organization, string clientId, string deploymentScope)
    {
        try
        {
            var sans = extensions.Where(e => e.Oid?.Value == "2.5.29.17").ToArray();
            if (sans.Length != 1) return false;
            var reader = new AsnReader(sans[0].RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence(); var uris = new List<string>();
            var tag = new Asn1Tag(TagClass.ContextSpecific, 6);
            while (sequence.HasData)
            {
                if (sequence.PeekTag().HasSameClassAndValue(tag)) uris.Add(sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag));
                else sequence.ReadEncodedValue();
            }
            reader.ThrowIfNotEmpty();
            return uris.Count == 1 && uris[0] == $"urn:kermaria:update:{deploymentScope}:{organization}:{clientId}";
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException or CryptographicException) { return false; }
    }
}
