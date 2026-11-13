using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed class MachineResultConflictException(string message) : Exception(message);

public sealed record MachineOrderBinding(string Organization, string ClientId, string CertificateSha256,
    string DeploymentId, long Sequence, string Version);
public sealed record MachineClosure(string Actor, Guid IdempotencyKey, string RecoveryEvidenceSha256, string ReasonHash);
public sealed record MachineJournalEvent(string Kind, DateTimeOffset At, MachineOrderBinding Binding,
    SignedUpdateCatalog? Envelope, string? ResultBase64, string? EventId, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] MachineClosure? Closure = null);
public sealed record MachineJournalState(int Format, string KeySha256, MachineJournalEvent[] Events);

// Offline journal. An entry is an issuance record, not proof of delivery or installation.
public sealed class UpdateMachineJournal : IDisposable
{
    private const int MaxEvents = 10000, MaxBytes = 16 * 1024 * 1024;
    private readonly object sync = new();
    private readonly string directory, statePath, keyHash;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly FileStream journalLock;
    private byte[] stateHash = [];
    private readonly ECDsa key;
    private readonly List<MachineJournalEvent> events = [];
    private readonly Dictionary<Guid, MachineJournalEvent> orders = [];
    private readonly Dictionary<Guid, MachineJournalEvent> results = [];
    private readonly Dictionary<Guid, MachineJournalEvent> closures = [];
    private readonly Dictionary<Guid, MachineJournalEvent> closureKeys = [];
    private readonly Dictionary<(string Organization, string ClientId), long> sequences = [];
    private readonly Dictionary<(string Organization, string ClientId), string> clientCertificates = [];
    private readonly Dictionary<string, (string Organization, string ClientId)> certificateClients = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, string> terminalStates = [];
    private bool poisoned, disposed;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 12
    };

    public UpdateMachineJournal(string directory, ECDsa orderPublicKey, bool initialize = false)
        : this(directory, orderPublicKey, initialize, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile) { }

    internal UpdateMachineJournal(string directory, ECDsa orderPublicKey, bool initialize, Action<string> checkDirectory, Action<string> checkFile)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new InvalidDataException("Chemin de journal absolu requis.");
        this.directory = Path.GetFullPath(directory); this.checkDirectory = checkDirectory; this.checkFile = checkFile;
        checkDirectory(this.directory);
        var spki = orderPublicKey.ExportSubjectPublicKeyInfo();
        key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out var read);
            if (read != spki.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new InvalidDataException("Clé d'ordre P-256 requise.");
            keyHash = Convert.ToHexString(SHA256.HashData(spki));
            statePath = Path.Combine(this.directory, "machine-orders.v1.json");
            string lockPath = Path.Combine(this.directory, "machine-orders.lock");
            CheckFileIfPresent(lockPath);
            journalLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
            try
            {
                CheckFileIfPresent(lockPath);
                if (initialize)
                {
                    using var file = new FileStream(statePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                    file.Write(JsonSerializer.SerializeToUtf8Bytes(new MachineJournalState(1, keyHash, []), Json)); file.Flush(true);
                }
                CheckFileIfPresent(statePath);
                using var input = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length is <= 0 or > MaxBytes) throw new InvalidDataException("Journal machine invalide.");
                using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 12 });
                UpdateStore.NoDuplicates(document.RootElement);
                var state = document.Deserialize<MachineJournalState>(Json) ?? throw new InvalidDataException("Journal machine absent.");
                if (state.Format != 1 || state.KeySha256 != keyHash || state.Events is null || state.Events.Length > MaxEvents)
                    throw new InvalidDataException("Liaison de journal invalide.");
                foreach (var entry in state.Events) { Apply(entry); events.Add(entry); }
                input.Position = 0; stateHash = SHA256.HashData(input);
            }
            catch { journalLock.Dispose(); throw; }
        }
        catch { key.Dispose(); throw; }
    }

    public bool RecordIssued(MachineOrderBinding binding, SignedUpdateCatalog envelope, DateTimeOffset at)
    {
        lock (sync)
        {
            CheckReady(); ValidateBinding(binding);
            var id = Guid.ParseExact(binding.DeploymentId, "D");
            if (orders.TryGetValue(id, out var existing))
            {
                if (existing.Binding != binding || existing.Envelope != envelope) throw new InvalidDataException("Collision d'ordre.");
                return false;
            }
            VerifyEnvelope(binding, envelope, at);
            ValidateIdentity(binding);
            if (sequences.TryGetValue((binding.Organization, binding.ClientId), out long last) && binding.Sequence <= last)
                throw new InvalidDataException("Séquence d'ordre non croissante.");
            Commit(new("issued", at, binding, envelope, null, null)); return true;
        }
    }

    public bool RecordResult(string organization, string clientId, string certificateSha256, ReadOnlySpan<byte> resultBytes, string idempotencyKey, DateTimeOffset at)
    {
        lock (sync)
        {
            CheckReady();
            var result = UpdateMachineResultContract.Parse(resultBytes, idempotencyKey);
            var eventId = Guid.ParseExact(result.EventId, "D");
            var orderId = Guid.ParseExact(result.DeploymentId, "D");
            if (!orders.TryGetValue(orderId, out var issued)) throw new MachineResultConflictException("Ordre inconnu.");
            var binding = issued.Binding;
            if (binding.Organization != organization || binding.ClientId != clientId || binding.CertificateSha256 != certificateSha256 ||
                binding.Sequence != result.Sequence || binding.Version != result.Version)
                throw new MachineResultConflictException("Identité ou ordre incohérent.");
            if (closures.ContainsKey(orderId)) throw new MachineResultConflictException("Ordre clôturé administrativement.");
            string encoded = Convert.ToBase64String(resultBytes);
            if (results.TryGetValue(eventId, out var existing))
            {
                if (existing.Binding != binding || existing.ResultBase64 != encoded) throw new MachineResultConflictException("Collision de résultat.");
                return false;
            }
            ValidateTransition(orderId, result.State);
            Commit(new("result", at, binding, null, encoded, result.EventId)); return true;
        }
    }

    public bool Close(Principal actor, Guid idempotencyKey, Guid deploymentId, string clientId,
        string recoveryEvidenceSha256, string reasonHash, DateTimeOffset at)
    {
        lock (sync)
        {
            CheckReady();
            var closure = new MachineClosure(actor.Name, idempotencyKey, recoveryEvidenceSha256, reasonHash);
            ValidateClosure(closure);
            if (actor.Role != "admin" || !LabSettings.ValidId(actor.Organization ?? "") || !LabSettings.ValidId(clientId ?? "") || deploymentId == Guid.Empty)
                throw new InvalidDataException("Clôture invalide.");
            if (closureKeys.TryGetValue(idempotencyKey, out var prior))
            {
                if (prior.Closure != closure || prior.Binding.Organization != actor.Organization || prior.Binding.ClientId != clientId ||
                    prior.Binding.DeploymentId != deploymentId.ToString("D")) throw new InvalidDataException("Conflit d'idempotence.");
                return false;
            }
            if (!orders.TryGetValue(deploymentId, out var issued) || issued.Binding.Organization != actor.Organization || issued.Binding.ClientId != clientId ||
                closures.ContainsKey(deploymentId) || terminalStates.ContainsKey(deploymentId))
                throw new InvalidDataException("Ordre absent ou déjà terminé.");
            if (OrderExpiry(issued) > at) throw new InvalidDataException("Ordre non expiré.");
            Commit(new("closed", at, issued.Binding, null, null, null, closure));
            return true;
        }
    }

    private static void ValidateClosure(MachineClosure closure)
    {
        if (closure is null || !LabSettings.ValidId(closure.Actor ?? "") || closure.IdempotencyKey == Guid.Empty ||
            !IsHash(closure.RecoveryEvidenceSha256) || !IsHash(closure.ReasonHash))
            throw new InvalidDataException("Métadonnées de clôture invalides.");
    }

    private static bool IsHash(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');

    private static DateTimeOffset OrderExpiry(MachineJournalEvent issued)
    {
        var payload = Convert.FromBase64String(issued.Envelope!.Payload);
        using var doc = JsonDocument.Parse(payload);
        return doc.RootElement.GetProperty("expiresAt").GetDateTimeOffset();
    }

    // Returned records are durable local evidence, not an authenticated machine status feed.
    public MachineJournalEvent[] Read(string organization)
    {
        lock (sync) { CheckReady(); return events.Where(e => e.Binding.Organization == organization).ToArray(); }
    }

    private void Apply(MachineJournalEvent entry)
    {
        if (entry is null || entry.Binding is null) throw new InvalidDataException("Entrée vide.");
        ValidateBinding(entry.Binding);
        var id = Guid.ParseExact(entry.Binding.DeploymentId, "D");
        if (entry.Kind == "issued" && entry.Envelope is not null && entry.ResultBase64 is null && entry.EventId is null && entry.Closure is null)
        {
            VerifyEnvelope(entry.Binding, entry.Envelope, entry.At);
            ValidateIdentity(entry.Binding);
            if (orders.ContainsKey(id) || (sequences.TryGetValue((entry.Binding.Organization, entry.Binding.ClientId), out long last) && entry.Binding.Sequence <= last))
                throw new InvalidDataException("Collision ou séquence invalide.");
            orders.Add(id, entry); sequences[(entry.Binding.Organization, entry.Binding.ClientId)] = entry.Binding.Sequence;
            clientCertificates[(entry.Binding.Organization, entry.Binding.ClientId)] = entry.Binding.CertificateSha256;
            certificateClients[entry.Binding.CertificateSha256] = (entry.Binding.Organization, entry.Binding.ClientId);
        }
        else if (entry.Kind == "result" && entry.Envelope is null && entry.ResultBase64 is not null && entry.EventId is not null && entry.Closure is null)
        {
            byte[] bytes;
            try { bytes = Convert.FromBase64String(entry.ResultBase64); }
            catch (FormatException e) { throw new InvalidDataException("Résultat corrompu.", e); }
            if (Convert.ToBase64String(bytes) != entry.ResultBase64) throw new InvalidDataException("Résultat non canonique.");
            var result = UpdateMachineResultContract.Parse(bytes, entry.EventId);
            var eventId = Guid.ParseExact(result.EventId, "D");
            if (result.DeploymentId != entry.Binding.DeploymentId || result.Sequence != entry.Binding.Sequence || result.Version != entry.Binding.Version ||
                !orders.TryGetValue(id, out var issued) || issued.Binding != entry.Binding || results.ContainsKey(eventId) || closures.ContainsKey(id))
                throw new InvalidDataException("Résultat non lié à un ordre.");
            ValidateTransition(id, result.State); results.Add(eventId, entry); terminalStates[id] = result.State;
        }
        else if (entry.Kind == "closed" && entry.Envelope is null && entry.ResultBase64 is null && entry.EventId is null && entry.Closure is not null)
        {
            ValidateClosure(entry.Closure);
            if (!orders.TryGetValue(id, out var issued) || issued.Binding != entry.Binding || terminalStates.ContainsKey(id) ||
                closures.ContainsKey(id) || closureKeys.ContainsKey(entry.Closure.IdempotencyKey) || OrderExpiry(issued) > entry.At)
                throw new InvalidDataException("Clôture non liée ou incohérente.");
            closures.Add(id, entry); closureKeys.Add(entry.Closure.IdempotencyKey, entry);
        }
        else throw new InvalidDataException("Événement inconnu.");
    }

    private void ValidateIdentity(MachineOrderBinding binding)
    {
        if ((clientCertificates.TryGetValue((binding.Organization, binding.ClientId), out var certificate) && certificate != binding.CertificateSha256) ||
            (certificateClients.TryGetValue(binding.CertificateSha256, out var client) && client != (binding.Organization, binding.ClientId)))
            throw new InvalidDataException("Liaison client-certificat ambiguë.");
    }

    private void ValidateTransition(Guid id, string next)
    {
        if (!terminalStates.TryGetValue(id, out var old))
        {
            if (next is not ("installed" or "failed")) throw new MachineResultConflictException("Résultat initial invalide.");
        }
        else if (old != "failed" || next is not ("rollback_succeeded" or "rollback_failed"))
            throw new MachineResultConflictException("Transition de résultat invalide.");
    }

    private static void ValidateBinding(MachineOrderBinding b)
    {
        if (b is null || !LabSettings.ValidId(b.Organization ?? "") || !LabSettings.ValidId(b.ClientId ?? "") ||
            b.CertificateSha256 is not { Length: 64 } || b.CertificateSha256.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')) ||
            !Guid.TryParseExact(b.DeploymentId, "D", out var id) || id == Guid.Empty || b.DeploymentId != id.ToString("D") || b.Sequence <= 0 ||
            !UpdateAuthority.ValidProductVersion(b.Version))
            throw new InvalidDataException("Liaison d'ordre invalide.");
    }

    private sealed record OrderPackage(string Url, long Size, string Sha256, string Signature);
    private sealed record Payload(string Schema, string ClientId, string DeploymentId, long Sequence, long PackageSequence, string Version,
        DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, bool Revoked, OrderPackage Package);

    private void VerifyEnvelope(MachineOrderBinding b, SignedUpdateCatalog envelope, DateTimeOffset at)
    {
        if (envelope is null || envelope.Payload is null || envelope.Signature is null || envelope.Payload.Length > 65536 || envelope.Signature.Length > 128)
            throw new InvalidDataException("Enveloppe d'ordre invalide.");
        byte[] payload, signature;
        try { payload = Convert.FromBase64String(envelope.Payload); signature = Convert.FromBase64String(envelope.Signature); }
        catch (FormatException e) { throw new InvalidDataException("Enveloppe invalide.", e); }
        if (Convert.ToBase64String(payload) != envelope.Payload || Convert.ToBase64String(signature) != envelope.Signature || signature.Length != 64 ||
            !key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature d'ordre invalide.");
        try
        {
            using var document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 8 });
            UpdateStore.NoDuplicates(document.RootElement);
            var p = document.Deserialize<Payload>(Json) ?? throw new InvalidDataException("Ordre absent.");
            if (p.Schema != "kermaria-update-deployment-v2" || p.ClientId != b.ClientId || p.DeploymentId != b.DeploymentId ||
                p.Sequence != b.Sequence || p.PackageSequence <= 0 || p.Sequence < p.PackageSequence ||
                p.Version != b.Version || p.Revoked || p.NotBefore > at || p.ExpiresAt <= at || p.NotBefore >= p.ExpiresAt ||
                p.Package is null || p.Package.Size is <= 0 or > 1073741824 ||
                p.Package.Sha256 is not { Length: 64 } || p.Package.Sha256.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')) ||
                !Uri.TryCreate(p.Package.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
                !ValidPackageSignature(p.Package.Signature)) throw new InvalidDataException("Enveloppe non liée ou expirée.");
        }
        catch (JsonException e) { throw new InvalidDataException("Ordre mal formé.", e); }
    }

    private static bool ValidPackageSignature(string? text)
    {
        if (text is null || text.Length > 128) return false;
        try { var bytes = Convert.FromBase64String(text); return bytes.Length == 64 && Convert.ToBase64String(bytes) == text; }
        catch (FormatException) { return false; }
    }

    private void Commit(MachineJournalEvent entry)
    {
        CheckReady();
        if (events.Count >= MaxEvents) throw new InvalidDataException("Journal saturé.");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new MachineJournalState(1, keyHash, events.Append(entry).ToArray()), Json);
        if (bytes.Length > MaxBytes) throw new InvalidDataException("Journal trop volumineux.");
        string temp = Path.Combine(directory, ".machine-journal-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { file.Write(bytes); file.Flush(true); }
            checkFile(temp); checkDirectory(directory); checkFile(statePath);
            File.Move(temp, statePath, true); stateHash = SHA256.HashData(bytes); Apply(entry); events.Add(entry);
        }
        catch { poisoned = true; throw; }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    private void CheckFileIfPresent(string path) { if (File.Exists(path)) checkFile(path); }
    private void CheckReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (poisoned) throw new InvalidDataException("Journal à rouvrir.");
        checkDirectory(directory); checkFile(statePath);
        using var input = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), stateHash))
            throw new InvalidDataException("Journal machine modifié hors processus.");
    }
    public void Dispose() { lock (sync) { if (!disposed) { disposed = true; journalLock.Dispose(); key.Dispose(); } } }
}
