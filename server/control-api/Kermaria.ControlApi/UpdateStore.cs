using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

// Durable LAB_ONLY authority used by admin mutations and the authenticated machine listener.
public sealed class MachineAuthorizationDeniedException : Exception;
public sealed class PublicationPolicyUnavailableException : Exception;
public sealed class PackagePublicationUnavailableException : Exception;
public sealed class PackagePublicationConflictException : Exception;

public sealed record UpdateStoreEvent(DateTimeOffset At, string Actor, string Organization, string Operation, Guid Key,
    string Fingerprint, SignedUpdateCatalog? Catalog, string? Version, long? CatalogRevision, UpdateRollout? Rollout, string ReasonHash, string? SignerSha256 = null, string? PackageSha256 = null, AutomaticUpdatePolicy? AutomaticPolicy = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] UpdateGroupBinding? Group = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? ClosedRolloutId = null
#if !COMMERCIAL_UPDATE_MINIMAL
    , [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] UpdateRenewalMandate? RenewalMandate = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] UpdateRenewalIssue? RenewalIssue = null
#endif
    );
public sealed record UpdateGroupBinding(string Id, long Revision);
public sealed record AutomaticUpdatePolicy(bool Enabled, long CatalogRevision, string Version, string[] Clients, DateTimeOffset ExpiresAt);
public sealed record UpdateStoreState(int Format, UpdateStoreEvent[] Events);

public sealed partial class UpdateStore : IDisposable
{
#if KVP_GROUP_ROLLBACK
    internal const bool DefaultGroupRollback = true;
#else
    internal const bool DefaultGroupRollback = false;
#endif
    private readonly bool groupRollback;
    // Renewal records remain durable and auditable; saturation still fails closed.
    private const int MaxEvents = 32768, MaxStateBytes = 64 * 1024 * 1024;
    private readonly object sync = new();
    private readonly string directory, statePath;
    private readonly Action<string>? directoryGuard, fileGuard;
    private readonly ECDsa catalogKey, packageKey;
    private readonly string? signerSha256;
    private readonly Action<string, FileStream, string> verifyAuthenticode;
    private readonly FileStream storeLock;
    private byte[] stateHash = [];
    private List<UpdateStoreEvent> events = [];
    private readonly Dictionary<string, (UpdateCatalog Catalog, SignedUpdateCatalog Envelope)> catalogs = new(StringComparer.Ordinal);
#if !COMMERCIAL_UPDATE_MINIMAL
    private readonly Dictionary<string, (UpdateMachinePolicy Policy, SignedUpdateCatalog Envelope)> machinePolicies = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (UpdateGroupPolicy Policy, SignedUpdateCatalog Envelope)> groupPolicies = new(StringComparer.Ordinal);
#endif
    private readonly Dictionary<(string Organization, string Version), UpdatePackage> packageHistory = new();
    private readonly Dictionary<string, long> highestPackageSequence = new(StringComparer.Ordinal);
    private readonly HashSet<string> packages = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, UpdateStoreEvent> operations = new();
    private readonly HashSet<Guid> closedGroupRollouts = [];
    private bool poisoned, disposed;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 16
    };

    // Directory and its ancestors must be protected by the operator; never provision them here.
    public UpdateStore(string path, ECDsa catalogKey, ECDsa packageKey, bool initialize = false, string? authenticodeSignerSha256 = null)
        : this(path, catalogKey, packageKey, initialize, null, null, authenticodeSignerSha256) { }

    internal UpdateStore(string path, ECDsa catalogKey, ECDsa packageKey, bool initialize, Action<string>? directoryGuard, Action<string>? fileGuard,
        string? authenticodeSignerSha256 = null, Action<string, FileStream, string>? authenticodeVerifier = null, bool? groupRollback = null)
    {
        this.groupRollback = groupRollback ?? DefaultGroupRollback;
        if (authenticodeSignerSha256 is not null && !ValidSigner(authenticodeSignerSha256)) throw new InvalidDataException("Pin du signataire invalide.");
        signerSha256 = authenticodeSignerSha256; verifyAuthenticode = authenticodeVerifier ?? UpdatePackageAuthenticode.Verify;
        if (!Path.IsPathFullyQualified(path) || (OperatingSystem.IsWindows() &&
            (path.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)))
            throw new InvalidDataException("Chemin du stockage invalide.");
        directory = Path.GetFullPath(path);
        this.directoryGuard = directoryGuard; this.fileGuard = fileGuard;
        CheckDirectory();
        this.catalogKey = catalogKey; this.packageKey = packageKey;
        statePath = Path.Combine(directory, "update-store.v1.json");
        var lockPath = Path.Combine(directory, "update-store.lock");
        CheckFileIfPresent(lockPath);
        storeLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try
        {
            CheckFileIfPresent(lockPath);
            if (initialize)
            {
                using (var file = new FileStream(statePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                { var bytes = JsonSerializer.SerializeToUtf8Bytes(new UpdateStoreState(1, []), Json); file.Write(bytes); file.Flush(true); }
            }
            CheckFileIfPresent(statePath);
            using var input = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length is <= 0 or > MaxStateBytes) throw new InvalidDataException("État du stockage invalide.");
            using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 16 });
            NoDuplicates(document.RootElement);
            var state = document.Deserialize<UpdateStoreState>(Json) ?? throw new InvalidDataException("État absent.");
            if (state.Format != 1 || state.Events is null || state.Events.Length > MaxEvents) throw new InvalidDataException("Format du stockage invalide.");
            foreach (var entry in state.Events) Apply(entry);
            events = state.Events.ToList();
            input.Position = 0; stateHash = SHA256.HashData(input);
        }
        catch { storeLock.Dispose(); throw; }
    }

    public bool ApprovePackage(Principal actor, Guid key, string version, long revision, DateTimeOffset now, string? reasonHash = null)
    {
        lock (sync)
        {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            if (signerSha256 is null) throw new InvalidDataException("Pin du signataire absent.");
            if (operations.TryGetValue(key, out var existing))
            {
                if (existing.CatalogRevision != revision || existing.Version != version || existing.SignerSha256 != signerSha256 || existing.PackageSha256 is null ||
                    !Replay(actor, key, "approval", Fingerprint("approval", new { version, catalogRevision = revision, signerSha256, packageSha256 = existing.PackageSha256 }, reasonHash)))
                    throw new InvalidDataException("Conflit d'idempotence.");
                return false;
            }
            var (catalog, _) = Current(actor.Organization, now);
            if (catalog.Revision != revision) throw new InvalidDataException("Révision périmée.");
            var package = catalog.Packages.SingleOrDefault(p => p.Version == version && !p.Revoked) ?? throw new InvalidDataException("Paquet absent ou révoqué.");
            if (!packages.Contains(PackageIdentity(actor.Organization, revision, version))) throw new InvalidDataException("Paquet non stocké.");
            CheckDirectory(); string path = PackagePath(package.Sha256); CheckFileIfPresent(path);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            UpdateAuthority.VerifyPackage(file, package, packageKey); file.Position = 0;
            verifyAuthenticode(path, file, signerSha256);
            file.Position = 0; UpdateAuthority.VerifyPackage(file, package, packageKey);
            var fingerprint = Fingerprint("approval", new { version, catalogRevision = revision, signerSha256, packageSha256 = package.Sha256 }, reasonHash);
            Commit(new(now, actor.Name, actor.Organization, "approval", key, fingerprint, null, version, revision, null, reasonHash, signerSha256, package.Sha256));
            return true;
        }
    }

    public bool PublishPackage(Principal actor, Guid key, string version, long revision, TimeProvider clock, string? reasonHash = null)
    {
        lock (sync)
        {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            if (signerSha256 is null) throw new PackagePublicationUnavailableException();
            var replay = operations.TryGetValue(key, out var existing);
            if (replay && (existing!.Operation != "publication" || existing.Actor != actor.Name || existing.Organization != actor.Organization ||
                existing.Version != version || existing.CatalogRevision != revision || existing.PackageSha256 is null))
                throw new PackagePublicationConflictException();
            if (replay && existing!.SignerSha256 != signerSha256) throw new PackagePublicationUnavailableException();
            if (replay &&
                existing!.Fingerprint != Fingerprint("publication", new { version, catalogRevision = revision, signerSha256, packageSha256 = existing.PackageSha256 }, reasonHash))
                throw new PackagePublicationConflictException();

            UpdatePackage CurrentPackage()
            {
                try
                {
                    var (catalog, _) = Current(actor.Organization, clock.GetUtcNow());
                    if (catalog.Revision != revision) throw new PackagePublicationUnavailableException();
                    var package = catalog.Packages.SingleOrDefault(p => p.Version == version && !p.Revoked);
                    if (package is null || !packages.Contains(PackageIdentity(actor.Organization, revision, version)) ||
                        !events.Any(e => e.Operation == "approval" && e.Organization == actor.Organization && e.CatalogRevision == revision &&
                            e.Version == version && e.SignerSha256 == signerSha256 && e.PackageSha256 == package.Sha256))
                        throw new PackagePublicationUnavailableException();
                    return package;
                }
                catch (InvalidDataException) { throw new PackagePublicationUnavailableException(); }
            }

            var candidate = CurrentPackage();
            if (replay && existing!.PackageSha256 != candidate.Sha256) throw new PackagePublicationUnavailableException();
            CheckDirectory(); string path = PackagePath(candidate.Sha256); CheckFileIfPresent(path);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                UpdateAuthority.VerifyPackage(file, candidate, packageKey); file.Position = 0;
                verifyAuthenticode(path, file, signerSha256);
                file.Position = 0; UpdateAuthority.VerifyPackage(file, candidate, packageKey);
            }
            catch (Exception error) when (error is InvalidDataException or CryptographicException or PlatformNotSupportedException)
            { throw new PackagePublicationUnavailableException(); }
            if (CurrentPackage().Sha256 != candidate.Sha256) throw new PackagePublicationUnavailableException();
            if (replay) return false;
            var fingerprint = Fingerprint("publication", new { version, catalogRevision = revision, signerSha256, packageSha256 = candidate.Sha256 }, reasonHash);
            Commit(new(clock.GetUtcNow(), actor.Name, actor.Organization, "publication", key, fingerprint, null, version, revision, null, reasonHash, signerSha256, candidate.Sha256),
                () => { if (CurrentPackage().Sha256 != candidate.Sha256) throw new PackagePublicationUnavailableException(); });
            return true;
        }
    }

    public bool StoreCatalog(Principal actor, Guid key, SignedUpdateCatalog envelope, DateTimeOffset now, string? reasonHash = null)
    {
        lock (sync)
        {
            CheckActor(actor, key);
            reasonHash = CheckReasonHash(reasonHash);
            var fingerprint = Fingerprint("catalog", envelope, reasonHash);
            if (Replay(actor, key, "catalog", fingerprint)) return false;
            var catalog = UpdateAuthority.Verify(envelope, catalogKey, actor.Organization, 1, now);
            if (catalogs.TryGetValue(actor.Organization, out var old) && catalog.Revision <= old.Catalog.Revision)
                throw new InvalidDataException("Révision de catalogue non croissante.");
            ValidateEvolution(catalog, false);
            Commit(new(now, actor.Name, actor.Organization, "catalog", key, fingerprint, envelope, null, null, null, reasonHash));
            return true;
        }
    }

#if !COMMERCIAL_UPDATE_MINIMAL
    public bool StoreMachinePolicy(Principal actor, Guid key, SignedUpdateCatalog envelope, DateTimeOffset now, string? reasonHash = null)
    {
        lock (sync) {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            var fingerprint = Fingerprint("machine-policy", envelope, reasonHash);
            if (Replay(actor, key, "machine-policy", fingerprint)) return false;
            var policy = UpdateMachinePolicyContract.Verify(envelope, catalogKey, actor.Organization, now);
            if (machinePolicies.TryGetValue(actor.Organization, out var previous) && policy.Revision <= previous.Policy.Revision)
                throw new InvalidDataException("Révision de politique non croissante.");
            Commit(new(now, actor.Name, actor.Organization, "machine-policy", key, fingerprint, envelope, null, null, null, reasonHash));
            return true;
        }
    }

    public bool StoreGroupPolicy(Principal actor, Guid key, SignedUpdateCatalog envelope, DateTimeOffset now, string? reasonHash = null)
    {
        lock (sync) {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            var fingerprint = Fingerprint("group-policy", envelope, reasonHash);
            if (Replay(actor, key, "group-policy", fingerprint)) return false;
            var policy = UpdateGroupPolicyContract.Verify(envelope, catalogKey, actor.Organization, 1, now);
            if (groupPolicies.TryGetValue(actor.Organization, out var previous) && policy.Revision <= previous.Policy.Revision)
                throw new InvalidDataException("Révision de groupes non croissante.");
            Commit(new(now, actor.Name, actor.Organization, "group-policy", key, fingerprint, envelope, null, null, null, reasonHash));
            return true;
        }
    }

    public UpdateGroupPolicy ReadGroupPolicy(string organization, DateTimeOffset now)
    {
        lock (sync) {
            CheckReady();
            if (!groupPolicies.TryGetValue(organization, out var groups)) throw new InvalidDataException("Politique de groupes absente.");
            return UpdateGroupPolicyContract.Verify(groups.Envelope, catalogKey, organization, groups.Policy.Revision, now);
        }
    }

    public bool CloseGroupRollout(Principal actor, Guid key, Guid rolloutId, DateTimeOffset now, string? reasonHash = null)
    {
        lock (sync) {
            CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
            if (rolloutId == Guid.Empty) throw new InvalidDataException("Plan invalide.");
            var fingerprint = Fingerprint("group-rollout.close", new { rolloutId }, reasonHash);
            if (Replay(actor, key, "group-rollout.close", fingerprint)) return false;
            if (!operations.TryGetValue(rolloutId, out var plan) || plan.Operation != "rollout" || plan.Organization != actor.Organization ||
                plan.Group is null || closedGroupRollouts.Contains(rolloutId)) throw new InvalidDataException("Plan de groupe absent ou déjà clôturé.");
            Commit(new(now, actor.Name, actor.Organization, "group-rollout.close", key, fingerprint, null, null, null, null, reasonHash, ClosedRolloutId: rolloutId));
            return true;
        }
    }

    private bool ActiveRollout(UpdateStoreEvent e) => e.Operation == "rollout" && !closedGroupRollouts.Contains(e.Key);

    private DateTimeOffset CheckGroup(UpdateStoreEvent plan, UpdateEnrollmentEntry[] enrollments, DateTimeOffset now)
    {
        if (plan.Group is null) return DateTimeOffset.MaxValue;
        if (groupRollback) throw new InvalidDataException("Livraison de groupe suspendue en repli.");
        if (!groupPolicies.TryGetValue(plan.Organization, out var groups) || groups.Policy.Revision < plan.Group.Revision ||
            !machinePolicies.TryGetValue(plan.Organization, out var machine)) throw new InvalidDataException("Groupe périmé ou absent.");
        // Every later signed revision must preserve this exact membership. A removed group or
        // member cannot be silently reactivated by restoring an older composition later.
        foreach (var entry in events.Where(e => e.Organization == plan.Organization && (e.Operation is "group-policy" or "renewal-issue"))) {
            var historical = UpdateGroupPolicyContract.Verify(entry.Operation == "group-policy" ? entry.Catalog! : entry.RenewalIssue!.GroupPolicy, catalogKey, plan.Organization, 1, entry.At);
            if (historical.Revision <= plan.Group.Revision) continue;
            var members = historical.Groups.SingleOrDefault(g => g.Id == plan.Group.Id)?.Clients;
            if (members is null || !members.SequenceEqual(plan.Rollout!.Clients, StringComparer.Ordinal))
                throw new InvalidDataException("Composition du groupe modifiée depuis la planification.");
        }
        var clients = UpdateGroupPolicyContract.Resolve(groups.Envelope, machine.Envelope, catalogKey, plan.Organization,
            plan.Group.Revision, plan.Group.Id, enrollments, now);
        if (!clients.SequenceEqual(plan.Rollout!.Clients, StringComparer.Ordinal)) throw new InvalidDataException("Composition du groupe modifiée.");
        return groups.Policy.ExpiresAt;
    }

    // Le certificat est déjà vérifié par le listener mTLS. Une politique absente ou expirée est indisponible.
    public bool MachineAuthorized(string organization, string clientId, string certificateSha256, DateTimeOffset now)
    {
        lock (sync) {
            CheckReady();
            RequireRenewalAuthority(organization, now);
            if (!machinePolicies.TryGetValue(organization, out var item)) throw new InvalidDataException("Autorité machine indisponible.");
            var policy = UpdateMachinePolicyContract.Verify(item.Envelope, catalogKey, organization, now);
            return policy.Clients.Any(c => c.ClientId == clientId && c.CertificateSha256 == certificateSha256);
        }
    }

    public SignedUpdateCatalog ReadAuthorizedCatalog(string organization, string clientId, string certificateSha256, DateTimeOffset now)
    {
        lock (sync) {
            if (!MachineAuthorized(organization, clientId, certificateSha256, now)) throw new MachineAuthorizationDeniedException();
            return Current(organization, now).Item2;
        }
    }

    internal bool CloseOrder(UpdateMachineJournal journal, Principal actor, Guid key, Guid deploymentId,
        string clientId, string evidenceHash, string reasonHash, DateTimeOffset now)
    {
        lock (sync)
        {
            CheckActor(actor, key);
            CheckReasonHash(reasonHash);
            if (operations.ContainsKey(key)) throw new InvalidDataException("Conflit d'idempotence.");
            return journal.Close(actor, key, deploymentId, clientId, evidenceHash, reasonHash, now);
        }
    }

    // Lock order: enrollment state, update store, machine journal. Journal commit precedes the HTTP response.
    internal SignedUpdateCatalog? PollAuthorized(LabState state, UpdateMachineJournal journal, IUpdateOrderSigner signer,
        string organization, string clientId, string certificateSha256, Uri origin, DateTimeOffset now, MachineInventoryStore? inventory = null)
        => state.UpdateEnrollments.WithApproved(organization, enrollments =>
        {
            lock (sync)
            {
                var (catalog, policy) = MachineContext(organization, clientId, certificateSha256, enrollments, now);
                var plans = events.Where(e => ActiveRollout(e) && e.Organization == organization &&
                    e.CatalogRevision == catalog.Revision && e.Rollout!.Clients.Contains(clientId, StringComparer.Ordinal)).ToArray();
                var history = journal.Read(organization);
                var automatic = plans.Length == 0 ? AutomaticPlan(organization, clientId, certificateSha256, catalog, inventory, now) : null;
                if (plans.Length == 0 && automatic is null)
                {
                    if (history.Any(e => e.Kind == "issued" && e.Binding.ClientId == clientId &&
                        !history.Any(r => (r.Kind == "result" && r.Binding.ClientId == clientId && r.Binding.Version == e.Binding.Version ||
                             r.Kind == "closed" && r.Binding.DeploymentId == e.Binding.DeploymentId))))
                        throw new InvalidDataException("Ordre actif sans plan courant.");
                    return null;
                }
                if (plans.Length > 1) throw new InvalidDataException("Plans ciblés ambigus.");
                var rollout = plans.Length == 1 ? plans[0].Rollout! : automatic!;
                var groupExpiry = plans.Length == 1 ? CheckGroup(plans[0], enrollments, now) : DateTimeOffset.MaxValue;
                UpdatePublicationPreflight.CheckTargets(rollout, enrollments, policy, now);
                var package = PublishedPackage(organization, catalog, rollout.Version);
                var packageUri = MachineUpdateDelivery.PackageUri(origin, catalog.Revision, package);
                using var verified = OpenVerifiedPackage(package);
                var issued = history.Where(e => e.Kind == "issued" && e.Binding.ClientId == clientId).ToArray();
                var last = issued.Length == 0 ? 0 : issued.Max(e => e.Binding.Sequence);
                if (automatic is not null && issued.Any(e => !packageHistory.TryGetValue((organization, e.Binding.Version), out var previous) || previous.Sequence > package.Sequence || CompareVersion(previous.Version, package.Version) > 0))
                    throw new InvalidDataException("Retour arrière automatique interdit.");
                // A result for this immutable package closes every attempt, including a late result
                // arriving after a replacement order was issued.
                if (history.Any(e => e.Kind is "result" or "closed" && e.Binding.ClientId == clientId &&
                    e.Binding.Version == package.Version)) return null;
                if (history.Any(e => e.Kind == "closed" && e.Binding.ClientId == clientId &&
                    CompareVersion(package.Version, e.Binding.Version) < 0))
                    throw new InvalidDataException("Retour arrière après clôture interdit.");
                if (last > 0)
                {
                    var match = issued.SingleOrDefault(e => e.Binding.Sequence == last);
                    if (match is null || match.Binding.CertificateSha256 != certificateSha256 || match.Envelope is null)
                        throw new InvalidDataException("Ordre historique non vérifiable.");
                    if (match.Binding.Version == package.Version)
                    {
                        if (!MachineUpdateDelivery.OrderMatches(match.Envelope, match.Binding, package, packageUri, match.At))
                            throw new InvalidDataException("Ordre historique incohérent.");
                        if (MachineUpdateDelivery.OrderMatches(match.Envelope, match.Binding, package, packageUri, now))
                            return match.Envelope;
                        // The immutable order expired. Its sequence remains reserved, so a new
                        // deployment id and strictly higher attempt sequence are required.
                    }
                    else
                    {
                        var closed = history.Any(e => e.Kind == "closed" && e.Binding.DeploymentId == match.Binding.DeploymentId);
                        if (!closed && !history.Any(e => e.Kind == "result" && e.Binding.DeploymentId == match.Binding.DeploymentId))
                            throw new InvalidDataException("Ordre précédent sans terminaison.");
                        if (closed && CompareVersion(package.Version, match.Binding.Version) <= 0)
                            throw new InvalidDataException("Version non supérieure à l'ordre clôturé.");
                    }
                }
                if (!UpdateAuthority.IsEligible(rollout, catalog, clientId, 0, now)) return null;
                var expiry = new[] { now.AddMinutes(10), catalog.ExpiresAt, policy.ExpiresAt, groupExpiry,
                    automatic is null ? DateTimeOffset.MaxValue : events.Last(e => e.Organization == organization && e.Operation == "automatic-policy").AutomaticPolicy!.ExpiresAt }.Min();
                if (expiry <= now) throw new InvalidDataException("Autorité d'ordre expirée.");
                var id = Guid.NewGuid();
                var sequence = Math.Max(checked(last + 1), package.Sequence);
                var envelope = signer.Sign(catalog, rollout, clientId, 0, sequence, id, packageUri, now, expiry);
                var binding = new MachineOrderBinding(organization, clientId, certificateSha256, id.ToString("D"), sequence, package.Version);
                if (!MachineUpdateDelivery.OrderMatches(envelope, binding, package, packageUri, now)) throw new InvalidDataException("Ordre signé incohérent.");
                journal.RecordIssued(binding, envelope, now);
                return envelope;
            }
        });

    internal FileStream OpenAuthorizedPackage(LabState state, UpdateMachineJournal journal, string organization,
        string clientId, string certificateSha256, Uri origin, long revision, string version, string sha256, DateTimeOffset now, MachineInventoryStore? inventory = null)
        => state.UpdateEnrollments.WithApproved(organization, enrollments =>
        {
            lock (sync)
            {
                var (catalog, policy) = MachineContext(organization, clientId, certificateSha256, enrollments, now);
                if (catalog.Revision != revision) throw new InvalidDataException("Révision de téléchargement périmée.");
                var plans = events.Where(e => ActiveRollout(e) && e.Organization == organization &&
                    e.CatalogRevision == revision && e.Rollout!.Clients.Contains(clientId, StringComparer.Ordinal)).ToArray();
                if (plans.Length > 1) throw new InvalidDataException("Plan de téléchargement ambigu.");
                var rollout = plans.Length == 1 ? plans[0].Rollout! : AutomaticPlan(organization, clientId, certificateSha256, catalog, inventory, now);
                if (rollout is null || rollout.Version != version) throw new InvalidDataException("Autorisation de téléchargement absente.");
                if (plans.Length == 1) CheckGroup(plans[0], enrollments, now);
                UpdatePublicationPreflight.CheckTargets(rollout, enrollments, policy, now);
                var package = PublishedPackage(organization, catalog, version);
                if (package.Sha256 != sha256) throw new InvalidDataException("Paquet demandé incorrect.");
                var expectedUri = MachineUpdateDelivery.PackageUri(origin, revision, package);
                var history = journal.Read(organization);
                if (history.Any(e => e.Kind is "result" or "closed" && e.Binding.ClientId == clientId && e.Binding.Version == version))
                    throw new InvalidDataException("Résultat du paquet déjà enregistré.");
                var latest = history.Where(e => e.Kind == "issued" && e.Binding.ClientId == clientId)
                    .OrderByDescending(e => e.Binding.Sequence).FirstOrDefault();
                var issued = history.Where(e => e.Kind == "issued" && e == latest &&
                    e.Binding.CertificateSha256 == certificateSha256 && e.Binding.Sequence >= package.Sequence &&
                    e.Binding.Version == version && e.Envelope is not null &&
                    MachineUpdateDelivery.OrderMatches(e.Envelope, e.Binding, package, expectedUri, now)).ToArray();
                if (issued.Length != 1) throw new InvalidDataException("Ordre de téléchargement absent ou terminé.");
                return OpenVerifiedPackage(package);
            }
        });

    private static int CompareVersion(string left, string right) => Version.Parse(left).CompareTo(Version.Parse(right));

    // Only an explicit current policy can activate automatic delivery. Inventory is a declaration,
    // not an attestation; the client must independently enforce its anti-rollback journal.
    private UpdateRollout? AutomaticPlan(string organization, string client, string certificate, UpdateCatalog catalog,
        MachineInventoryStore? inventory, DateTimeOffset now)
    {
        var entry = events.LastOrDefault(e => e.Organization == organization && e.Operation == "automatic-policy");
        var auto = entry?.AutomaticPolicy;
        if (auto is null || !auto.Enabled || !auto.Clients.Contains(client, StringComparer.Ordinal)) return null;
        if (auto.CatalogRevision != catalog.Revision || auto.ExpiresAt <= now) throw new InvalidDataException("Politique automatique périmée.");
        var report = inventory?.Read(organization).SingleOrDefault(e => e.ClientId == client);
        if (report is null || report.CertificateSha256 != certificate || report.ReceivedAt > now || now - report.ReceivedAt > TimeSpan.FromHours(24))
            throw new InvalidDataException("Inventaire automatique indisponible ou périmé.");
        var comparison = CompareVersion(report.Report.ProductVersion, auto.Version);
        if (comparison > 0) throw new InvalidDataException("Retour arrière automatique interdit.");
        if (comparison == 0) return null;
        return new UpdateRollout(organization, auto.Version, [client], DateTimeOffset.MinValue, 1, 1);
    }

    internal bool StoreAutomaticPolicy(Principal actor, Guid key, AutomaticUpdatePolicy automatic, LabState state, TimeProvider clock, string? reasonHash)
    {
        return state.UpdateEnrollments.WithApproved(actor.Organization, enrollments =>
        {
            lock (sync)
            {
                CheckActor(actor, key); reasonHash = CheckReasonHash(reasonHash);
                ValidateAutomaticPolicy(automatic, clock.GetUtcNow());
                var fingerprint = Fingerprint("automatic-policy", automatic, reasonHash);
                if (Replay(actor, key, "automatic-policy", fingerprint)) return false;
                void CheckFresh()
                {
                    var now = clock.GetUtcNow();
                    ValidateAutomaticPolicy(automatic, now);
                    if (!automatic.Enabled) return;
                    var (catalog, _) = Current(actor.Organization, now);
                    if (catalog.Revision != automatic.CatalogRevision || automatic.ExpiresAt > catalog.ExpiresAt)
                        throw new InvalidDataException("Catalogue automatique périmé.");
                    if (events.Any(e => e.Organization == actor.Organization && e.Operation == "rollout" && e.CatalogRevision == catalog.Revision &&
                        e.Rollout!.Clients.Intersect(automatic.Clients, StringComparer.Ordinal).Any()))
                        throw new InvalidDataException("Cible déjà couverte par un plan ciblé.");
                    if (!machinePolicies.TryGetValue(actor.Organization, out var machine)) throw new PublicationPolicyUnavailableException();
                    UpdateMachinePolicy policy;
                    try { policy = UpdateMachinePolicyContract.Verify(machine.Envelope, catalogKey, actor.Organization, now); }
                    catch (InvalidDataException) { throw new PublicationPolicyUnavailableException(); }
                    UpdatePublicationPreflight.CheckTargets(new(actor.Organization, automatic.Version, automatic.Clients, now, 1, 1), enrollments, policy, now);
                    var package = PublishedPackage(actor.Organization, catalog, automatic.Version);
                    using var verified = OpenVerifiedPackage(package);
                }
                CheckFresh();
                Commit(new(clock.GetUtcNow(), actor.Name, actor.Organization, "automatic-policy", key, fingerprint,
                    null, null, null, null, reasonHash, AutomaticPolicy: automatic), CheckFresh);
                return true;
            }
        });
    }

    private static void ValidateAutomaticPolicy(AutomaticUpdatePolicy? value, DateTimeOffset now)
    {
        if (value is null || value.Clients is null) throw new InvalidDataException("Politique automatique invalide.");
        if (!value.Enabled)
        {
            if (value.CatalogRevision != 0 || value.Version != "" || value.Clients.Length != 0 || value.ExpiresAt != DateTimeOffset.MinValue)
                throw new InvalidDataException("Désactivation automatique invalide.");
            return;
        }
        if (value.CatalogRevision <= 0 || !UpdateAuthority.ValidProductVersion(value.Version) || value.Clients.Length is < 1 or > 1024 ||
            value.Clients.Any(c => !UpdateIdentity.ValidId(c ?? "")) || value.Clients.Distinct(StringComparer.Ordinal).Count() != value.Clients.Length ||
            value.ExpiresAt <= now || value.ExpiresAt > now.AddDays(30)) throw new InvalidDataException("Politique automatique invalide.");
    }

    private (UpdateCatalog Catalog, UpdateMachinePolicy Policy) MachineContext(string organization, string clientId,
        string certificateSha256, UpdateEnrollmentEntry[] enrollments, DateTimeOffset now)
    {
        CheckReady();
        RequireRenewalAuthority(organization, now);
        var matches = enrollments.Where(e => e.ClientId == clientId && e.CertificateSha256 == certificateSha256 && e.State == "approved" && e.NotAfter > now).ToArray();
        if (matches.Length != 1 || enrollments.Count(e => e.State == "approved" && (e.ClientId == clientId || e.CertificateSha256 == certificateSha256)) != 1)
            throw new MachineAuthorizationDeniedException();
        if (!machinePolicies.TryGetValue(organization, out var item)) throw new InvalidDataException("Politique machine absente.");
        var policy = UpdateMachinePolicyContract.Verify(item.Envelope, catalogKey, organization, now);
        if (policy.Clients.Count(c => c.ClientId == clientId && c.CertificateSha256 == certificateSha256) != 1)
            throw new MachineAuthorizationDeniedException();
        return (Current(organization, now).Item1, policy);
    }

    private UpdatePackage PublishedPackage(string organization, UpdateCatalog catalog, string version)
    {
        if (signerSha256 is null) throw new InvalidDataException("Pin Authenticode absent.");
        var package = catalog.Packages.SingleOrDefault(p => p.Version == version && !p.Revoked)
            ?? throw new InvalidDataException("Paquet absent ou révoqué.");
        if (!packages.Contains(PackageIdentity(organization, catalog.Revision, version)) ||
            !events.Any(e => e.Operation == "approval" && e.Organization == organization && e.CatalogRevision == catalog.Revision &&
                e.Version == version && e.PackageSha256 == package.Sha256 && e.SignerSha256 == signerSha256) ||
            !events.Any(e => e.Operation == "publication" && e.Organization == organization && e.CatalogRevision == catalog.Revision &&
                e.Version == version && e.PackageSha256 == package.Sha256 && e.SignerSha256 == signerSha256))
            throw new InvalidDataException("Publication absente.");
        return package;
    }

    private FileStream OpenVerifiedPackage(UpdatePackage package)
    {
        CheckDirectory(); string path = PackagePath(package.Sha256); CheckFileIfPresent(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            UpdateAuthority.VerifyPackage(file, package, packageKey); file.Position = 0;
            verifyAuthenticode(path, file, signerSha256!); file.Position = 0;
            UpdateAuthority.VerifyPackage(file, package, packageKey); file.Position = 0;
            return file;
        }
        catch { file.Dispose(); throw; }
    }
    public bool RecordAuthorizedResult(UpdateMachineJournal journal, string organization, string clientId, string certificateSha256, byte[] bytes, string key, DateTimeOffset now)
    {
        lock (sync) {
            if (!MachineAuthorized(organization, clientId, certificateSha256, now)) throw new MachineAuthorizationDeniedException();
            return journal.RecordResult(organization, clientId, certificateSha256, bytes, key, now);
        }
    }

#endif
    public bool StorePackage(Principal actor, Guid key, string version, Stream source, DateTimeOffset now, long? expectedRevision = null, string? reasonHash = null)
    {
        lock (sync)
        {
            CheckActor(actor, key);
            reasonHash = CheckReasonHash(reasonHash);
            if (operations.TryGetValue(key, out var existing))
            {
                if (existing.Operation != "package" || existing.Version != version || existing.Actor != actor.Name || existing.Organization != actor.Organization || existing.CatalogRevision is not long priorRevision ||
                    (expectedRevision is not null && expectedRevision != priorRevision) || existing.ReasonHash != reasonHash)
                    throw new InvalidDataException("Conflit d'idempotence.");
                var priorCatalog = events.Where(e => e.Operation == "catalog" && e.Organization == actor.Organization)
                    .Select(e => UpdateAuthority.Verify(e.Catalog!, catalogKey, actor.Organization, 1, e.At))
                    .Single(c => c.Revision == priorRevision);
                var priorPackage = priorCatalog.Packages.Single(p => p.Version == version && !p.Revoked);
                UpdateAuthority.VerifyPackage(source, priorPackage, packageKey);
                VerifyStoredPackage(priorPackage);
                return false;
            }
            var (catalog, _) = Current(actor.Organization, now);
            if (expectedRevision is not null && expectedRevision != catalog.Revision) throw new InvalidDataException("Révision de catalogue périmée.");
            var package = catalog.Packages.SingleOrDefault(p => p.Version == version && !p.Revoked) ?? throw new InvalidDataException("Paquet absent ou révoqué.");
            var fingerprint = Fingerprint("package", new { version, catalogRevision = catalog.Revision, package.Sha256 }, reasonHash);
            if (Replay(actor, key, "package", fingerprint)) return false;
            CheckDirectory();
            string temp = Path.Combine(directory, ".package-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.WriteThrough))
                {
                    byte[] buffer = new byte[65536]; long total = 0; int count;
                    while ((count = source.Read(buffer, 0, buffer.Length)) != 0)
                    {
                        total += count;
                        if (total > package.Size) throw new InvalidDataException("Paquet trop volumineux.");
                        file.Write(buffer, 0, count);
                    }
                    file.Flush(true); file.Position = 0;
                    UpdateAuthority.VerifyPackage(file, package, packageKey);
                }
                CheckFileIfPresent(temp); CheckDirectory();
                string final = PackagePath(package.Sha256);
                CheckFileIfPresent(final);
                if (File.Exists(final)) VerifyStoredPackage(package);
                else File.Move(temp, final);
                Commit(new(now, actor.Name, actor.Organization, "package", key, fingerprint, null, version, catalog.Revision, null, reasonHash));
                return true;
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
    }

#if !COMMERCIAL_UPDATE_MINIMAL
    public bool StoreRollout(Principal actor, Guid key, UpdateRollout rollout, DateTimeOffset now, long? expectedRevision = null, string? reasonHash = null)
        => StoreRolloutCore(actor, key, rollout, now, expectedRevision, reasonHash, null);

    internal bool StoreAuthorizedGroupRollout(Principal actor, Guid key, string version, string groupId, long groupRevision,
        DateTimeOffset notBefore, int batchSize, int intervalMinutes, LabState state, TimeProvider clock, long catalogRevision, string? reasonHash, UpdateMachineJournal? journal = null)
    {
        if (groupRollback) throw new PublicationPolicyUnavailableException();
        return state.UpdateEnrollments.WithApproved(actor.Organization, enrollments => {
            lock (sync) {
                CheckActor(actor, key);
                if (!groupPolicies.TryGetValue(actor.Organization, out var groups) || groups.Policy.Revision != groupRevision ||
                    !machinePolicies.TryGetValue(actor.Organization, out var machine)) throw new PublicationPolicyUnavailableException();
                var clients = UpdateGroupPolicyContract.Resolve(groups.Envelope, machine.Envelope, catalogKey, actor.Organization,
                    groupRevision, groupId, enrollments, clock.GetUtcNow());
                var rollout = new UpdateRollout(actor.Organization, version, clients, notBefore, batchSize, intervalMinutes);
                return StoreAuthorizedRollout(actor, key, rollout, state, clock, catalogRevision, reasonHash, journal, new(groupId, groupRevision));
            }
        });
    }

    internal bool StoreAuthorizedRollout(Principal actor, Guid key, UpdateRollout rollout, LabState state, TimeProvider clock, long expectedRevision, string? reasonHash, UpdateMachineJournal? journal = null, UpdateGroupBinding? group = null)
    {
        if (actor is null || rollout is null || actor.Organization != rollout.Organization) throw new InvalidDataException("Organisation invalide.");
        return state.UpdateEnrollments.WithApproved(actor.Organization, enrollments =>
        {
            lock (sync)
            {
                CheckActor(actor, key);
                if (group is not null && closedGroupRollouts.Count != 0) {
                    if (journal is null) throw new PublicationPolicyUnavailableException();
                    var history = journal.Read(actor.Organization);
                    if (history.Any(e => e.Kind == "issued" && rollout.Clients.Contains(e.Binding.ClientId, StringComparer.Ordinal) &&
                        closedGroupRollouts.Any(id => operations[id].Organization == actor.Organization &&
                            operations[id].Rollout!.Clients.Contains(e.Binding.ClientId, StringComparer.Ordinal)) &&
                        !history.Any(r => r.Binding.DeploymentId == e.Binding.DeploymentId &&
                            (r.Kind == "closed" || r.Kind == "result" &&
                            UpdateMachineResultContract.Parse(Convert.FromBase64String(r.ResultBase64!), r.EventId!).State is "installed" or "rollback_succeeded" or "rollback_failed"))))
                        throw new InvalidDataException("Ordre antérieur sans résultat terminal.");
                }
                if (!machinePolicies.TryGetValue(actor.Organization, out var policy)) throw new PublicationPolicyUnavailableException();
                void CheckFresh()
                {
                    var time = clock.GetUtcNow();
                    UpdateMachinePolicy current;
                    try { current = UpdateMachinePolicyContract.Verify(policy.Envelope, catalogKey, actor.Organization, time); }
                    catch (InvalidDataException) { throw new PublicationPolicyUnavailableException(); }
                    UpdatePublicationPreflight.CheckTargets(rollout, enrollments, current, time);
                    if (group is not null) CheckGroup(new(time, actor.Name, actor.Organization, "rollout", key, "", null, null, expectedRevision, rollout, "", Group: group), enrollments, time);
                    var (catalog, _) = Current(actor.Organization, time);
                    if (catalog.Revision != expectedRevision || !catalog.Packages.Any(p => p.Version == rollout.Version && !p.Revoked))
                        throw new InvalidDataException("Catalogue périmé ou paquet révoqué.");
                }
                var activeAutomatic = events.LastOrDefault(e => e.Organization == actor.Organization && e.Operation == "automatic-policy")?.AutomaticPolicy;
                if (activeAutomatic is { Enabled: true } && activeAutomatic.CatalogRevision == expectedRevision && activeAutomatic.ExpiresAt > clock.GetUtcNow() &&
                    activeAutomatic.Clients.Intersect(rollout.Clients, StringComparer.Ordinal).Any())
                    throw new InvalidDataException("Cible couverte par la politique automatique.");
                if (events.Any(e => e.Organization == actor.Organization && e.Operation == "automatic-policy" &&
                    e.AutomaticPolicy is { Enabled: true } historical && historical.Clients.Intersect(rollout.Clients, StringComparer.Ordinal).Any()))
                {
                    if (journal is null) throw new PublicationPolicyUnavailableException();
                    var history = journal.Read(actor.Organization);
                    if (history.Any(e => e.Kind == "issued" && rollout.Clients.Contains(e.Binding.ClientId, StringComparer.Ordinal) &&
                        !history.Any(r => r.Kind == "result" && r.Binding.ClientId == e.Binding.ClientId && r.Binding.Version == e.Binding.Version ||
                            r.Kind == "closed" && r.Binding.DeploymentId == e.Binding.DeploymentId)))
                        throw new InvalidDataException("Ordre antérieur sans résultat : transition interdite.");
                }
                CheckFresh();
                return StoreRolloutCore(actor, key, rollout, clock.GetUtcNow(), expectedRevision, reasonHash, CheckFresh, group);
            }
        });
    }

    private bool StoreRolloutCore(Principal actor, Guid key, UpdateRollout rollout, DateTimeOffset now, long? expectedRevision, string? reasonHash, Action? beforeCommit, UpdateGroupBinding? group = null)
    {
        lock (sync)
        {
            CheckActor(actor, key);
            reasonHash = CheckReasonHash(reasonHash);
            if (operations.TryGetValue(key, out var existing))
            {
                if (existing.CatalogRevision is not long revision || (expectedRevision is not null && expectedRevision != revision) ||
                    !Replay(actor, key, "rollout", RolloutFingerprint(revision, rollout, group, reasonHash)))
                    throw new InvalidDataException("Conflit d'idempotence.");
                return false;
            }
            var (catalog, _) = Current(actor.Organization, now);
            if (expectedRevision is not null && expectedRevision != catalog.Revision) throw new InvalidDataException("Révision de catalogue périmée.");
            var fingerprint = RolloutFingerprint(catalog.Revision, rollout, group, reasonHash);
            if (Replay(actor, key, "rollout", fingerprint)) return false;
            ValidateRollout(actor.Organization, rollout, catalog);
            var package = catalog.Packages.Single(p => p.Version == rollout.Version);
            if (!packages.Contains(PackageIdentity(actor.Organization, catalog.Revision, package.Version))) throw new InvalidDataException("Paquet non stocké.");
            VerifyStoredPackage(package);
            Commit(new(now, actor.Name, actor.Organization, "rollout", key, fingerprint, null, null, catalog.Revision, rollout, reasonHash, Group: group), beforeCommit);
            return true;
        }
    }

#endif
    public UpdateStoreEvent[] Audit(string organization)
    {
        lock (sync) { CheckReady(); return events.Where(e => e.Organization == organization).Select(Clone).ToArray(); }
    }

    // Retourne uniquement l'enveloppe courante authentifiée et non expirée de l'organisation.
    public SignedUpdateCatalog ReadCurrentCatalog(string organization, DateTimeOffset now)
    {
        lock (sync) { CheckReady(); return Current(organization, now).Item2; }
    }

    public UpdatePackage PackageForRequest(string organization, long revision, string version)
    {
        lock (sync)
        {
            CheckReady();
            var match = events.Where(e => e.Operation == "catalog" && e.Organization == organization)
                .Select(e => UpdateAuthority.Verify(e.Catalog!, catalogKey, organization, 1, e.At))
                .SingleOrDefault(c => c.Revision == revision);
            return match?.Packages.SingleOrDefault(p => p.Version == version && !p.Revoked) ?? throw new InvalidDataException("Paquet absent ou révoqué.");
        }
    }

    public object Status(string organization, DateTimeOffset now, object? clientResults = null, object? inventory = null)
    {
        lock (sync)
        {
            CheckReady();
            clientResults ??= new { status = "unavailable" };
            inventory ??= new { status = "unavailable" };
            if (!catalogs.TryGetValue(organization, out var item)) return new { catalogRevision = (long?)null, packages = Array.Empty<object>(), rollouts = Array.Empty<object>(), clientResults, inventory };
            var catalog = item.Catalog;
            var available = catalog.Packages.Where(p => packages.Contains(PackageIdentity(organization, catalog.Revision, p.Version)))
                .Select(p => new { version = p.Version, sha256 = p.Sha256, status = p.Revoked ? "revoked" :
                    signerSha256 is not null && events.Any(e => e.Operation == "publication" && e.Organization == organization && e.CatalogRevision == catalog.Revision && e.Version == p.Version && e.PackageSha256 == p.Sha256 && e.SignerSha256 == signerSha256) ? "publication_recorded" : "quarantined",
                    authenticodeApproval = signerSha256 is not null && events.Any(e => e.Operation == "approval" && e.Organization == organization && e.CatalogRevision == catalog.Revision && e.Version == p.Version && e.SignerSha256 == signerSha256) ? "recorded_historical" : "unavailable",
                    publication = signerSha256 is not null && !p.Revoked && catalog.ExpiresAt > now && events.Any(e => e.Operation == "publication" && e.Organization == organization && e.CatalogRevision == catalog.Revision && e.Version == p.Version && e.PackageSha256 == p.Sha256 && e.SignerSha256 == signerSha256) ? "recorded_historical" : "unavailable" }).ToArray();
            var plans = events.Where(e => e.Organization == organization && e.Operation == "rollout")
                .Select(e => new { rolloutId = e.Key, version = e.Rollout!.Version, catalogRevision = e.CatalogRevision,
                    status = closedGroupRollouts.Contains(e.Key) ? "closed" : "planned", targetVerification = "unavailable", groupId = e.Group?.Id, groupRevision = e.Group?.Revision }).ToArray();
            var automaticPolicy = events.LastOrDefault(e => e.Organization == organization && e.Operation == "automatic-policy")?.AutomaticPolicy;
            return new { automaticPolicy, catalogRevision = (long?)catalog.Revision, catalogStatus = catalog.ExpiresAt > now ? "stored" : "expired", packages = available, rollouts = plans, clientResults, inventory };
        }
    }

    private void Commit(UpdateStoreEvent entry, Action? beforeCommit = null)
    {
        CheckReady(); CheckDirectory();
        if (events.Count >= MaxEvents) throw new InvalidDataException("Stockage saturé.");
        entry = Clone(entry);
        var next = events.Append(entry).ToArray();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new UpdateStoreState(1, next), Json);
        if (bytes.Length > MaxStateBytes) throw new InvalidDataException("État trop volumineux.");
        string temporary = Path.Combine(directory, ".update-state-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { file.Write(bytes); file.Flush(true); }
            CheckFileIfPresent(temporary);
            CheckDirectory(); CheckFileIfPresent(statePath);
            beforeCommit?.Invoke();
            File.Move(temporary, statePath, true);
            stateHash = SHA256.HashData(bytes); Apply(entry); events.Add(entry);
        }
        catch { poisoned = true; throw; }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private void Apply(UpdateStoreEvent e)
    {
        if (e is null || e.Actor is null || e.Organization is null || !UpdateIdentity.ValidActor(e.Actor) || !UpdateIdentity.ValidId(e.Organization) || e.Key == Guid.Empty ||
            e.Fingerprint is null || e.Fingerprint.Length != 64 || e.ReasonHash is null || e.ReasonHash != CheckReasonHash(e.ReasonHash) || operations.ContainsKey(e.Key)) throw new InvalidDataException("Audit incohérent.");
        if (e.Operation != "automatic-policy" && e.AutomaticPolicy is not null) throw new InvalidDataException("Audit incohérent.");
        if (e.Operation != "rollout" && e.Group is not null) throw new InvalidDataException("Audit incohérent.");
        if (e.Operation != "group-rollout.close" && e.ClosedRolloutId is not null) throw new InvalidDataException("Audit incohérent.");
        if (e.Operation is not ("approval" or "publication") && (e.SignerSha256 is not null || e.PackageSha256 is not null)) throw new InvalidDataException("Audit incohérent.");
#if !COMMERCIAL_UPDATE_MINIMAL
        if (e.Operation is not ("renewal-mandate" or "renewal-revoke") && e.RenewalMandate is not null ||
            e.Operation != "renewal-issue" && e.RenewalIssue is not null) throw new InvalidDataException("Audit de renouvellement incohérent.");
        if (e.Operation is "renewal-mandate" or "renewal-revoke" or "renewal-issue") ApplyRenewal(e);
#endif
#if !COMMERCIAL_UPDATE_MINIMAL
        else
#endif
        if (e.Operation == "catalog" && e.Catalog is not null && e.Version is null && e.CatalogRevision is null && e.Rollout is null)
        {
            if (e.Fingerprint != Fingerprint("catalog", e.Catalog, e.ReasonHash)) throw new InvalidDataException("Empreinte d'audit incorrecte.");
            var catalog = UpdateAuthority.Verify(e.Catalog, catalogKey, e.Organization, 1, e.At);
            if (catalogs.TryGetValue(e.Organization, out var old) && catalog.Revision <= old.Catalog.Revision) throw new InvalidDataException("Révision non croissante.");
            ValidateEvolution(catalog, true);
            catalogs[e.Organization] = (catalog, e.Catalog);
        }
#if !COMMERCIAL_UPDATE_MINIMAL
        else if (e.Operation == "machine-policy" && e.Catalog is not null && e.Version is null && e.CatalogRevision is null && e.Rollout is null)
        {
            if (e.Fingerprint != Fingerprint("machine-policy", e.Catalog, e.ReasonHash)) throw new InvalidDataException("Empreinte de politique incorrecte.");
            var policy = UpdateMachinePolicyContract.Verify(e.Catalog, catalogKey, e.Organization, e.At);
            if (machinePolicies.TryGetValue(e.Organization, out var old) && policy.Revision <= old.Policy.Revision) throw new InvalidDataException("Révision de politique non croissante.");
            machinePolicies[e.Organization] = (policy, e.Catalog);
            renewalIssued.Remove(e.Organization);
        }
        else if (e.Operation == "group-policy" && e.Catalog is not null && e.Version is null && e.CatalogRevision is null && e.Rollout is null)
        {
            if (e.Fingerprint != Fingerprint("group-policy", e.Catalog, e.ReasonHash)) throw new InvalidDataException("Empreinte de groupes incorrecte.");
            var policy = UpdateGroupPolicyContract.Verify(e.Catalog, catalogKey, e.Organization, 1, e.At);
            if (groupPolicies.TryGetValue(e.Organization, out var old) && policy.Revision <= old.Policy.Revision) throw new InvalidDataException("Révision de groupes non croissante.");
            groupPolicies[e.Organization] = (policy, e.Catalog);
        }
#endif
        else if (e.Operation == "package" && e.Catalog is null && e.Version is not null && e.CatalogRevision is long revision && e.Rollout is null)
        {
            var (catalog, _) = Current(e.Organization, e.At);
            if (catalog.Revision != revision) throw new InvalidDataException("Catalogue incohérent.");
            var package = catalog.Packages.SingleOrDefault(p => p.Version == e.Version && !p.Revoked) ?? throw new InvalidDataException("Paquet incohérent.");
            if (e.Fingerprint != Fingerprint("package", new { version = e.Version, catalogRevision = revision, package.Sha256 }, e.ReasonHash)) throw new InvalidDataException("Empreinte d'audit incorrecte.");
            VerifyStoredPackage(package);
            packages.Add(PackageIdentity(e.Organization, revision, e.Version));
        }
        else if (e.Operation == "approval" && e.Catalog is null && e.Version is not null && e.CatalogRevision is long approvalRevision && e.Rollout is null && ValidSigner(e.SignerSha256))
        {
            var (catalog, _) = Current(e.Organization, e.At);
            var package = catalog.Packages.SingleOrDefault(p => p.Version == e.Version && !p.Revoked) ?? throw new InvalidDataException("Paquet absent.");
            if (catalog.Revision != approvalRevision || e.PackageSha256 != package.Sha256 || !packages.Contains(PackageIdentity(e.Organization, approvalRevision, e.Version)) ||
                e.Fingerprint != Fingerprint("approval", new { version = e.Version, catalogRevision = approvalRevision, signerSha256 = e.SignerSha256, packageSha256 = e.PackageSha256 }, e.ReasonHash))
                throw new InvalidDataException("Approbation incohérente.");
            VerifyStoredPackage(package);
        }
        else if (e.Operation == "publication" && e.Catalog is null && e.Version is not null && e.CatalogRevision is long publicationRevision && e.Rollout is null && ValidSigner(e.SignerSha256))
        {
            var (catalog, _) = Current(e.Organization, e.At);
            var package = catalog.Packages.SingleOrDefault(p => p.Version == e.Version && !p.Revoked) ?? throw new InvalidDataException("Paquet absent.");
            if (catalog.Revision != publicationRevision || e.PackageSha256 != package.Sha256 ||
                !packages.Contains(PackageIdentity(e.Organization, publicationRevision, e.Version)) ||
                !operations.Values.Any(a => a.Operation == "approval" && a.Organization == e.Organization && a.CatalogRevision == publicationRevision &&
                    a.Version == e.Version && a.PackageSha256 == e.PackageSha256 && a.SignerSha256 == e.SignerSha256) ||
                e.Fingerprint != Fingerprint("publication", new { version = e.Version, catalogRevision = publicationRevision, signerSha256 = e.SignerSha256, packageSha256 = e.PackageSha256 }, e.ReasonHash))
                throw new InvalidDataException("Publication incohérente.");
            VerifyStoredPackage(package);
        }
#if !COMMERCIAL_UPDATE_MINIMAL
        else if (e.Operation == "automatic-policy" && e.Catalog is null && e.Version is null && e.CatalogRevision is null && e.Rollout is null && e.AutomaticPolicy is not null)
        {
            ValidateAutomaticPolicy(e.AutomaticPolicy, e.At);
            if (e.Fingerprint != Fingerprint("automatic-policy", e.AutomaticPolicy, e.ReasonHash)) throw new InvalidDataException("Politique automatique incohérente.");
            if (e.AutomaticPolicy.Enabled)
            {
                var (catalog, _) = Current(e.Organization, e.At);
                if (catalog.Revision != e.AutomaticPolicy.CatalogRevision || e.AutomaticPolicy.ExpiresAt > catalog.ExpiresAt)
                    throw new InvalidDataException("Catalogue automatique incohérent.");
                var package = catalog.Packages.SingleOrDefault(p => p.Version == e.AutomaticPolicy.Version && !p.Revoked) ?? throw new InvalidDataException("Paquet automatique absent.");
                if (!operations.Values.Any(x => x.Operation == "publication" && x.Organization == e.Organization && x.CatalogRevision == catalog.Revision && x.Version == package.Version && x.PackageSha256 == package.Sha256))
                    throw new InvalidDataException("Publication automatique absente.");
            }
        }
        else if (e.Operation == "group-rollout.close" && e.Catalog is null && e.Version is null && e.CatalogRevision is null && e.Rollout is null && e.ClosedRolloutId is Guid rolloutId)
        {
            if (rolloutId == Guid.Empty || !operations.TryGetValue(rolloutId, out var plan) || plan.Organization != e.Organization ||
                plan.Operation != "rollout" || plan.Group is null || !closedGroupRollouts.Add(rolloutId) ||
                e.Fingerprint != Fingerprint("group-rollout.close", new { rolloutId }, e.ReasonHash))
                throw new InvalidDataException("Clôture de groupe incohérente.");
        }
        else if (e.Operation == "rollout" && e.Catalog is null && e.Version is null && e.CatalogRevision is long planRevision && e.Rollout is not null)
        {
            var (catalog, _) = Current(e.Organization, e.At);
            if (catalog.Revision != planRevision || e.Fingerprint != RolloutFingerprint(planRevision, e.Rollout, e.Group, e.ReasonHash)) throw new InvalidDataException("Plan incohérent.");
            if (e.Group is not null) {
                if (!UpdateIdentity.ValidId(e.Group.Id ?? "") || e.Group.Revision < 1 || !groupPolicies.TryGetValue(e.Organization, out var groups) || groups.Policy.Revision != e.Group.Revision)
                    throw new InvalidDataException("Groupe du plan incohérent.");
                var policy = UpdateGroupPolicyContract.Verify(groups.Envelope, catalogKey, e.Organization, e.Group.Revision, e.At);
                var members = policy.Groups.SingleOrDefault(g => g.Id == e.Group.Id)?.Clients;
                if (members is null || !members.SequenceEqual(e.Rollout.Clients, StringComparer.Ordinal)) throw new InvalidDataException("Membres du plan incohérents.");
            }
            ValidateRollout(e.Organization, e.Rollout, catalog);
            if (!packages.Contains(PackageIdentity(e.Organization, planRevision, e.Rollout.Version))) throw new InvalidDataException("Paquet du plan absent.");
        }
#endif
        else throw new InvalidDataException("Opération d'audit inconnue.");
        operations.Add(e.Key, e);
    }

    // Une version déjà vue ne peut pas changer de contenu, de séquence ou revenir de révocation.
    private void ValidateEvolution(UpdateCatalog catalog, bool apply)
    {
        var previousMaximum = highestPackageSequence.GetValueOrDefault(catalog.Organization);
        foreach (var package in catalog.Packages) {
#if !COMMERCIAL_UPDATE_MINIMAL
            // RC2 LAB_ONLY release admission: 0.1.8 is immutable and only the final signed MSI is authorized.
            if (package.Version == "0.1.8" && package.Sha256 != "eed33c02339d84972d11c90dfd67b3dadc46a775f6c9bbac91a4ae2525ee6dbd")
                throw new InvalidDataException("MSI 0.1.8 non autorisé.");
#endif
            if (packageHistory.TryGetValue((catalog.Organization, package.Version), out var previous)) {
                if (package.Sequence != previous.Sequence || package.Sha256 != previous.Sha256 || package.Size != previous.Size ||
                    package.Signature != previous.Signature || (previous.Revoked && !package.Revoked))
                    throw new InvalidDataException("Version modifiée ou réactivation interdite.");
            } else if (package.Sequence <= previousMaximum) throw new InvalidDataException("Séquence de version non croissante.");
        }
        if (!apply) return;
        foreach (var package in catalog.Packages) {
            packageHistory[(catalog.Organization, package.Version)] = package;
            highestPackageSequence[catalog.Organization] = Math.Max(highestPackageSequence.GetValueOrDefault(catalog.Organization), package.Sequence);
        }
    }

    private static void ValidateRollout(string organization, UpdateRollout rollout, UpdateCatalog catalog)
    {
        if (rollout is null || rollout.Organization != organization || rollout.Clients is null || rollout.Clients.Length == 0 ||
            rollout.NotBefore >= catalog.ExpiresAt || !UpdateAuthority.IsEligible(rollout, catalog, rollout.Clients[0], 0, rollout.NotBefore))
            throw new InvalidDataException("Plan ciblé invalide.");
    }
    private (UpdateCatalog, SignedUpdateCatalog) Current(string organization, DateTimeOffset now)
    {
        if (!catalogs.TryGetValue(organization, out var item)) throw new InvalidDataException("Catalogue absent.");
        return (UpdateAuthority.Verify(item.Envelope, catalogKey, organization, item.Catalog.Revision, now), item.Envelope);
    }
    private bool Replay(Principal actor, Guid key, string action, string fingerprint)
    {
        if (!operations.TryGetValue(key, out var prior)) return false;
        if (prior.Actor != actor.Name || prior.Organization != actor.Organization || prior.Operation != action || prior.Fingerprint != fingerprint)
            throw new InvalidDataException("Conflit d'idempotence.");
        return true;
    }
    private void CheckActor(Principal actor, Guid key)
    {
        CheckReady();
        if (actor is null || actor.Role != "admin" || !UpdateIdentity.ValidActor(actor.Name ?? "") || !UpdateIdentity.ValidId(actor.Organization ?? "") || key == Guid.Empty)
            throw new InvalidDataException("Autorisation locale invalide.");
    }
    private static string CheckReasonHash(string? value)
    {
        value ??= new string('0', 64); // Offline callers without an HTTP reason.
        if (value.Length != 64 || !value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F')) throw new InvalidDataException("Empreinte du motif invalide.");
        return value;
    }
    internal static bool ValidSigner(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static string Fingerprint<T>(string action, T data, string reasonHash) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { action, data, reasonHash }, Json)));
    private static string RolloutFingerprint(long revision, UpdateRollout rollout, UpdateGroupBinding? group, string reasonHash) => group is null
        ? Fingerprint("rollout", new { catalogRevision = revision, rollout }, reasonHash)
        : Fingerprint("rollout", new { catalogRevision = revision, rollout, group }, reasonHash);
    private static UpdateStoreEvent Clone(UpdateStoreEvent entry) => JsonSerializer.Deserialize<UpdateStoreEvent>(JsonSerializer.SerializeToUtf8Bytes(entry, Json), Json) ?? throw new InvalidDataException("Audit invalide.");
    private static string PackageIdentity(string org, long revision, string version) => $"{org}/{revision}/{version}";
    private string PackagePath(string hash) => Path.Combine(directory, "package-" + hash + ".bin");
    private void VerifyStoredPackage(UpdatePackage package)
    {
        CheckDirectory(); string path = PackagePath(package.Sha256); CheckFileIfPresent(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        UpdateAuthority.VerifyPackage(file, package, packageKey);
    }
    private void CheckDirectory()
    {
        for (var item = new DirectoryInfo(directory); item is not null; item = item.Parent)
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Chemin de stockage absent ou redirigé.");
        directoryGuard?.Invoke(directory);
    }
    private void CheckFileIfPresent(string path)
    {
        var file = new FileInfo(path);
        if (file.Exists && (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier redirigé.");
        if (file.Exists) fileGuard?.Invoke(path);
    }
    private void CheckReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (poisoned) throw new InvalidDataException("Stockage à rouvrir après échec.");
        CheckDirectory(); CheckFileIfPresent(statePath);
        if (!File.Exists(statePath)) throw new InvalidDataException("État du stockage absent.");
        using var input = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), stateHash))
            throw new InvalidDataException("État du stockage modifié hors processus.");
    }
    internal static void NoDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject()) { if (!names.Add(property.Name)) throw new InvalidDataException("Champ dupliqué."); NoDuplicates(property.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array) foreach (var child in element.EnumerateArray()) NoDuplicates(child);
    }
    public void Dispose() { lock (sync) { if (!disposed) { disposed = true; storeLock.Dispose(); } } }
}
