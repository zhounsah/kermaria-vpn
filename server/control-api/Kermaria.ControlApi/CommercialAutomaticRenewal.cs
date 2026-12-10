using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

internal sealed record AutomaticRenewalSettings(string Schema, bool Enabled, string OrganizationId,
    string AuthorityId, string Owner, string Custodian, string TrustAnchorSha256,
    string? CustodianServerCertificateSha256, uint RenewBeforeSeconds, bool AllowServiceRestart = false,
    bool RecoverAfterExpiry = false)
{
    // Local-custody delegations serialized by earlier builds omitted the null pin.
    [JsonConstructor]
    public AutomaticRenewalSettings(string schema, bool enabled, string organizationId, string authorityId,
        string owner, string custodian, string trustAnchorSha256, uint renewBeforeSeconds,
        bool allowServiceRestart = false, bool recoverAfterExpiry = false,
        string? custodianServerCertificateSha256 = null)
        : this(schema, enabled, organizationId, authorityId, owner, custodian, trustAnchorSha256,
            custodianServerCertificateSha256, renewBeforeSeconds, allowServiceRestart, recoverAfterExpiry) { }

    internal bool LocalCustody => CustodianServerCertificateSha256 is null;
    internal bool Valid => Schema == "kermaria-automatic-renewal-v1" &&
        ProductConfiguration.Id(OrganizationId) && ProductConfiguration.Id(AuthorityId) &&
        ProductConfiguration.Id(Owner) && ProductConfiguration.Id(Custodian) &&
        CommercialCheckpointClient.Digest(TrustAnchorSha256) &&
        (LocalCustody ? AllowServiceRestart : !AllowServiceRestart && CommercialCheckpointClient.Digest(CustodianServerCertificateSha256)) &&
        RenewBeforeSeconds is >= 600 and <= 259200 && (!RecoverAfterExpiry || LocalCustody);
}

internal sealed record AutomaticRenewalTarget(ulong PreviousRevision, string PreviousPolicySha256, ulong Revision,
    string PolicySha256, string TrustAnchorSha256)
{
    internal bool Valid => PreviousRevision is > 0 and < ulong.MaxValue && Revision == PreviousRevision + 1 &&
        CommercialCheckpointClient.Digest(PreviousPolicySha256) && CommercialCheckpointClient.Digest(PolicySha256) &&
        CommercialCheckpointClient.Digest(TrustAnchorSha256);
}

internal sealed record AutomaticRenewalHead(ulong Revision, string PolicySha256, ulong ExpiresAt);
internal sealed record AutomaticRenewalIntent(AutomaticRenewalSettings Delegation, AutomaticRenewalTarget Target,
    DateTimeOffset PreparedAt, bool Applied = false, DateTimeOffset? ObservedAt = null)
{
    internal bool Valid => Delegation is { Valid: true, Enabled: true } && Target is { Valid: true } &&
        Target.TrustAnchorSha256 == Delegation.TrustAnchorSha256 && Applied == (ObservedAt is not null) &&
        (!Delegation.LocalCustody || Applied);
}

internal enum AutomaticRenewalWork
{
    Wait, Sign, Resume, Conflict, Expired
}

internal sealed class CommercialAutomaticRenewalService(string root, ConfigurationStore store, Func<string?> administrator,
    ILogger<CommercialAutomaticRenewalService> logger) : BackgroundService
{
    private volatile bool failed;
    private bool directoryRefreshFailed;
    private readonly SemaphoreSlim wake = new(0, 1);
    internal bool Failed => failed;
    internal void RequestRun()
    {
        try { wake.Release(); }
        catch (SemaphoreFullException) { }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        do
        {
            try { await RunCycle(stoppingToken); failed = false; }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception error)
            {
                // Audit the operation separately. Do not include its paths, certificate references or payloads in logs.
                if (!failed)
                {
                    // Report bounded method names, never exception messages, arguments or paths.
                    string[] frames = new System.Diagnostics.StackTrace(error, false).GetFrames()
                        .Select(frame => frame.GetMethod())
                        .Select(method => method?.Name == "MoveNext" ? method.DeclaringType?.Name : method?.Name)
                        .OfType<string>()
                        .Select(name => name.StartsWith('<') && name.IndexOf('>') is > 1 and var end
                            ? name[1..end] : name)
                        .Where(name => name.Length <= 80 && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'))
                        .Take(8).ToArray();
                    logger.LogWarning("Background VPN policy work could not proceed ({ErrorType}, {Stages}).",
                        error.GetType().Name, string.Join(" > ", frames));
                }
                failed = true;
            }
        }
        while (!stoppingToken.IsCancellationRequested && await WaitForWork(stoppingToken));
    }

    private async Task<bool> WaitForWork(CancellationToken stop)
    {
        try { await wake.WaitAsync(TimeSpan.FromMinutes(1), stop); return true; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return false; }
    }

    internal static AutomaticRenewalWork Decide(AutomaticRenewalHead head, AutomaticRenewalIntent? intent, ulong now, uint leadSeconds)
    {
        if (intent is { Applied: false })
        {
            if (head.Revision == intent.Target.Revision && head.PolicySha256 == intent.Target.PolicySha256)
                return AutomaticRenewalWork.Resume;
            if (head.Revision != intent.Target.PreviousRevision || head.PolicySha256 != intent.Target.PreviousPolicySha256)
                return AutomaticRenewalWork.Conflict;
        }
        if (head.ExpiresAt <= now) return AutomaticRenewalWork.Expired;
        if (head.ExpiresAt - now > leadSeconds)
            return AutomaticRenewalWork.Wait;
        return AutomaticRenewalWork.Sign;
    }

    private async Task RunCycle(CancellationToken stop)
    {
        if (await EngineProvisionApi.ResumeConfirmedRightsApplication(root, store, administrator(), stop)) return;
        if (await EngineProvisionApi.ResumePendingIndexedPolicyChange(root, store, administrator(), stop)) return;
        var settings = EngineProvisionApi.LoadAutomaticRenewalSettings(root);
        if (settings is not { Enabled: true }) { await RefreshDirectoryGroups(stop); return; }
        if (administrator() != settings.Owner || !EngineProvisionApi.HasStandaloneRenewalAuthority(root, store))
            throw new InvalidDataException("Automatic renewal delegation does not match the active management owner");

        using var worker = EngineProvisionApi.LockAutomaticRenewal(root);
        if (worker is null) return;
        var intent = EngineProvisionApi.LoadAutomaticRenewalIntent(root);
        if (intent is { Applied: false } && intent.Delegation != settings)
            throw new InvalidDataException("Pending automatic renewal belongs to a different delegation");
        var head = CommercialPolicyAuthoringApi.ReadAutomaticRenewalHead(root, settings);
        var work = Decide(head, intent, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()), settings.RenewBeforeSeconds);
        if (work == AutomaticRenewalWork.Conflict)
            throw new InvalidDataException("Published policy does not match the pending renewal");
        if (work == AutomaticRenewalWork.Expired && !settings.RecoverAfterExpiry)
            throw new InvalidDataException("The renewal delegation does not authorize recovery after expiry");
        if (work == AutomaticRenewalWork.Wait) { await RefreshDirectoryGroups(stop); return; }

        AutomaticRenewalTarget? queuedLocal = null;
        async Task BeforePublish(AutomaticRenewalTarget target, CommercialPolicyAuthoringApi.Approval approval, CancellationToken cancellation)
        {
            if (EngineProvisionApi.LoadAutomaticRenewalSettings(root) != settings || administrator() != settings.Owner)
                throw new InvalidDataException("Automatic renewal delegation changed");
            if (settings.LocalCustody)
            {
                if (!await EngineProvisionApi.QueueConfirmedRightsApplication(root, store, approval, target.Revision,
                    target.PreviousPolicySha256, target.TrustAnchorSha256, settings.Owner,
                    approval.Operation == "RECOVER_EXPIRED" ? "Time-only VPN recovery under local delegation" : "Time-only policy renewal under local delegation",
                    startWhenStopped: false, cancellation, settings))
                    throw new InvalidDataException("Automatic renewal requires managed local custody");
                queuedLocal = target;
                return;
            }
            await EngineProvisionApi.RequireCurrentAutomaticCheckpoint(root, settings, target, cancellation);
            var next = new AutomaticRenewalIntent(settings, target, DateTimeOffset.UtcNow);
            EngineProvisionApi.SaveAutomaticRenewalIntent(root, next);
            intent = next;
        }

        if (work is AutomaticRenewalWork.Sign or AutomaticRenewalWork.Expired)
        {
            var signed = await CommercialPolicyAuthoringApi.TrySignAutomaticRenewal(root, store, settings, BeforePublish, stop);
            if (signed is null) return;
            if (settings.LocalCustody)
            {
                if (queuedLocal != signed)
                    throw new InvalidDataException("Signed local renewal did not match its durable intent");
                await EngineProvisionApi.ResumeConfirmedRightsApplication(root, store, administrator(), stop);
                return;
            }
            if (intent?.Target != signed)
                throw new InvalidDataException("Signed automatic renewal did not match its durable intent");
        }

        var pending = intent ?? throw new InvalidDataException("Automatic renewal intent missing");
        if (EngineProvisionApi.LoadAutomaticRenewalSettings(root) != settings || administrator() != settings.Owner)
            return;
        if (await EngineProvisionApi.StageAutomaticRenewal(root, store, settings, pending.Target, stop))
            EngineProvisionApi.SaveAutomaticRenewalIntent(root, pending with { Applied = true, ObservedAt = DateTimeOffset.UtcNow });
    }

    private async Task RefreshDirectoryGroups(CancellationToken stop)
    {
        if (administrator() is not { } actor) return;
        try
        {
            if (await CommercialPolicyAuthoringApi.TrySynchronizeDirectoryGroup(root, store, actor, stop)) RequestRun();
            directoryRefreshFailed = false;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error) ||
            error is OperationCanceledException or HttpRequestException)
        {
            if (!directoryRefreshFailed) logger.LogWarning("Automatic AD group synchronization could not proceed ({ErrorType}).", error.GetType().Name);
            directoryRefreshFailed = true;
        }
    }
}

public static partial class CommercialPolicyAuthoringApi
{
    private static async Task<(string Revision, string PolicySha256)> ObserveRenewalPredecessor(string root,
        string organization, string? hub, bool allowExpired, CancellationToken stop)
    {
        if (await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop) is { } current)
            return (current.PolicyRevision, current.PolicySha256);
        if (allowExpired && await EngineProvisionApi.ObserveInstalledPolicyExpiry(root, organization, stop) is { } expired)
            return (expired.PolicyRevision, expired.PolicySha256);
        throw new InvalidDataException("Automatic renewal requires an observed engine policy");
    }

    internal static async Task<string> VerifyAutomaticRenewalOwner(string root, string organization, string authority,
        string owner, string anchor, CancellationToken stop, bool allowExpired = false)
    {
        var observed = await ObserveRenewalPredecessor(root, organization, null, allowExpired, stop);
        string authorityRoot = Path.Combine(root, "policy-authority");
        var state = await InspectAuthority(authorityRoot, authority, EngineProvisionApi.RunPolicyAuthority, stop);
        var files = ResolveEnginePolicySnapshot(state, organization, authority, allowExpired);
        var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
        if (files["trustAnchorSha256"] != anchor ||
            latest.GetProperty("revision").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture) != observed.Revision ||
            latest.GetProperty("policySha256").GetString() != observed.PolicySha256)
            throw new InvalidDataException("Automatic renewal requires the exact active publication");
        byte[] history = PublicFile(files["history"], 16 * 1024 * 1024);
        if (Hash(history) != latest.GetProperty("historySha256").GetString())
            throw new InvalidDataException("Automatic renewal authority history changed");
        var entries = ReadUniqueJson(history);
        var statement = ReadUniqueJson(JsonOctets(entries[entries.GetArrayLength() - 1].GetProperty("document"), 8 * 1024 * 1024));
        if (statement.GetProperty("owner").GetString() != owner)
            throw new InvalidDataException("Automatic renewal requires the policy owner");
        return statement.GetProperty("custodian").GetString() ?? throw new InvalidDataException("Policy custodian unavailable");
    }

    internal static AutomaticRenewalHead ReadAutomaticRenewalHead(string root, AutomaticRenewalSettings settings)
    {
        EngineProvisionApi.RequireAutomaticRenewalSource(root, settings);
        string authorityRoot = Path.Combine(root, "policy-authority");
        var catalog = Catalog(authorityRoot, settings.AuthorityId);
        if (catalog.OrganizationId != settings.OrganizationId)
            throw new InvalidDataException("Automatic renewal organization mismatch");
        string directory = AuthorityDirectory(authorityRoot, settings.AuthorityId);
        string publicationLock = Path.Combine(PublicationDirectory(directory), "issuer.lock");
        StorageSecurity.Verify(publicationLock, false);
        using var held = new FileStream(publicationLock, FileMode.Open, FileAccess.Read, FileShare.None);
        var publication = LatestPublication(directory, settings.OrganizationId, settings.AuthorityId)
            ?? throw new InvalidDataException("Automatic renewal requires an existing publication");
        var head = JsonSerializer.SerializeToElement(publication);
        string? digest = head.GetProperty("policySha256").GetString();
        ulong revision = head.GetProperty("revision").GetUInt64();
        if (!head.GetProperty("artifactIntegrityVerified").GetBoolean() || revision == 0 ||
            !CommercialCheckpointClient.Digest(digest))
            throw new InvalidDataException("Automatic renewal catalog head unavailable");
        return new(revision, digest!, head.GetProperty("expiresAt").GetUInt64());
    }

    internal static bool HasAutomaticRenewalIssuer(string root, string authority) =>
        File.Exists(AuthorityIssuerPath(AuthorityDirectory(Path.Combine(root, "policy-authority"), authority)));
}

public static partial class EngineProvisionApi
{
    private const uint DefaultRenewalLeadSeconds = 24 * 60 * 60;
    private sealed record AutomaticRenewalChange(string OrganizationId, string AuthorityId, bool Enabled,
        bool AcceptServiceRestart = false, bool RecoverAfterExpiry = false);
    static string AutomaticRenewalConfiguration(string root) => Path.Combine(root, "automatic-renewal.json");
    static string AutomaticRenewalState(string root) => Path.Combine(root, "automatic-renewal-state.json");

    internal static bool HasStandaloneRenewalAuthority(string root, ConfigurationStore store) =>
        !store.RequiresAuthority() && WindowsHaStorage.Settings(root) is null && WindowsHaStorage.Ownership(root, null) is null;

    private static (string TrustSha256, string? CustodianPin)? ReadAutomaticRenewalSource(string root, string organization, string authority)
    {
        if (InstalledCatalogAuthority(root, organization) != authority ||
            !CommercialPolicyAuthoringApi.HasAutomaticRenewalIssuer(root, authority)) return null;
        var indexed = ReadInstalledIndexedAuthority(root, organization, authority);
        if (indexed is not null)
        {
            if (indexed.StartupCustodian is null) return null;
            var custody = LoadConfiguredCheckpointCustodian(root, organization, authority, indexed.Checkpoint);
            if (custody is null) return null;
            RequireConfiguredStartupCustodian(indexed.StartupCustodian, custody, custody.ServerCertificateSha256);
            return (indexed.TrustAnchorSha256, custody.ServerCertificateSha256);
        }
        var owner = Owner(root);
        byte[] bytes = Read(EngineConfig(root), 65536, true);
        using var config = JsonDocument.Parse(bytes);
        string trust = config.RootElement.GetProperty("production_authority").GetProperty("trust_anchor_sha256").GetString() ?? "";
        return ReadInstalledLocalRightsSource(root, organization, authority, trust, owner) is null ? null : (trust, null);
    }

    internal static void RequireAutomaticRenewalSource(string root, AutomaticRenewalSettings settings)
    {
        var source = ReadAutomaticRenewalSource(root, settings.OrganizationId, settings.AuthorityId);
        if (source is null || source.Value.TrustSha256 != settings.TrustAnchorSha256 ||
            source.Value.CustodianPin != settings.CustodianServerCertificateSha256)
            throw new InvalidDataException("Automatic renewal custody or trust anchor changed");
    }

    internal static AutomaticRenewalSettings? LoadAutomaticRenewalSettings(string root)
    {
        string path = AutomaticRenewalConfiguration(root);
        if (!File.Exists(path)) return null;
        VerifyAutomaticRenewalMachineStorage(root, path);
        var settings = JsonSerializer.Deserialize<AutomaticRenewalSettings>(Read(path, 8192, true), CommercialCheckpointClient.Json);
        if (settings is not { Valid: true }) throw new InvalidDataException("Invalid automatic renewal delegation");
        return settings;
    }

    internal static AutomaticRenewalIntent? LoadAutomaticRenewalIntent(string root)
    {
        string path = AutomaticRenewalState(root);
        if (!File.Exists(path)) return null;
        VerifyAutomaticRenewalMachineStorage(root, path);
        var state = JsonSerializer.Deserialize<AutomaticRenewalIntent>(Read(path, 16384, true), CommercialCheckpointClient.Json);
        if (state is not { Valid: true }) throw new InvalidDataException("Invalid automatic renewal state");
        return state;
    }

    // Both the wizard and the renewal API call this with the engine policy gate held.
    private static async Task<AutomaticRenewalSettings?> ConfigureAutomaticRenewal(string root, ConfigurationStore store,
        AutomaticRenewalChange input, string actor, string reason, Action persisted, CancellationToken stop)
    {
        var previous = LoadAutomaticRenewalSettings(root);
        if (previous is not null && (previous.OrganizationId != input.OrganizationId ||
            previous.AuthorityId != input.AuthorityId || previous.Owner != actor))
            throw new Refusal("automatic_renewal_scope_changed");
        if (!input.Enabled && previous is null) return null;
        if (LoadRightsApplication(root) is { Pending: true, Renewal: not null })
            throw new Refusal("automatic_renewal_application_pending");

        AutomaticRenewalSettings next;
        if (input.Enabled)
        {
            if (!HasStandaloneRenewalAuthority(root, store)) throw new Refusal("automatic_renewal_ha_unsupported");
            var source = ReadAutomaticRenewalSource(root, input.OrganizationId, input.AuthorityId)
                ?? throw new Refusal("automatic_renewal_requires_managed_custody");
            if ((source.CustodianPin is null) != input.AcceptServiceRestart)
                throw new Refusal("automatic_renewal_restart_consent_mismatch");
            if (input.RecoverAfterExpiry && source.CustodianPin is not null)
                throw new Refusal("automatic_recovery_requires_local_custody");
            string custodian = await CommercialPolicyAuthoringApi.VerifyAutomaticRenewalOwner(root, input.OrganizationId,
                input.AuthorityId, actor, source.TrustSha256, stop, input.RecoverAfterExpiry);
            if (input.RecoverAfterExpiry)
            {
                var installed = ReadInstalledLocalRightsSource(root, input.OrganizationId, input.AuthorityId, source.TrustSha256, Owner(root))
                    ?? throw new Refusal("automatic_recovery_requires_local_custody");
                await RequireLocalRightsPredecessor(root, input.OrganizationId, input.AuthorityId, installed,
                    installed.Floor, installed.PolicySha256, stop, allowExpiredRecovery: true);
            }
            next = new("kermaria-automatic-renewal-v1", true, input.OrganizationId, input.AuthorityId,
                actor, custodian, source.TrustSha256, source.CustodianPin,
                previous?.RenewBeforeSeconds ?? DefaultRenewalLeadSeconds, AllowServiceRestart: input.AcceptServiceRestart,
                RecoverAfterExpiry: input.RecoverAfterExpiry);
            if (LoadAutomaticRenewalIntent(root) is { Applied: false } pending && pending.Delegation != next)
                throw new Refusal("automatic_renewal_pending_delegation_conflict");
        }
        else next = previous! with { Enabled = false };
        if (!next.Valid) throw new Refusal("invalid_automatic_renewal_delegation");
        if (next != previous)
        {
            string operation = Guid.NewGuid().ToString("N");
            Audit(root, operation, "automatic-renewal-delegation-prepared", actor, reason);
            SaveProtectedPolicyState(root, AutomaticRenewalConfiguration(root),
                JsonSerializer.SerializeToUtf8Bytes(next, CommercialCheckpointClient.Json));
            persisted();
            Audit(root, operation, input.Enabled ? "automatic-renewal-enabled" : "automatic-renewal-disabled", actor, reason);
        }
        return next;
    }

    internal static void MapAutomaticRenewalStatus(WebApplication app, string root, ConfigurationStore store, Func<string> actor)
    {
        const string route = "/api/v1/engine-setup/policy/automatic-renewal";
        app.MapGet(route, (HttpContext context) =>
        {
            try
            {
                var settings = LoadAutomaticRenewalSettings(root);
                if (settings is null)
                {
                    string organization = context.Request.Query["organizationId"].ToString();
                    string authority = context.Request.Query["authorityId"].ToString();
                    if (ProductConfiguration.Id(organization) && authority.Length == 0)
                        authority = InstalledCatalogAuthority(root, organization) ?? "";
                    bool scoped = ProductConfiguration.Id(organization) && ProductConfiguration.Id(authority) &&
                        InstalledCatalogAuthority(root, organization) == authority;
                    var source = scoped &&
                        HasStandaloneRenewalAuthority(root, store) ? ReadAutomaticRenewalSource(root, organization, authority) : null;
                    return Results.Ok(new { state = "not_configured", canConfigure = source is not null,
                        organizationId = organization, authorityId = source is null ? null : authority,
                        requiresServiceRestart = source is { CustodianPin: null },
                        canAuthorizeRecovery = source is { CustodianPin: null },
                        signingUnavailable = scoped && !CommercialPolicyAuthoringApi.HasAutomaticRenewalIssuer(root, authority) });
                }
                bool requiresServiceRestart = settings.LocalCustody;
                if (!settings.Enabled)
                    return Results.Ok(new { state = "disabled", canConfigure = true, requiresServiceRestart, settings.OrganizationId, settings.AuthorityId,
                        canAuthorizeRecovery = settings.LocalCustody });
                var intent = LoadAutomaticRenewalIntent(root);
                var localApplication = requiresServiceRestart ? LoadRightsApplication(root) : null;
                if (localApplication is { Pending: true, Renewal: not null })
                    return Results.Ok(new { state = localApplication.Renewal != settings ||
                        app.Services.GetService<CommercialAutomaticRenewalService>() is not { Failed: false } ? "error" : "pending",
                        canConfigure = false, requiresServiceRestart, settings.OrganizationId, settings.AuthorityId,
                        localApplication.Revision, settings.RecoverAfterExpiry });
                if (app.Services.GetService<CommercialAutomaticRenewalService>() is not { Failed: false } ||
                    (intent is { Applied: false } && intent.Delegation != settings) ||
                    localApplication is { Outcome: "not_published" } && localApplication.Renewal == settings)
                    return Results.Ok(new { state = "error", requiresServiceRestart, settings.OrganizationId, settings.AuthorityId,
                        settings.RecoverAfterExpiry, canAuthorizeRecovery = settings.LocalCustody && !settings.RecoverAfterExpiry });
                if (intent is null || intent.Delegation != settings)
                    return Results.Ok(new { state = "waiting", requiresServiceRestart, settings.OrganizationId, settings.AuthorityId,
                        settings.RecoverAfterExpiry, canAuthorizeRecovery = settings.LocalCustody && !settings.RecoverAfterExpiry });
                return Results.Ok(new { state = intent.Applied ? "observed" : "pending",
                    requiresServiceRestart, settings.OrganizationId, settings.AuthorityId, intent.Target.Revision, intent.PreparedAt, intent.ObservedAt,
                    settings.RecoverAfterExpiry, canAuthorizeRecovery = intent.Applied && settings.LocalCustody && !settings.RecoverAfterExpiry });
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Ok(new { state = "unavailable" }); }
        });
        app.MapPut(route, (Delegate)(async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            bool changed = false;
            try
            {
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                var input = await TransitionBody<AutomaticRenewalChange>(context);
                string who = actor(); _ = SessionBinding(context, who);
                string reason = CommercialAuditReason.Read(context);
                if (!ProductConfiguration.Id(input.OrganizationId) || !ProductConfiguration.Id(input.AuthorityId) ||
                    !store.Read().Organizations.Any(org => org.Id == input.OrganizationId))
                    return Results.BadRequest(new { error = "invalid_automatic_renewal_scope" });
                var next = await ConfigureAutomaticRenewal(root, store, input, who, reason, () => changed = true, context.RequestAborted);
                if (next is null) return Results.Ok(new { state = "not_configured" });
                return Results.Ok(new { state = input.Enabled ? "waiting" : "disabled", requiresServiceRestart = next.LocalCustody,
                    input.OrganizationId, input.AuthorityId });
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Conflict(new { error = error is Refusal refusal ? refusal.Message : "automatic_renewal_configuration_refused" }); }
            finally
            {
                Gate.Release();
                if (changed) app.Services.GetService<CommercialAutomaticRenewalService>()?.RequestRun();
            }
        }));
    }

    internal static void SaveAutomaticRenewalIntent(string root, AutomaticRenewalIntent intent)
    {
        if (!OperatingSystem.IsWindows() || !intent.Valid) throw new InvalidDataException("Invalid automatic renewal state");
        SaveProtectedPolicyState(root, AutomaticRenewalState(root), JsonSerializer.SerializeToUtf8Bytes(intent, CommercialCheckpointClient.Json));
    }

    static void SaveProtectedPolicyState(string root, string path, byte[] bytes)
    {
        string temporary = Path.Combine(root, ".policy-state-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            Write(temporary, bytes);
            VerifyAutomaticRenewalMachineStorage(root, temporary);
            if (!MoveIndexedFile(temporary, path, MoveReplaceExisting | MoveWriteThrough))
                throw new IOException("Policy state was not persisted");
            VerifyAutomaticRenewalMachineStorage(root, path);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    internal static IDisposable? LockAutomaticRenewal(string root)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string path = Path.Combine(root, "automatic-renewal.lock");
        if (!File.Exists(path))
        {
            try { Write(path, [0]); }
            catch (IOException) when (File.Exists(path)) { }
        }
        StorageSecurity.Verify(path, true);
        try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None); }
        catch (IOException error) when ((error.HResult & 0xffff) == 32) { return null; }
    }
}
