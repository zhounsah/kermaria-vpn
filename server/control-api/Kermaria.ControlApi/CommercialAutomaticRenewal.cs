using System.Text.Json;
using Kermaria.Configuration;

internal sealed record AutomaticRenewalSettings(string Schema, bool Enabled, string OrganizationId,
    string AuthorityId, string Owner, string Custodian, string TrustAnchorSha256,
    string CustodianServerCertificateSha256, uint RenewBeforeSeconds)
{
    internal bool Valid => Schema == "kermaria-automatic-renewal-v1" &&
        ProductConfiguration.Id(OrganizationId) && ProductConfiguration.Id(AuthorityId) &&
        ProductConfiguration.Id(Owner) && ProductConfiguration.Id(Custodian) &&
        CommercialCheckpointClient.Digest(TrustAnchorSha256) &&
        CommercialCheckpointClient.Digest(CustodianServerCertificateSha256) &&
        RenewBeforeSeconds is >= 600 and <= 259200;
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
        Target.TrustAnchorSha256 == Delegation.TrustAnchorSha256 && Applied == (ObservedAt is not null);
}

internal enum AutomaticRenewalWork
{
    Wait, Sign, Resume, Conflict, Expired
}

internal sealed class CommercialAutomaticRenewalService(string root, ConfigurationStore store, Func<string?> administrator,
    ILogger<CommercialAutomaticRenewalService> logger) : BackgroundService
{
    private volatile bool failed;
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
                    logger.LogWarning("Background VPN policy work could not proceed ({ErrorType}).", error.GetType().Name);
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
        if (settings is not { Enabled: true }) return;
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
        if (work == AutomaticRenewalWork.Expired)
            throw new InvalidDataException("Policy expired before automatic renewal could be signed");
        if (work == AutomaticRenewalWork.Wait) return;

        async Task BeforePublish(AutomaticRenewalTarget target, CancellationToken cancellation)
        {
            if (EngineProvisionApi.LoadAutomaticRenewalSettings(root) != settings || administrator() != settings.Owner)
                throw new InvalidDataException("Automatic renewal delegation changed");
            await EngineProvisionApi.RequireCurrentAutomaticCheckpoint(root, settings, target, cancellation);
            var next = new AutomaticRenewalIntent(settings, target, DateTimeOffset.UtcNow);
            EngineProvisionApi.SaveAutomaticRenewalIntent(root, next);
            intent = next;
        }

        if (work == AutomaticRenewalWork.Sign)
        {
            var signed = await CommercialPolicyAuthoringApi.TrySignAutomaticRenewal(root, store, settings, BeforePublish, stop);
            if (signed is null) return;
            if (intent?.Target != signed)
                throw new InvalidDataException("Signed automatic renewal did not match its durable intent");
        }

        var pending = intent ?? throw new InvalidDataException("Automatic renewal intent missing");
        if (EngineProvisionApi.LoadAutomaticRenewalSettings(root) != settings || administrator() != settings.Owner)
            return;
        if (await EngineProvisionApi.StageAutomaticRenewal(root, store, settings, pending.Target, stop))
            EngineProvisionApi.SaveAutomaticRenewalIntent(root, pending with { Applied = true, ObservedAt = DateTimeOffset.UtcNow });
    }
}

public static partial class CommercialPolicyAuthoringApi
{
    internal static async Task<string> VerifyAutomaticRenewalOwner(string root, string organization, string authority,
        string owner, string anchor, CancellationToken stop)
    {
        var observed = await CommercialSessionsApi.ReadLocalPolicy(root, organization, null, stop)
            ?? throw new InvalidDataException("Automatic renewal requires an observed engine policy");
        string authorityRoot = Path.Combine(root, "policy-authority");
        var state = await InspectAuthority(authorityRoot, authority, EngineProvisionApi.RunPolicyAuthority, stop);
        var files = ResolveEnginePolicySnapshot(state, organization, authority);
        var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
        if (files["trustAnchorSha256"] != anchor ||
            latest.GetProperty("revision").GetUInt64().ToString(System.Globalization.CultureInfo.InvariantCulture) != observed.PolicyRevision ||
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
        var indexed = EngineProvisionApi.ReadInstalledIndexedAuthority(root, settings.OrganizationId, settings.AuthorityId)
            ?? throw new InvalidDataException("Automatic renewal requires an installed indexed authority");
        if (indexed.TrustAnchorSha256 != settings.TrustAnchorSha256)
            throw new InvalidDataException("Automatic renewal trust anchor changed");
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
}

public static partial class EngineProvisionApi
{
    private const uint DefaultRenewalLeadSeconds = 24 * 60 * 60;
    private sealed record AutomaticRenewalChange(string OrganizationId, string AuthorityId, bool Enabled);
    static string AutomaticRenewalConfiguration(string root) => Path.Combine(root, "automatic-renewal.json");
    static string AutomaticRenewalState(string root) => Path.Combine(root, "automatic-renewal-state.json");

    internal static bool HasStandaloneRenewalAuthority(string root, ConfigurationStore store) =>
        !store.RequiresAuthority() && WindowsHaStorage.Settings(root) is null && WindowsHaStorage.Ownership(root, null) is null;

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
                    bool eligible = ProductConfiguration.Id(organization) && ProductConfiguration.Id(authority) &&
                        HasStandaloneRenewalAuthority(root, store) &&
                        ReadInstalledIndexedAuthority(root, organization, authority)?.StartupCustodian is not null &&
                        File.Exists(Path.Combine(root, "checkpoint-custodian-client.json"));
                    return Results.Ok(new { state = "not_configured", canConfigure = eligible });
                }
                if (!settings.Enabled)
                    return Results.Ok(new { state = "disabled", canConfigure = true, settings.OrganizationId, settings.AuthorityId });
                var intent = LoadAutomaticRenewalIntent(root);
                if (app.Services.GetService<CommercialAutomaticRenewalService>() is not { Failed: false } ||
                    (intent is { Applied: false } && intent.Delegation != settings))
                    return Results.Ok(new { state = "error", settings.OrganizationId, settings.AuthorityId });
                if (intent is null || intent.Delegation != settings)
                    return Results.Ok(new { state = "waiting", settings.OrganizationId, settings.AuthorityId });
                return Results.Ok(new { state = intent.Applied ? "observed" : "pending",
                    settings.OrganizationId, settings.AuthorityId, intent.Target.Revision, intent.PreparedAt, intent.ObservedAt });
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Ok(new { state = "unavailable" }); }
        });
        app.MapPut(route, (Delegate)(async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            try
            {
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                var input = await TransitionBody<AutomaticRenewalChange>(context);
                string who = actor(); _ = SessionBinding(context, who);
                string reason = CommercialAuditReason.Read(context);
                if (!ProductConfiguration.Id(input.OrganizationId) || !ProductConfiguration.Id(input.AuthorityId) ||
                    !store.Read().Organizations.Any(org => org.Id == input.OrganizationId))
                    return Results.BadRequest(new { error = "invalid_automatic_renewal_scope" });
                var previous = LoadAutomaticRenewalSettings(root);
                if (previous is not null && (previous.OrganizationId != input.OrganizationId ||
                    previous.AuthorityId != input.AuthorityId || previous.Owner != who))
                    throw new Refusal("automatic_renewal_scope_changed");
                if (!input.Enabled && previous is null) return Results.Ok(new { state = "not_configured" });

                AutomaticRenewalSettings next;
                if (input.Enabled)
                {
                    if (!HasStandaloneRenewalAuthority(root, store)) throw new Refusal("automatic_renewal_ha_unsupported");
                    var scope = ReadInstalledIndexedAuthority(root, input.OrganizationId, input.AuthorityId)
                        ?? throw new Refusal("automatic_renewal_requires_indexed_custody");
                    var custody = LoadConfiguredCheckpointCustodian(root, input.OrganizationId, input.AuthorityId, scope.Checkpoint)
                        ?? throw new Refusal("checkpoint_custodian_configuration_required");
                    RequireConfiguredStartupCustodian(scope.StartupCustodian, custody, custody.ServerCertificateSha256);
                    string custodian = await CommercialPolicyAuthoringApi.VerifyAutomaticRenewalOwner(root, input.OrganizationId,
                        input.AuthorityId, who, scope.TrustAnchorSha256, context.RequestAborted);
                    next = new("kermaria-automatic-renewal-v1", true, input.OrganizationId, input.AuthorityId,
                        who, custodian, scope.TrustAnchorSha256, custody.ServerCertificateSha256,
                        previous?.RenewBeforeSeconds ?? DefaultRenewalLeadSeconds);
                    if (LoadAutomaticRenewalIntent(root) is { Applied: false } pending && pending.Delegation != next)
                        throw new Refusal("automatic_renewal_pending_delegation_conflict");
                }
                else next = previous! with { Enabled = false };
                if (!next.Valid) throw new Refusal("invalid_automatic_renewal_delegation");
                if (next != previous)
                {
                    string operation = Guid.NewGuid().ToString("N");
                    Audit(root, operation, "automatic-renewal-delegation-prepared", who, reason);
                    SaveProtectedPolicyState(root, AutomaticRenewalConfiguration(root),
                        JsonSerializer.SerializeToUtf8Bytes(next, CommercialCheckpointClient.Json));
                    Audit(root, operation, input.Enabled ? "automatic-renewal-enabled" : "automatic-renewal-disabled", who, reason);
                }
                return Results.Ok(new { state = input.Enabled ? "waiting" : "disabled", input.OrganizationId, input.AuthorityId });
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Conflict(new { error = error is Refusal refusal ? refusal.Message : "automatic_renewal_configuration_refused" }); }
            finally { Gate.Release(); }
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
