using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static class CommercialIdentityApi
{
    static readonly JsonSerializerOptions LocalJson = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };
    const int MaxLocalRequest = 256 * 1024;

    public static void MapLocalHubAccounts(this WebApplication app, ConfigurationStore product, string root,
        Func<string> actor) => MapLocalHubAccounts(app, product, root, actor, null);

    internal static void MapLocalHubAccounts(this WebApplication app, ConfigurationStore product, string root,
        Func<string> actor, Func<string, string, LocalHubAccountChange, ulong, string, string, LocalHubAccountsView>? haCommit)
    {
        var directory = new LocalHubAccounts(root);
        const string route = "/api/v1/local-hub-accounts/{org}/{hub}";
        bool ScopeExists(string org, string hub) => product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub);
        app.MapGet(route, (string org, string hub) =>
            ScopeExists(org, hub) ? Results.Json(directory.Read(org, hub)) : Results.NotFound());

        app.MapGet(route + "/application", async (string org, string hub, HttpContext context) =>
        {
            if (!ScopeExists(org, hub)) return Results.NotFound();
            var observed = await CommercialSessionsApi.ObserveLocalPolicy(root, org, hub, context.RequestAborted);
            if (!ScopeExists(org, hub)) return Results.NotFound();
            var desired = directory.Read(org, hub);
            return Results.Json(DescribeLocalPolicy(desired, observed.Policy) with { ObservationState = observed.Status });
        });

        app.MapPut(route, async (string org, string hub, HttpContext context) =>
        {
            if (!ScopeExists(org, hub)) return Results.NotFound();
            if (!context.Request.HasJsonContentType()) return Results.StatusCode(415);
            if (context.Request.ContentLength is > MaxLocalRequest) return Results.StatusCode(413);
            string match = context.Request.Headers.IfMatch.ToString();
            if (match.Length >= 2 && match[0] == '"' && match[^1] == '"') match = match[1..^1];
            if (!ulong.TryParse(match, NumberStyles.None, CultureInfo.InvariantCulture, out var revision))
                return Results.BadRequest(new { error = "expected_revision_required" });
            string reason = CommercialAuditReason.Read(context);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var body = new MemoryStream();
            byte[] buffer = new byte[8192];
            try
            {
                int count;
                while ((count = await context.Request.Body.ReadAsync(buffer, timeout.Token)) != 0)
                {
                    if (body.Length + count > MaxLocalRequest) return Results.StatusCode(413);
                    body.Write(buffer, 0, count);
                }
                if (!body.TryGetBuffer(out var bytes)) throw new InvalidDataException("Local account request unavailable");
                using var json = JsonDocument.Parse(bytes.AsMemory());
                ConfigurationStore.Unique(json.RootElement);
                var input = json.Deserialize<LocalHubAccountChange>(LocalJson) ?? throw new InvalidDataException("Local account request required");
                string administrator = actor();
                if (haCommit is not null)
                {
                    var committed = haCommit(org, hub, input, revision, administrator, reason);
                    context.Response.Headers["X-Configuration-Durability"] = "leader-local";
                    return Results.Json(committed);
                }
                return Results.Json(directory.Commit(org, hub, input, revision, product, administrator, reason));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (body.TryGetBuffer(out var bytes)) CryptographicOperations.ZeroMemory(bytes.AsSpan());
            }
        });
    }

    // Compare the complete local access set. A signed grant left behind for a
    // disabled or deleted account must not make a new revision look applied.
    private sealed record LocalPolicyDifference(string SubjectId, string? Username, string Mode, string Change);
    private sealed record LocalPolicyApplication(string DesiredRevision, string State, string Reason,
        string? PolicyRevision, string? PolicySha256, LocalPolicyDifference[] Differences)
    {
        public string? ObservationState { get; init; }
    }

    private static LocalPolicyApplication DescribeLocalPolicy(LocalHubAccountsView desired, CommercialSessionsApi.EngineLocalPolicy? observed)
    {
        if (observed is null)
            return new(desired.Revision, "pending", "engine_policy_unavailable", null, null, []);
        var names = desired.Accounts.ToDictionary(account => account.SubjectId, account => account.Username, StringComparer.Ordinal);
        var expected = desired.Accounts.SelectMany(account =>
            account.Effective.Where(mode => mode.Allowed).Select(mode => (account.SubjectId, mode.Mode))).ToHashSet();
        var loaded = observed.Grants.SelectMany(grant =>
            grant.AllowedModes.Select(mode => (grant.SubjectId, Mode: mode))).ToHashSet();
        var differences = expected.Except(loaded).Select(entry => new LocalPolicyDifference(entry.SubjectId, names[entry.SubjectId], entry.Mode, "add"))
            .Concat(loaded.Except(expected).Select(entry => new LocalPolicyDifference(entry.SubjectId,
                names.GetValueOrDefault(entry.SubjectId), entry.Mode, "remove")))
            .OrderBy(entry => entry.SubjectId, StringComparer.Ordinal).ThenBy(entry => entry.Mode, StringComparer.Ordinal).ToArray();
        return new(desired.Revision, differences.Length == 0 ? "applied" : "pending",
            differences.Length == 0 ? "engine_rights_match" : "signed_rights_differ",
            observed.PolicyRevision, observed.PolicySha256, differences);
    }

    // The host must authenticate and authorize both GET and PUT before mapping these routes.
    public static void MapCommercialIdentityApi(this WebApplication app, ConfigurationStore store, HubIdentityDirectory identity, Func<string> actor)
    {
        app.MapGet("/api/v1/identities", (HttpContext context) =>
        {
            var current = identity.Read();
            context.Response.Headers.ETag = "\"" + current.Revision.ToString(CultureInfo.InvariantCulture) + "\"";
            return Results.Json(current);
        });
        app.MapPut("/api/v1/identities", async (HttpContext context) =>
        {
            if (!context.Request.HasJsonContentType()) return Results.StatusCode(415);
            if (context.Request.ContentLength is > HubIdentityDirectory.MaxBytes) return Results.StatusCode(413);
            string match = context.Request.Headers.IfMatch.ToString();
            if (match.Length >= 2 && match[0] == '"' && match[^1] == '"') match = match[1..^1];
            if (!ulong.TryParse(match, NumberStyles.None, CultureInfo.InvariantCulture, out var revision)) return Results.BadRequest(new { error = "expected_revision_required" });
            string reason = CommercialAuditReason.Read(context);
            if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(char.IsControl)) return Results.BadRequest(new { error = "change_reason_required" });
            using var memory = new MemoryStream();
            byte[] buffer = new byte[8192];
            int count;
            while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0)
            {
                if (memory.Length + count > HubIdentityDirectory.MaxBytes) return Results.StatusCode(413);
                memory.Write(buffer, 0, count);
            }
            var desired = HubIdentityDirectory.Parse(memory.ToArray());
            var saved = identity.Commit(desired, revision, actor(), reason, store);
            context.Response.Headers.ETag = "\"" + saved.Revision.ToString(CultureInfo.InvariantCulture) + "\"";
            return Results.Json(saved);
        });
    }
}
