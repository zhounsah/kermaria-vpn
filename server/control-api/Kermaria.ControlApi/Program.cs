using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

var settings = LabSettings.FromEnvironment();
await ControlApi.Build(args, settings).RunAsync();

public sealed record LabSettings(string AdminToken, string AuditorToken, string Organization, string AuditPath, int Port)
{
    public static LabSettings FromEnvironment() => new(
        Environment.GetEnvironmentVariable("KVPN_LAB_ADMIN_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_AUDITOR_TOKEN") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_ORGANIZATION") ?? "",
        Environment.GetEnvironmentVariable("KVPN_LAB_AUDIT_PATH") ?? "",
        int.TryParse(Environment.GetEnvironmentVariable("KVPN_LAB_PORT"), out var port) ? port : 5088);

    public void Validate()
    {
        if (AdminToken.Length < 32 || AuditorToken.Length < 32 || AdminToken == AuditorToken ||
            !ValidId(Organization) || string.IsNullOrWhiteSpace(AuditPath) || Port is < 0 or > 65535)
            throw new InvalidOperationException("LAB_ONLY : définissez deux jetons distincts de 32 caractères minimum, une organisation valide et le chemin d'audit.");
    }

    public static bool ValidId(string value) => value.Length is > 0 and <= 64 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

public sealed record Principal(string Name, string Role, string Organization);
public sealed record HubInput(string Id, string Name);
public sealed record Hub(string Id, string Name, string Organization, string State);
public sealed record AuditEvent(DateTimeOffset At, string Actor, string Organization, string Action, string Target, string Result, string CorrelationId,
    Guid? Key = null, string? Fingerprint = null, Hub? Hub = null);
public sealed record MutationRecord(string Actor, string Organization, string Fingerprint, Hub Result);

public sealed class LabState : IDisposable
{
    private readonly object sync = new();
    private readonly Dictionary<string, Hub> hubs = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, MutationRecord> mutations = new();
    private readonly FileStream journal;
    private bool poisoned;
    public LabState(string auditPath)
    {
        journal = new FileStream(auditPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            using var reader = new StreamReader(journal, Encoding.UTF8, true, leaveOpen: true);
            while (reader.ReadLine() is { } line)
            {
                var item = JsonSerializer.Deserialize<AuditEvent>(line) ?? throw new InvalidDataException("Journal invalide.");
                if (item.Action != "hub.create" || item.Result != "accepted") continue;
                if (item.Key is not { } key || item.Fingerprint is null || item.Hub is null ||
                    item.Hub.Organization != item.Organization || mutations.Count >= 10000 || hubs.Count >= 1024)
                    throw new InvalidDataException("Entrée de journal invalide.");
                hubs.Add(item.Organization + "/" + item.Hub.Id, item.Hub);
                mutations.Add(key, new(item.Actor, item.Organization, item.Fingerprint, item.Hub));
            }
            journal.Seek(0, SeekOrigin.End);
        }
        catch { journal.Dispose(); throw; }
    }
    public void Dispose() => journal.Dispose();

    public Hub[] Hubs(string organization)
    {
        lock (sync) return hubs.Values.Where(x => x.Organization == organization).ToArray();
    }

    public bool Audit(Principal? actor, string action, string target, string result, string correlationId)
    {
        lock (sync) return Append(new(DateTimeOffset.UtcNow, actor?.Name ?? "anonymous", actor?.Organization ?? "", action, target, result, correlationId));
    }

    private bool Append(AuditEvent entry)
    {
        try
        {
            if (poisoned) return false;
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry) + "\n");
            journal.Write(bytes);
            journal.Flush(flushToDisk: true);
            return true;
        }
        catch (IOException) { poisoned = true; return false; }
        catch (UnauthorizedAccessException) { poisoned = true; return false; }
    }

    public (int Status, Hub? Result) Create(Principal actor, Guid key, string reason, HubInput input, string correlationId)
    {
        lock (sync)
        {
            var requestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { input.Id, input.Name, reason }));
            var fingerprint = Convert.ToHexString(SHA256.HashData(requestBytes));
            if (mutations.TryGetValue(key, out var prior))
            {
                if (prior.Actor != actor.Name || prior.Organization != actor.Organization || prior.Fingerprint != fingerprint)
                {
                    Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "replay_conflict", correlationId));
                    return (409, null);
                }
                if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "idempotent_replay", correlationId)))
                    return (503, null);
                return (200, prior.Result);
            }
            var scopedId = actor.Organization + "/" + input.Id;
            if (hubs.ContainsKey(scopedId))
            {
                Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "conflict", correlationId));
                return (409, null);
            }
            if (hubs.Count >= 1024 || mutations.Count >= 10000)
            {
                Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "quota", correlationId));
                return (429, null);
            }
            var hub = new Hub(input.Id, input.Name, actor.Organization, "simulated");
            // The audit write happens before state mutation; an unavailable audit fails closed.
            if (!Append(new(DateTimeOffset.UtcNow, actor.Name, actor.Organization, "hub.create", input.Id, "accepted", correlationId, key, fingerprint, hub)))
                return (503, null);
            hubs.Add(scopedId, hub);
            mutations.Add(key, new(actor.Name, actor.Organization, fingerprint, hub));
            return (201, hub);
        }
    }

    public string[] ReadAudit(string organization)
    {
        lock (sync)
        {
            journal.Seek(0, SeekOrigin.Begin);
            using var reader = new StreamReader(journal, Encoding.UTF8, true, leaveOpen: true);
            var lines = new Queue<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Enqueue(line);
                if (lines.Count > 500) lines.Dequeue();
            }
            journal.Seek(0, SeekOrigin.End);
            return lines.Where(line =>
            {
                try { return JsonSerializer.Deserialize<AuditEvent>(line)?.Organization == organization; }
                catch (JsonException) { return false; }
            }).ToArray();
        }
    }
}

public static class ControlApi
{
    private static bool SameToken(string candidate, string expected)
    {
        var left = Encoding.UTF8.GetBytes(candidate);
        var right = Encoding.UTF8.GetBytes(expected);
        return left.Length == right.Length && CryptographicOperations.FixedTimeEquals(left, right);
    }

    public static WebApplication Build(string[] args, LabSettings settings)
    {
        settings.Validate();
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, settings.Port);
            options.Limits.MaxRequestBodySize = 8192;
        });
        builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow);
        var app = builder.Build();
        var state = new LabState(settings.AuditPath);
        app.Lifetime.ApplicationStopped.Register(state.Dispose);
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            var auth = context.Request.Headers.Authorization.ToString();
            var candidate = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..] : "";
            Principal? principal = SameToken(candidate, settings.AdminToken) ? new("lab-admin", "admin", settings.Organization) :
                SameToken(candidate, settings.AuditorToken) ? new("lab-auditor", "auditor", settings.Organization) : null;
            var correlation = Guid.NewGuid().ToString("N");
            context.Items["correlation"] = correlation;
            if (principal is null)
            {
                state.Audit(null, "access", context.Request.Path, "unauthorized", correlation);
                context.Response.StatusCode = 401;
                return;
            }
            context.Items["principal"] = principal;
            await next(context);
            state.Audit(principal, "api.request", context.Request.Path, context.Response.StatusCode.ToString(), correlation);
        });

        app.MapGet("/api/v1/health", () => Results.Ok(new { mode = "LAB_ONLY", engineState = "unavailable", apiState = "available" }));
        app.MapGet("/api/v1/cluster", () => Results.Ok(new { mode = "LAB_ONLY", state = "unknown", nodes = Array.Empty<object>() }));
        app.MapGet("/api/v1/sessions", () => Results.Ok(new { mode = "LAB_ONLY", engineState = "unavailable", sessions = Array.Empty<object>() }));
        app.MapGet("/api/v1/hubs", (HttpContext c) =>
        {
            var p = (Principal)c.Items["principal"]!;
            return Results.Ok(new { mode = "LAB_ONLY", organization = p.Organization, hubs = state.Hubs(p.Organization) });
        });
        app.MapGet("/api/v1/hubs/{id}", (HttpContext c, string id) =>
        {
            var p = (Principal)c.Items["principal"]!;
            var hub = state.Hubs(p.Organization).FirstOrDefault(h => h.Id == id);
            return hub is null ? Results.NotFound() : Results.Ok(hub);
        });
        app.MapGet("/api/v1/audit", (HttpContext c) =>
        {
            var p = (Principal)c.Items["principal"]!;
            try { return Results.Ok(new { mode = "LAB_ONLY", entries = state.ReadAudit(p.Organization) }); }
            catch (IOException) { return Results.StatusCode(503); }
            catch (UnauthorizedAccessException) { return Results.StatusCode(503); }
        });
        app.MapPost("/api/v1/hubs", (Func<HttpContext, Task<IResult>>)(c => CreateHub(c, state)));
        return app;
    }

    private static async Task<IResult> CreateHub(HttpContext c, LabState state)
    {
        var p = (Principal)c.Items["principal"]!;
        var correlation = (string)c.Items["correlation"]!;
        if (p.Role != "admin")
        {
            state.Audit(p, "hub.create", "", "forbidden", correlation);
            return Results.StatusCode(403);
        }
        if (!c.Request.HasJsonContentType())
        {
            state.Audit(p, "hub.create", "", "invalid_content_type", correlation);
            return Results.StatusCode(415);
        }
        HubInput? input;
        try
        {
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
            };
            input = await JsonSerializer.DeserializeAsync<HubInput>(c.Request.Body, options, c.RequestAborted);
        }
        catch (JsonException)
        {
            state.Audit(p, "hub.create", "", "invalid_json", correlation);
            return Results.BadRequest(new { code = "INVALID_REQUEST" });
        }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (input is null || !Guid.TryParse(c.Request.Headers["Idempotency-Key"], out var key) || key == Guid.Empty ||
            reason.Length is < 3 or > 200 || !LabSettings.ValidId(input.Id ?? "") ||
            string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 128)
        {
            state.Audit(p, "hub.create", "", "invalid_request", correlation);
            return Results.BadRequest(new { code = "INVALID_REQUEST" });
        }
        var (status, hub) = state.Create(p, key, reason, input, correlation);
        return status switch
        {
            200 => Results.Ok(hub),
            201 => Results.Created("/api/v1/hubs/" + Uri.EscapeDataString(hub!.Id), hub),
            _ => Results.StatusCode(status)
        };
    }
}
