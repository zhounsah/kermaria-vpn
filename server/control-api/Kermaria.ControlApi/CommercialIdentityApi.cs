using System.Globalization;
using Kermaria.Configuration;

public static class CommercialIdentityApi
{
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
            string reason = context.Request.Headers["X-Change-Reason"].ToString();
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
