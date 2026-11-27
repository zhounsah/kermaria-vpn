using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;

internal static class CommercialRadiusApi
{
    private const string Route = "/api/v1/hubs/{organization}/{hub}/radius";
    private static readonly SemaphoreSlim Probes = new(4, 4);
    private sealed record RadiusChange(RadiusHubProvider? Settings);

    private static bool HasHub(ConfigurationStore store, string organization, string hub) =>
        ProductConfiguration.Id(organization) && ProductConfiguration.Id(hub) &&
        store.Read().Hubs.Any(item => item.OrganizationId == organization && item.Id == hub);

    private static object View(string organization, string hub, HubRadiusConfiguration? saved) => new
    {
        organizationId = organization, hubId = hub, revision = (saved?.Revision ?? 0).ToString(CultureInfo.InvariantCulture),
        settings = saved?.Settings
    };

    private static bool Known(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or
        System.Security.SecurityException or CryptographicException or JsonException or ArgumentException or InvalidOperationException or
        PlatformNotSupportedException or OverflowException;

    internal static string Runtime(ConfigurationStore store, string root)
    {
        if (!OperatingSystem.IsWindows() || store.RequiresAuthority()) return "unavailable";
        try
        {
            var providers = new RadiusHubSettingsStore(root);
            return store.Read().Hubs.Any(hub => providers.Read(hub.OrganizationId, hub.Id)?.Settings is not null)
                ? "configured" : "unconfigured";
        }
        catch (Exception error) when (Known(error)) { return "unavailable"; }
    }

    internal static void Map(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        var providers = new RadiusHubSettingsStore(root);
        app.MapGet(Route, (string organization, string hub) =>
        {
            if (!HasHub(store, organization, hub)) return Results.NotFound();
            try { return Results.Ok(View(organization, hub, providers.Read(organization, hub))); }
            catch (Exception error) when (Known(error)) { return Results.Conflict(new { error = "radius_configuration_unavailable" }); }
        });

        app.MapGet(Route + "/client-certificates", (string organization, string hub) =>
        {
            if (!HasHub(store, organization, hub)) return Results.NotFound();
            if (!OperatingSystem.IsWindows()) return Results.StatusCode(503);
            try
            {
                using var certificates = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                certificates.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                var installed = certificates.Certificates;
                try
                {
                    var suitable = installed.Cast<X509Certificate2>().Where(CommercialRadSecClient.ValidClientIdentity)
                        .Take(257).Select(cert => new
                        {
                            id = cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(),
                            subject = cert.Subject, expiresAt = cert.NotAfter.ToUniversalTime()
                        }).ToArray();
                    if (suitable.Length > 256) throw new InvalidDataException("RADIUS certificate inventory exceeds bounds");
                    return Results.Ok(new { certificates = suitable });
                }
                finally { foreach (var certificate in installed) certificate.Dispose(); }
            }
            catch (Exception error) when (Known(error)) { return Results.StatusCode(503); }
        });

        app.MapPut(Route, async (string organization, string hub, HttpContext context) =>
        {
            if (!HasHub(store, organization, hub)) return Results.NotFound();
            if (!ExpectedRevision(context, out ulong expected)) return Results.BadRequest(new { error = "expected_revision_required" });
            try
            {
                byte[] body = await CommercialDirectoryAuthenticationApi.ReadBody(context, RadiusHubSettingsStore.MaximumBytes);
                // Null explicitly clears the provider. The property itself must be supplied.
                var change = JsonSerializer.Deserialize<RadiusChange>(body, CommercialCheckpointClient.Json);
                if (change is null || change.Settings is { Valid: false }) return Results.BadRequest(new { error = "radius_configuration_invalid" });
                string reason = CommercialAuditReason.Read(context);
                if (change.Settings is { } settings)
                {
                    using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateId);
                    if (!CommercialRadSecClient.ValidClientIdentity(identity))
                        return Results.BadRequest(new { error = "radius_client_certificate_invalid" });
                }
                var next = providers.Commit(store, organization, hub, expected, change.Settings, actor(), reason);
                return Results.Ok(View(organization, hub, next));
            }
            catch (JsonException) { return Results.BadRequest(new { error = "radius_configuration_invalid" }); }
            catch (Exception error) when (Known(error))
            { return Results.Conflict(new { error = "radius_configuration_unavailable" }); }
        });

        app.MapPost(Route + "/verify-transport", async (string organization, string hub, HttpContext context) =>
        {
            if (!HasHub(store, organization, hub)) return Results.NotFound();
            if (!ExpectedRevision(context, out ulong expected)) return Results.BadRequest(new { error = "expected_revision_required" });
            if (!await Probes.WaitAsync(0, context.RequestAborted)) return Results.StatusCode(429);
            try
            {
                var current = providers.Read(organization, hub);
                if (current is null || current.Revision != expected || current.Settings is not { } settings || store.RequiresAuthority())
                    return Results.Conflict(new { error = "radius_configuration_changed" });
                using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateId);
                var client = new CommercialRadSecClient(new RadSecEndpoint(settings.Host, settings.Port, settings.NasIdentifier), identity);
                await client.VerifyTransportAsync(context.RequestAborted);
                if (providers.Read(organization, hub) != current || !HasHub(store, organization, hub) || store.RequiresAuthority())
                    return Results.Conflict(new { error = "radius_configuration_changed" });
                return Results.Ok(new { organizationId = organization, hubId = hub, verified = true,
                    revision = current.Revision.ToString(CultureInfo.InvariantCulture), protocol = "radius/1.1" });
            }
            catch (Exception error) when (Known(error) || error is SocketException or AuthenticationException or OperationCanceledException)
            { return Results.Json(new { error = "radius_transport_unavailable" }, statusCode: 503); }
            finally { Probes.Release(); }
        });
    }

    private static bool ExpectedRevision(HttpContext context, out ulong revision) =>
        ulong.TryParse(context.Request.Headers.IfMatch.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out revision);
}
