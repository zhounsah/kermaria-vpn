using System.Globalization;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

internal static class CommercialRadiusApi
{
    private const string Route = "/api/v1/hubs/{organization}/{hub}/radius";
    private const int MaximumBytes = 8192;
    private static readonly SemaphoreSlim Probes = new(4, 4);
    private static readonly JsonSerializerOptions Json = new(CommercialCheckpointClient.Json)
    { DefaultIgnoreCondition = JsonIgnoreCondition.Never };

    private sealed record RadiusSettings(string Host, int Port, string NasIdentifier, string ClientCertificateId);
    private sealed record RadiusChange(RadiusSettings? Settings);
    private sealed record StoredRadius(string Organization, string Hub, ulong Revision, RadiusSettings? Settings,
        string Actor, string Reason, DateTimeOffset At);

    private static string SettingsPath(string root, string organization, string hub)
    {
        string scope = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(organization + "\0" + hub)));
        return Path.Combine(root, "radius-" + scope + ".json");
    }

    private static bool HasHub(ConfigurationStore store, string organization, string hub) =>
        ProductConfiguration.Id(organization) && ProductConfiguration.Id(hub) &&
        store.Read().Hubs.Any(item => item.OrganizationId == organization && item.Id == hub);

    private static bool Valid(RadiusSettings? settings) => settings is null ||
        new RadSecEndpoint(settings.Host, settings.Port, settings.NasIdentifier).Valid &&
        CommercialCheckpointClient.Digest(settings.ClientCertificateId);

    private static StoredRadius? Read(string root, string organization, string hub)
    {
        string path = SettingsPath(root, organization, hub);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        StorageSecurity.Verify(path, true);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is < 2 or > MaximumBytes) throw new InvalidDataException("Invalid RADIUS settings size");
        byte[] data = new byte[checked((int)file.Length)];
        file.ReadExactly(data);
        var saved = JsonSerializer.Deserialize<StoredRadius>(data, Json);
        if (saved is null || saved.Organization != organization || saved.Hub != hub || saved.Revision == 0 || !Valid(saved.Settings))
            throw new InvalidDataException("Invalid RADIUS settings scope");
        return saved;
    }

    private static object View(string organization, string hub, StoredRadius? saved) => new
    {
        organizationId = organization, hubId = hub, revision = (saved?.Revision ?? 0).ToString(CultureInfo.InvariantCulture),
        settings = saved?.Settings
    };

    private static bool Known(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or
        System.Security.SecurityException or CryptographicException or JsonException or ArgumentException or InvalidOperationException or
        PlatformNotSupportedException or OverflowException;

    internal static void Map(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        app.MapGet(Route, (string organization, string hub) =>
        {
            if (!HasHub(store, organization, hub)) return Results.NotFound();
            try { return Results.Ok(View(organization, hub, Read(root, organization, hub))); }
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
                byte[] body = await CommercialDirectoryAuthenticationApi.ReadBody(context, MaximumBytes);
                // Null explicitly clears the provider. The property itself must be supplied.
                var change = JsonSerializer.Deserialize<RadiusChange>(body, Json);
                if (change is null || !Valid(change.Settings)) return Results.BadRequest(new { error = "radius_configuration_invalid" });
                string reason = CommercialAuditReason.Read(context);
                var accounts = new LocalHubAccounts(root);
                using var gate = accounts.LockForRevision(organization, hub, accounts.Read(organization, hub).Revision, store);
                var prior = Read(root, organization, hub);
                if ((prior?.Revision ?? 0) != expected) return Results.Conflict(new { error = "radius_revision_changed" });
                if (change.Settings is { } settings)
                {
                    using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateId);
                    if (!CommercialRadSecClient.ValidClientIdentity(identity))
                        return Results.BadRequest(new { error = "radius_client_certificate_invalid" });
                }
                if (prior?.Settings == change.Settings) return Results.Ok(View(organization, hub, prior));

                var next = new StoredRadius(organization, hub, checked(expected + 1), change.Settings, actor(), reason, DateTimeOffset.UtcNow);
                byte[] record = JsonSerializer.SerializeToUtf8Bytes(next, Json);
                if (record.Length > MaximumBytes) return Results.BadRequest(new { error = "radius_configuration_invalid" });
                string path = SettingsPath(root, organization, hub);
                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".pending";
                try
                {
                    using (var file = DirectoryAuthenticationStore.PrivateFile(temporary))
                    {
                        file.Write(record);
                        file.Flush(true);
                    }
                    File.Move(temporary, path, overwrite: true);
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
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
                var current = Read(root, organization, hub);
                if (current is null || current.Revision != expected || current.Settings is not { } settings || store.RequiresAuthority())
                    return Results.Conflict(new { error = "radius_configuration_changed" });
                using var identity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateId);
                var client = new CommercialRadSecClient(new RadSecEndpoint(settings.Host, settings.Port, settings.NasIdentifier), identity);
                await client.VerifyTransportAsync(context.RequestAborted);
                if (Read(root, organization, hub) != current || !HasHub(store, organization, hub) || store.RequiresAuthority())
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
