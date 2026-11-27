#if COMMERCIAL_HOST
extern alias legacy;
#endif
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Http.Features;
#if COMMERCIAL_HOST
using UpdateStore = legacy::UpdateStore;
using LegacyPrincipal = legacy::Principal;
using SignedUpdateCatalog = legacy::SignedUpdateCatalog;
using Bridge = legacy::CommercialUpdateStoreBridge;
#else
using Bridge = global::CommercialUpdateStoreBridge;
using LegacyPrincipal = global::Principal;
#endif

// The caller must enforce commercial administrator authentication and CSRF/origin checks.
public static class CommercialUpdatesApi
{
    private sealed record SetupInput(string CatalogPublicKey, string PackagePublicKey);
    private sealed record SetupRecord(int Schema, string Organization, string CatalogPublicKey, string PackagePublicKey, string Actor, string ReasonHash, string IdempotencyKey, ulong ConfigurationRevision, DateTimeOffset At);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> Gates = new(StringComparer.Ordinal);
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(5);
    private static string Parent(string root) => Path.Combine(root, "commercial-updates");
    private static string Location(string root, string org) => Path.Combine(Parent(root), Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(org))));
    private static bool Scope(ConfigurationStore store, string org) => ProductConfiguration.Id(org) && org.Length <= 64 && org.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') && store.Read().Organizations.Any(x => x.Id == org);
    private static IResult Unavailable(string reason) => Results.Json(new { available = false, reason }, statusCode: 503);
    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static (Guid Key, string Reason, string ReasonHash) Mutation(HttpContext c, Func<string> actor)
    {
        string who = actor(); if (string.IsNullOrWhiteSpace(who) || who.Length > 256) throw new InvalidDataException();
        string value = c.Request.Headers["Idempotency-Key"].ToString();
        if (c.Request.Headers["Idempotency-Key"].Count != 1 || !Guid.TryParseExact(value, "D", out var key) || key == Guid.Empty || value != key.ToString("D")) throw new InvalidDataException();
        var reason = CommercialAuditReason.Read(c); if (reason.Length < 3 || reason.Length > 200) throw new InvalidDataException();
        return (key, reason, Digest(reason));
    }
    private static ECDsa PublicKey(string value)
    {
        if (value is null || value.Length > 512 || value.Any(char.IsWhiteSpace)) throw new InvalidDataException();
        byte[] data = Convert.FromBase64String(value); if (Convert.ToBase64String(data) != value) throw new InvalidDataException();
        var key = ECDsa.Create(); try { key.ImportSubjectPublicKeyInfo(data, out int read); if (read != data.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new InvalidDataException(); return key; } catch { key.Dispose(); throw; }
    }
    private static async Task<T> Body<T>(HttpContext c, int max)
    {
        if (!c.Request.HasJsonContentType() || c.Request.ContentLength is null or < 1 || c.Request.ContentLength > max) throw new InvalidDataException();
        using var buffer = new MemoryStream(); byte[] part = new byte[4096]; int n;
        while ((n = await c.Request.Body.ReadAsync(part, c.RequestAborted)) != 0) { if (buffer.Length + n > max) throw new InvalidDataException(); buffer.Write(part, 0, n); }
        using var doc = JsonDocument.Parse(buffer.ToArray()); ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new InvalidDataException();
    }
    private static void Audit(string path, string actor, string operation, Guid key, string reasonHash, string state)
    {
        var record = JsonSerializer.SerializeToUtf8Bytes(new { at = DateTimeOffset.UtcNow, actor, operation, key, reasonHash, state }, Json);
        string file = Path.Combine(path, "adapter-audit.jsonl"); StorageSecurity.VerifyFileIfPresent(file, true);
        if (File.Exists(file) && new FileInfo(file).Length + record.Length + 1 > 64L * 1024 * 1024) throw new IOException("Update audit capacity reached");
        using var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        stream.Write(record); stream.WriteByte((byte)'\n'); stream.Flush(true); StorageSecurity.Verify(file, true);
    }
    private sealed class Opened : IDisposable
    {
        public UpdateStore Store { get; }
        private readonly ECDsa catalog, package;
        public Opened(string path, string organization)
        {
            StorageSecurity.Verify(path, false); string config = Path.Combine(path, "authority.json"); StorageSecurity.Verify(config, true);
            byte[] bytes = File.ReadAllBytes(config); if (bytes.Length is < 1 or > 8192) throw new InvalidDataException();
            using var doc = JsonDocument.Parse(bytes); ConfigurationStore.Unique(doc.RootElement);
            var record = doc.Deserialize<SetupRecord>(Json) ?? throw new InvalidDataException();
            if (record.Schema != 1 || record.Organization != organization) throw new InvalidDataException();
            byte[] hash = SHA256.HashData(bytes);
            void Guard(string _) { StorageSecurity.Verify(path, false); StorageSecurity.Verify(config, true); if (!CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(File.ReadAllBytes(config)))) throw new InvalidDataException(); }
            void FileGuard(string file) { Guard(file); StorageSecurity.Verify(file, true); }
            catalog = PublicKey(record.CatalogPublicKey); try { package = PublicKey(record.PackagePublicKey); } catch { catalog.Dispose(); throw; }
            try { Store = Bridge.Open(path, catalog, package, false, Guard, FileGuard); } catch { catalog.Dispose(); package.Dispose(); throw; }
        }
        public void Dispose() { Store.Dispose(); catalog.Dispose(); package.Dispose(); }
    }
    private static async Task<IResult> With(string root, ConfigurationStore store, string org, bool create, Func<string, Task<IResult>> action)
    {
        if (!Scope(store, org)) return Results.NotFound();
        string path = Location(root, org); var gate = Gates.GetOrAdd(path, _ => new SemaphoreSlim(1, 1));
        if (!await gate.WaitAsync(LockTimeout)) return Unavailable("update_store_busy");
        try {
            if (create) { StorageSecurity.EnsurePrivateDirectory(Parent(root)); StorageSecurity.EnsurePrivateDirectory(path); }
            else if (!Directory.Exists(path)) return Unavailable("updates_unconfigured");
            StorageSecurity.Verify(path, false);
            string lockPath = Path.Combine(path, "adapter.lock"); StorageSecurity.VerifyFileIfPresent(lockPath, true);
            using var guard = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
            StorageSecurity.Verify(lockPath, true);
            return await action(path);
        } catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or System.Security.SecurityException or InvalidDataException or JsonException or FormatException) { return Unavailable("update_storage_unavailable"); }
        finally { gate.Release(); }
    }
    internal static string Runtime(ConfigurationStore store, string root)
    {
        try {
            bool configured = false;
            foreach (var org in store.Read().Organizations) {
                string path = Location(root, org.Id);
                if (!Directory.Exists(path)) continue;
                if (!File.Exists(Path.Combine(path, "authority.json"))) return "unavailable";
                using var opened = new Opened(path, org.Id); configured = true;
            }
            return configured ? "configured" : "unconfigured";
        } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or CryptographicException or FormatException or System.Security.SecurityException) { return "unavailable"; }
    }
    public static void Map(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        const string prefix = "/api/v1/administration/updates/{org}";
        app.MapPost(prefix + "/configure", async (HttpContext c, string org) => {
            try {
                var mutation = Mutation(c, actor); if (!ulong.TryParse(c.Request.Headers.IfMatch.ToString(), out ulong expected)) return Results.BadRequest();
                var input = await Body<SetupInput>(c, 4096); using var catalog = PublicKey(input.CatalogPublicKey); using var package = PublicKey(input.PackagePublicKey);
                return await With(root, store, org, true, path => {
                    if (store.Read().Revision != expected || !Scope(store, org)) return Task.FromResult<IResult>(Results.Conflict(new { error = "configuration_revision_conflict" }));
                    string config = Path.Combine(path, "authority.json"), state = Path.Combine(path, "update-store.v1.json");
                    if (File.Exists(config)) {
                        StorageSecurity.Verify(config, true);
                        var previous = JsonSerializer.Deserialize<SetupRecord>(File.ReadAllBytes(config), Json) ?? throw new InvalidDataException();
                        if (previous.Schema == 1 && previous.Organization == org && previous.CatalogPublicKey == input.CatalogPublicKey && previous.PackagePublicKey == input.PackagePublicKey && previous.Actor == actor() && previous.ReasonHash == mutation.ReasonHash && previous.IdempotencyKey == mutation.Key.ToString("D") && previous.ConfigurationRevision == expected) {
                            using var existing = new Opened(path, org);
                            return Task.FromResult<IResult>(Results.Json(new { configured = true, organization = org, qualification = "unverified", status = "replay" }));
                        }
                        return Task.FromResult<IResult>(Results.Conflict(new { error = "already_configured" }));
                    }
                    if (File.Exists(state)) return Task.FromResult<IResult>(Results.Conflict(new { error = "incomplete_initialization" }));
                    Audit(path, actor(), "configure", mutation.Key, mutation.ReasonHash, "intent");
                    // A partial initialization is never silently repaired or overwritten.
                    void Guard(string _) => StorageSecurity.Verify(path, false);
                    void FileGuard(string f) { Guard(f); StorageSecurity.Verify(f, true); }
                    using (var created = Bridge.Open(path, catalog, package, true, Guard, FileGuard)) { }
                    var record = new SetupRecord(1, org, input.CatalogPublicKey, input.PackagePublicKey, actor(), mutation.ReasonHash, mutation.Key.ToString("D"), expected, DateTimeOffset.UtcNow);
                    using (var file = new FileStream(config, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { JsonSerializer.Serialize(file, record, Json); file.Flush(true); }
                    StorageSecurity.Verify(config, true); Audit(path, actor(), "configure", mutation.Key, mutation.ReasonHash, "configured");
                    return Task.FromResult<IResult>(Results.Json(new { configured = true, organization = org, qualification = "unverified" }, statusCode: 201));
                });
            } catch (Exception e) when (e is InvalidDataException or JsonException or FormatException or ArgumentException) { return Results.BadRequest(new { error = "invalid_update_configuration" }); }
        });
        app.MapGet(prefix, async (string org) => await With(root, store, org, false, path => { using var opened = new Opened(path, org); return Task.FromResult<IResult>(Results.Json(new { available = true, organization = org, status = opened.Store.Status(org, DateTimeOffset.UtcNow), qualification = "unverified" })); }));
        app.MapGet(prefix + "/catalog", async (string org) => await With(root, store, org, false, path => { using var opened = new Opened(path, org); try { return Task.FromResult<IResult>(Results.Json(new { available = true, organization = org, catalog = opened.Store.ReadCurrentCatalog(org, DateTimeOffset.UtcNow) })); } catch (InvalidDataException) { return Task.FromResult<IResult>(Unavailable("catalog_absent_or_expired")); } }));
        app.MapGet(prefix + "/inventory", async (string org) => await With(root, store, org, false, path => Task.FromResult<IResult>(Unavailable("commercial_machine_inventory_not_connected"))));
        app.MapPost(prefix + "/catalog", async (HttpContext c, string org) => {
            try { var m = Mutation(c, actor); var envelope = await Body<SignedUpdateCatalog>(c, 256 * 1024);
                return await With(root, store, org, false, path => { using var opened = new Opened(path, org); Audit(path, actor(), "catalog", m.Key, m.ReasonHash, "intent");
                    try { bool created = opened.Store.StoreCatalog(new LegacyPrincipal(actor(), "admin", org), m.Key, envelope, DateTimeOffset.UtcNow, m.ReasonHash); Audit(path, actor(), "catalog", m.Key, m.ReasonHash, created ? "stored" : "replay"); return Task.FromResult<IResult>(Results.Json(new { status = created ? "stored" : "replay" }, statusCode: created ? 201 : 200)); }
                    catch (InvalidDataException) { Audit(path, actor(), "catalog", m.Key, m.ReasonHash, "refused"); return Task.FromResult<IResult>(Results.Conflict()); }
                });
            } catch (Exception e) when (e is InvalidDataException or JsonException or FormatException or ArgumentException) { return Results.BadRequest(); }
        });
        app.MapPost(prefix + "/packages/{version}", async (HttpContext c, string org, string version) => {
            try { var m = Mutation(c, actor); if (!string.Equals(c.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase) || c.Request.Query["catalogRevision"].Count != 1 || !long.TryParse(c.Request.Query["catalogRevision"], out long revision) || revision <= 0) return Results.BadRequest();
                return await With(root, store, org, false, path => { using var opened = new Opened(path, org); Audit(path, actor(), "package", m.Key, m.ReasonHash, "intent");
                    try { var package = opened.Store.PackageForRequest(org, revision, version); if (c.Request.ContentLength != package.Size) { Audit(path, actor(), "package", m.Key, m.ReasonHash, "invalid_size"); return Task.FromResult<IResult>(Results.BadRequest()); }
                        var limit = c.Features.Get<IHttpMaxRequestBodySizeFeature>(); var control = c.Features.Get<IHttpBodyControlFeature>(); if (limit is null || limit.IsReadOnly || control is null) { Audit(path, actor(), "package", m.Key, m.ReasonHash, "unavailable"); return Task.FromResult<IResult>(Unavailable("request_body_control_unavailable")); }
                        limit.MaxRequestBodySize = package.Size; control.AllowSynchronousIO = true;
                        bool created = opened.Store.StorePackage(new LegacyPrincipal(actor(), "admin", org), m.Key, version, c.Request.Body, DateTimeOffset.UtcNow, revision, m.ReasonHash);
                        Audit(path, actor(), "package", m.Key, m.ReasonHash, created ? "stored_quarantined" : "replay"); return Task.FromResult<IResult>(Results.Json(new { version, catalogRevision = revision, sha256 = package.Sha256, status = "quarantined" }, statusCode: created ? 201 : 200));
                    } catch (InvalidDataException) { Audit(path, actor(), "package", m.Key, m.ReasonHash, "refused"); return Task.FromResult<IResult>(Results.Conflict()); }
                });
            } catch (Exception e) when (e is InvalidDataException or JsonException or FormatException or ArgumentException) { return Results.BadRequest(); }
        });
    }
}
