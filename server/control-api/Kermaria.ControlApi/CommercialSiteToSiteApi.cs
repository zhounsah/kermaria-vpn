using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;

public static class CommercialSiteToSiteApi
{
    private sealed record Draft(string Id, string Label, string Configuration, string Hash, string? Reference);
    private sealed record Reservation(string OrganizationId, string TunnelId, string? ProtectedSecret);
    private sealed record Audit(ulong Revision, string OrganizationId, string TunnelId, string Action, string Actor, string Reason, DateTimeOffset At, string? ConfigurationSha256);
    private sealed record State(ulong Revision, Dictionary<string, List<Draft>> Organizations, Dictionary<string, Reservation> References, List<Audit> Audit);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> Gates = new(StringComparer.OrdinalIgnoreCase);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private sealed record LocalAdoption(string OrganizationId, string Label, JsonElement Configuration, string PreSharedKey);

    internal static async Task AdoptLocalTunnelFromStandardInput(string root, Func<byte[], CancellationToken, Task<byte[]>> authority)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException("LocalSystem required for local IPsec adoption");
        using var input = Console.OpenStandardInput();
        byte[] bytes = new byte[32769];
        try
        {
            int length = await input.ReadAtLeastAsync(bytes, bytes.Length, false);
            if (length is < 1 or > 32768) throw new InvalidDataException("Invalid local IPsec adoption size");
            using var document = JsonDocument.Parse(bytes.AsMemory(0, length));
            ConfigurationStore.Unique(document.RootElement);
            if (document.RootElement.EnumerateObject().Any(x => x.Name is not ("organizationId" or "label" or "configuration" or "preSharedKey")))
                throw new InvalidDataException("Unknown local IPsec adoption property");
            var request = document.Deserialize<LocalAdoption>(Json) ?? throw new InvalidDataException("Local IPsec adoption missing");
            if (!ProductConfiguration.Id(request.OrganizationId) ||
                !new ConfigurationStore(root).Read().Organizations.Any(x => x.Id == request.OrganizationId) ||
                request.Label is not {Length: > 0 and <= 256} || request.Label.Any(char.IsControl) ||
                request.PreSharedKey is not {Length: > 0 and <= 4096} ||
                ContainsSecret(request.Configuration, request.PreSharedKey) || request.Label.Contains(request.PreSharedKey, StringComparison.Ordinal))
                throw new InvalidDataException("Invalid local IPsec adoption");
            string raw = request.Configuration.GetRawText();
            var auth = request.Configuration.GetProperty("authentication");
            if (auth.GetProperty("type").GetString() != "pre_shared_key") throw new InvalidDataException("Expected pre-shared key");
            string id = request.Configuration.GetProperty("tunnel_id").GetString() ?? "";
            string reference = auth.GetProperty("credential").GetString() ?? "";
            if (reference.Length == 0) throw new InvalidDataException("Expected IPsec credential reference");
            using var time = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            using var verified = JsonDocument.Parse(await authority(JsonSerializer.SerializeToUtf8Bytes(
                new { action = "validate_ipsec", configuration_json = raw }), time.Token));
            var hash = Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(raw)));
            if (verified.RootElement.GetProperty("tunnel_id").GetString() != id ||
                verified.RootElement.GetProperty("configuration_sha256").GetString() != hash)
                throw new InvalidDataException("Local IPsec draft validation failed");
            var storage = new Store(root);
            var state = storage.Read();
            var prior = state.Organizations.GetValueOrDefault(request.OrganizationId)?.Find(x => x.Id == id);
            if (prior is null)
                storage.Put(request.OrganizationId, state.Revision, new(id, request.Label, raw, hash, reference), null,
                    request.PreSharedKey, "LocalSystem", "Adoption du tunnel Windows autorisé");
            else if (prior.Hash != hash)
                throw new InvalidOperationException("Local IPsec draft already differs");
            await new WindowsLocalIpsecRuntime(root, authority).AdoptAsync(request.OrganizationId, id, hash, raw, request.PreSharedKey, time.Token);
            Console.WriteLine(JsonSerializer.Serialize(new { adopted = true, tunnelId = id, configurationSha256 = hash }, Json));
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static void Map(WebApplication app, ConfigurationStore product, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> authority, Func<string, bool>? scope = null)
    {
        var storage = new Store(root);
        bool Exists(string? org) => ProductConfiguration.Id(org) && (scope?.Invoke(org!) ?? true) && product.Read().Organizations.Any(x => x.Id == org);
        CommercialIpsecRuntime.Map(app, root, actor, Exists, storage.ActivationDocument, authority, standalone: scope is not null);
        app.MapGet("/api/v1/site-to-site", (string organizationId) =>
            Exists(organizationId) ? Snapshot(storage.Read(), organizationId) : Results.NotFound());
        app.MapGet("/api/v1/site-to-site/document", (string organizationId, string tunnelId, string configurationSha256) =>
        {
            if (!Exists(organizationId)) return Results.NotFound();
            var draft = storage.Read().Organizations.GetValueOrDefault(organizationId)?.Find(item => item.Id == tunnelId);
            if (draft is null) return Results.NotFound();
            if (draft.Hash != configurationSha256) return Results.Conflict();
            return Results.Bytes(System.Text.Encoding.UTF8.GetBytes(draft.Configuration), "application/json");
        });
        app.MapPut("/api/v1/site-to-site", async (HttpContext context) =>
        {
            if (!context.Request.HasJsonContentType() || context.Request.ContentLength is < 1 or > 65536) return Results.BadRequest();
            using var buffer = new MemoryStream();
            byte[] block = new byte[8192];
            try
            {
                int n; while ((n = await context.Request.Body.ReadAsync(block, context.RequestAborted)) > 0) { if (buffer.Length + n > 65536) return Results.BadRequest(); buffer.Write(block, 0, n); }
                using var doc = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length)); var body = doc.RootElement; ConfigurationStore.Unique(body);
                if (body.ValueKind != JsonValueKind.Object || body.EnumerateObject().Any(p => p.Name is not ("organizationId" or "revision" or "label" or "configuration" or "preSharedKey" or "expectedTunnelSha256"))) return Results.BadRequest();
                string? expectedHash = null;
                if (body.TryGetProperty("expectedTunnelSha256", out var expected) && expected.ValueKind != JsonValueKind.Null)
                {
                    if (expected.ValueKind != JsonValueKind.String || !IsDigest(expectedHash = expected.GetString())) return Results.BadRequest();
                }
                if (!body.TryGetProperty("organizationId", out var orgField) || orgField.ValueKind != JsonValueKind.String || !Exists(orgField.GetString())) return Results.NotFound();
                string org = orgField.GetString()!;
                if (!body.TryGetProperty("revision", out var rev) || rev.ValueKind != JsonValueKind.Number || !rev.TryGetUInt64(out ulong revision) || !body.TryGetProperty("label", out var labelField) || labelField.ValueKind != JsonValueKind.String ||
                   !body.TryGetProperty("configuration", out var config) || config.ValueKind != JsonValueKind.Object) return Results.BadRequest();
                string label = labelField.GetString() ?? ""; if (string.IsNullOrWhiteSpace(label) || label.Length > 256 || label.Any(char.IsControl)) return Results.BadRequest();
                string? secret = null; if (body.TryGetProperty("preSharedKey", out var key)) { if (key.ValueKind != JsonValueKind.String) return Results.BadRequest(); secret = key.GetString(); if (string.IsNullOrEmpty(secret) || secret.Length > 4096) return Results.BadRequest(); }
                string reason = CommercialAuditReason.Read(context); if (secret is not null && (reason.Contains(secret, StringComparison.Ordinal) || label.Contains(secret, StringComparison.Ordinal) || ContainsSecret(config, secret))) return Results.BadRequest();
                string raw = config.GetRawText(); if (System.Text.Encoding.UTF8.GetByteCount(raw) > 16384) return Results.BadRequest();
                if (!config.TryGetProperty("tunnel_id", out var idField) || idField.ValueKind != JsonValueKind.String || !config.TryGetProperty("authentication", out var auth) || auth.ValueKind != JsonValueKind.Object || !auth.TryGetProperty("type", out var typeField) || typeField.ValueKind != JsonValueKind.String) return Results.BadRequest();
                string id = idField.GetString() ?? "", type = typeField.GetString() ?? ""; string? reference = null;
                if (type == "pre_shared_key") { if (!auth.TryGetProperty("credential", out var cred) || cred.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(reference = cred.GetString())) return Results.BadRequest(); }
                else if (type != "certificate" || secret is not null) return Results.BadRequest();
                if (secret is not null && !OperatingSystem.IsWindows()) return Results.Json(new { error = "secret_protection_unavailable" }, statusCode: 503);
                byte[] request = JsonSerializer.SerializeToUtf8Bytes(new { action = "validate_ipsec", configuration_json = raw });
                byte[] response;
                try { response = await authority(request, context.RequestAborted); } catch (Exception e) when (e is InvalidDataException or IOException or InvalidOperationException or System.ComponentModel.Win32Exception) { return Results.Json(new { error = "policy_authority_unavailable_or_rejected" }, statusCode: 503); }
                using var validated = JsonDocument.Parse(response); ConfigurationStore.Unique(validated.RootElement);
                if (validated.RootElement.TryGetProperty("invalid_configuration", out var invalid) && invalid.ValueKind == JsonValueKind.String)
                    return Results.Json(new { error = "ipsec_configuration_invalid" }, statusCode: 422);
                if (!validated.RootElement.TryGetProperty("tunnel_id", out var vi) || vi.GetString() != id || !validated.RootElement.TryGetProperty("configuration_sha256", out var vh) || vh.ValueKind != JsonValueKind.String) return Results.StatusCode(503);
                string hash = vh.GetString() ?? "";
                if (!IsDigest(hash) || hash != Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(raw)))) return Results.StatusCode(503);
                if (!Exists(org)) return Results.NotFound();
                var next = storage.Put(org, revision, new Draft(id, label, raw, hash, reference), expectedHash, secret, actor(), reason);
                return Snapshot(next, org);
            }
            finally { CryptographicOperations.ZeroMemory(block); if (buffer.TryGetBuffer(out var b)) CryptographicOperations.ZeroMemory(b.AsSpan()); }
        });
        app.MapDelete("/api/v1/site-to-site", (string organizationId, string tunnelId, ulong revision, HttpContext context) =>
        {
            if (!Exists(organizationId)) return Results.NotFound();
            return Snapshot(storage.Delete(organizationId, tunnelId, revision, actor(), CommercialAuditReason.Read(context)), organizationId);
        });
    }

    private static bool IsDigest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool ContainsSecret(JsonElement value, string secret) => value.ValueKind switch
    {
        JsonValueKind.String => (value.GetString() ?? "").Contains(secret, StringComparison.Ordinal),
        JsonValueKind.Object => value.EnumerateObject().Any(p => p.Name.Contains(secret, StringComparison.Ordinal) || ContainsSecret(p.Value, secret)),
        JsonValueKind.Array => value.EnumerateArray().Any(x => ContainsSecret(x, secret)),
        _ => false
    };

    private static IResult Snapshot(State state, string org)
    {
        using var memory = new MemoryStream(); using (var writer = new Utf8JsonWriter(memory))
        {
            writer.WriteStartObject(); writer.WriteNumber("revision", state.Revision); writer.WriteStartArray("tunnels");
            foreach (var d in state.Organizations.GetValueOrDefault(org) ?? []) { writer.WriteStartObject(); writer.WriteString("label", d.Label); writer.WritePropertyName("configuration"); writer.WriteRawValue(d.Configuration); writer.WriteString("configurationSha256", d.Hash); writer.WriteBoolean("hasPreSharedKey", d.Reference is not null && state.References.TryGetValue(d.Reference, out var r) && r.ProtectedSecret is not null); writer.WriteEndObject(); }
            writer.WriteEndArray(); writer.WriteEndObject();
        }
        return Results.Bytes(memory.ToArray(), "application/json; charset=utf-8");
    }
    private sealed class Store
    {
        private readonly string root, path, lockPath; private readonly object gate;
        public Store(string root) { this.root = Path.GetFullPath(root); path = Path.Combine(this.root, "site-to-site.json"); lockPath = Path.Combine(this.root, "site-to-site.lock"); gate = Gates.GetOrAdd(path, _ => new()); }
        private FileStream Open(string file, FileMode mode)
        {
            if (OperatingSystem.IsWindows())
            {
                var owner = new DirectoryInfo(root).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                FileSecurity security;
                if (owner is not null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))) security = StorageSecurity.CreateMachineCredentialSecurity();
                else
                {
                    using var identity = WindowsIdentity.GetCurrent(); var current = identity.User ?? throw new InvalidDataException("Storage owner unavailable");
                    security = new FileSecurity(); security.SetOwner(current); security.SetAccessRuleProtection(true, false);
                    foreach (var sid in new[] { current, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) }) security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
                }
                return new FileInfo(file).Create(mode, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, security);
            }
            return new FileStream(file, new FileStreamOptions { Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None, Options = FileOptions.WriteThrough, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
        }
        private FileStream Lock() { StorageSecurity.Verify(root, false); StorageSecurity.VerifyFileIfPresent(lockPath, true); return Open(lockPath, FileMode.OpenOrCreate); }
        private State Load()
        {
            if (!File.Exists(path)) return new(0, new(StringComparer.Ordinal), new(StringComparer.Ordinal), []);
            StorageSecurity.Verify(path, true); using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); if (f.Length is < 1 or > 16777216) throw new InvalidDataException();
            using var doc = JsonDocument.Parse(f); ConfigurationStore.Unique(doc.RootElement); var state = doc.Deserialize<State>(Json) ?? throw new InvalidDataException();
            if (state.Organizations is null || state.References is null || state.Audit is null || state.Audit.Count != (long)state.Revision || state.Audit.Where((a, i) => a.Revision != (ulong)i + 1).Any()) throw new InvalidDataException(); return state;
        }
        public State Read() { lock (gate) { using var guard = Lock(); return Load(); } }
        public CommercialIpsecRuntime.Activation? ActivationDocument(string organization, string id, string hash)
        {
            var state = Read();
            var draft = state.Organizations.GetValueOrDefault(organization)?.Find(item => item.Id == id && item.Hash == hash);
            if (draft is null) return null;
            string? psk = null;
            if (draft.Reference is { } reference && state.References.TryGetValue(reference, out var reserved))
            {
                if (reserved.OrganizationId != organization || reserved.TunnelId != id) throw new InvalidDataException("Invalid IPsec credential scope");
                if (reserved.ProtectedSecret is { } encrypted) psk = Unprotect(encrypted);
            }
            return new(draft.Configuration, psk);
        }
        public State Put(string org, ulong revision, Draft draft, string? expectedHash, string? secret, string actor, string reason)
        {
            lock (gate)
            {
                using var guard = Lock(); var state = Load(); if (state.Revision != revision) throw new InvalidOperationException();
                var drafts = state.Organizations.GetValueOrDefault(org);
                var previous = drafts?.Find(item => item.Id == draft.Id);
                if (previous?.Hash != expectedHash) throw new InvalidOperationException("Tunnel changed or already exists");
                if (draft.Reference is not null)
                {
                    if (state.References.TryGetValue(draft.Reference, out var reservation))
                    {
                        if (reservation.OrganizationId != org || reservation.TunnelId != draft.Id || secret is not null) throw new InvalidOperationException("Credential reference already reserved");
                    }
                    else state.References.Add(draft.Reference, new(org, draft.Id, secret is null ? null : Protect(secret)));
                }
                if (drafts is null) state.Organizations.Add(org, drafts = []);
                int index = drafts.FindIndex(x => x.Id == draft.Id); if (index < 0) drafts.Add(draft); else drafts[index] = draft;
                return Save(state, org, draft.Id, "put", actor, reason, draft.Hash);
            }
        }
        public State Delete(string org, string id, ulong revision, string actor, string reason)
        {
            lock (gate)
            {
                using var guard = Lock(); var state = Load(); if (state.Revision != revision) throw new InvalidOperationException();
                var drafts = state.Organizations.GetValueOrDefault(org); if (drafts is null || drafts.RemoveAll(x => x.Id == id) != 1) throw new InvalidDataException("Unknown tunnel"); return Save(state, org, id, "delete", actor, reason, null);
            }
        }
        private State Save(State state, string org, string id, string action, string actor, string reason, string? hash)
        {
            if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || state.Audit.Count >= 100000) throw new InvalidDataException(); ulong revision = checked(state.Revision + 1);
            state.Audit.Add(new(revision, org, id, action, actor, reason, DateTimeOffset.UtcNow, hash)); var next = state with { Revision = revision };
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(next, Json); if (bytes.Length > 16777216) throw new InvalidDataException(); string temp = Path.Combine(root, "site-to-site-" + Guid.NewGuid().ToString("N") + ".tmp");
            try { using (var f = Open(temp, FileMode.CreateNew)) { f.Write(bytes); f.Flush(true); } File.Move(temp, path, true); } finally { if (File.Exists(temp)) File.Delete(temp); }
            return next;
        }
    }
    // DPAPI is bound to the Windows account running the service; no plaintext is persisted.
    internal static string Protect(string secret)
    {
        byte[] plain = System.Text.Encoding.UTF8.GetBytes(secret); var input = new Blob(); var output = new Blob();
        try
        {
            input.Length = plain.Length; input.Data = System.Runtime.InteropServices.Marshal.AllocHGlobal(plain.Length); System.Runtime.InteropServices.Marshal.Copy(plain, 0, input.Data, plain.Length);
            if (!CryptProtectData(ref input, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output)) throw new System.ComponentModel.Win32Exception();
            byte[] cipher = new byte[output.Length]; System.Runtime.InteropServices.Marshal.Copy(output.Data, cipher, 0, cipher.Length); return Convert.ToBase64String(cipher);
        }
        finally { CryptographicOperations.ZeroMemory(plain); if (input.Data != IntPtr.Zero) { for (int i = 0; i < input.Length; i++) System.Runtime.InteropServices.Marshal.WriteByte(input.Data, i, 0); System.Runtime.InteropServices.Marshal.FreeHGlobal(input.Data); } if (output.Data != IntPtr.Zero) LocalFree(output.Data); }
    }
    internal static string Unprotect(string protectedSecret)
    {
        if (!OperatingSystem.IsWindows()) throw new InvalidDataException("Windows IPsec credential protection unavailable");
        byte[] cipher = Convert.FromBase64String(protectedSecret);
        if (cipher.Length is < 1 or > 16384) throw new InvalidDataException("Invalid protected IPsec credential");
        var input = new Blob { Length = cipher.Length, Data = System.Runtime.InteropServices.Marshal.AllocHGlobal(cipher.Length) };
        var output = new Blob();
        try
        {
            System.Runtime.InteropServices.Marshal.Copy(cipher, 0, input.Data, cipher.Length);
            if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output) || output.Length is < 1 or > 4096)
                throw new InvalidDataException("IPsec credential decryption failed under the service identity");
            byte[] plain = new byte[output.Length];
            try
            {
                System.Runtime.InteropServices.Marshal.Copy(output.Data, plain, 0, plain.Length);
                return new System.Text.UTF8Encoding(false, true).GetString(plain);
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(input.Data);
            if (output.Data != IntPtr.Zero)
            {
                for (int i = 0; i < output.Length; i++) System.Runtime.InteropServices.Marshal.WriteByte(output.Data, i, 0);
                LocalFree(output.Data);
            }
        }
    }
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] private struct Blob { public int Length; public IntPtr Data; }
    [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
}
