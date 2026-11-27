using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class CommercialCertificateSelectionApi
{
    private const string RequestRoute = "/api/v1/engine-setup/server-certificates/requests";
    private const int MaximumRequests = 64;
    private static readonly SemaphoreSlim CertificateRequests = new(1, 1);
    private static readonly JsonSerializerOptions CertificateJson = new(JsonSerializerDefaults.Web)
    {
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };
    private sealed record StartCertificateRequest(Guid RequestId, string DnsName);
    private sealed record IssuedCertificateInput(string CertificateBase64);
    private sealed record CertificateRequestRecord(Guid RequestId, string DnsName, string Actor, string Reason, DateTimeOffset CreatedAt);
    private static IEnumerable<string> IncompleteRequests(string catalog) => Directory.EnumerateDirectories(catalog)
        .Where(directory => !File.Exists(Path.Combine(directory, "issued.der")));

    internal static string? CanonicalServerDnsName(string? value)
    {
        if (value is not { Length: > 0 and <= 253 } || value != value.Trim() || Uri.CheckHostName(value) != UriHostNameType.Dns)
            return null;
        if (value.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
            label.Any(ch => !char.IsAsciiLetterOrDigit(ch) && ch != '-')))
            return null;
        return value.ToLowerInvariant();
    }

    internal static CertificateRequest NewServerCertificateSigningRequest(string dnsName, ECDsa key)
    {
        dnsName = CanonicalServerDnsName(dnsName) ?? throw new ArgumentException("Valid DNS name required", nameof(dnsName));
        var subject = new X500DistinguishedNameBuilder();
        if (dnsName.Length <= 64) subject.AddCommonName(dnsName);
        var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        request.CertificateExtensions.Add(san.Build(critical: dnsName.Length > 64));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        return request;
    }

    internal static bool MatchesIssuedServerCertificate(X509Certificate2 certificate, string dnsName, PublicKey expectedKey)
    {
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().ToArray();
        return certificate.NotBefore.ToUniversalTime() <= DateTime.UtcNow && certificate.NotAfter.ToUniversalTime() > DateTime.UtcNow &&
            !certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority) &&
            certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(extension =>
                extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.1")) &&
            names.Length == 1 && names[0].EnumerateDnsNames().SequenceEqual([dnsName], StringComparer.OrdinalIgnoreCase) &&
            !names[0].EnumerateIPAddresses().Any() &&
            certificate.MatchesHostname(dnsName, allowWildcards: false, allowCommonName: false) &&
            CryptographicOperations.FixedTimeEquals(certificate.PublicKey.ExportSubjectPublicKeyInfo(), expectedKey.ExportSubjectPublicKeyInfo());
    }

    private static void WriteNewCertificateArtifact(string path, byte[] contents)
    {
        string pending = path + "." + Guid.NewGuid().ToString("N") + ".pending";
        try
        {
            using (var file = DirectoryAuthenticationStore.PrivateFile(pending)) { file.Write(contents); file.Flush(true); }
            File.Move(pending, path);
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
    }

    private static byte[] ReadCertificateArtifact(string path, int limit)
    {
        StorageSecurity.Verify(path, false);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length < 1 || file.Length > limit) throw new InvalidDataException("Invalid certificate artifact size");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    private static CertificateRequestRecord LoadCertificateRequest(string directory, Guid id)
    {
        var record = JsonSerializer.Deserialize<CertificateRequestRecord>(ReadCertificateArtifact(Path.Combine(directory, "intent.json"), 4096), CertificateJson);
        if (record is null || record.RequestId != id || !ProductConfiguration.Id(record.Actor) ||
            record.DnsName != CanonicalServerDnsName(record.DnsName)) throw new InvalidDataException("Invalid certificate request intent");
        return record;
    }

    private static async Task<T> ReadCertificateInput<T>(HttpContext context, int capacity)
    {
        if (!context.Request.HasJsonContentType() || context.Request.ContentLength is not > 0 || context.Request.ContentLength > capacity)
            throw new JsonException("Bounded certificate input required");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var bytes = new byte[checked((int)context.Request.ContentLength.Value)];
        await context.Request.Body.ReadExactlyAsync(bytes, deadline.Token);
        using var json = JsonDocument.Parse(bytes);
        ConfigurationStore.Unique(json.RootElement);
        return json.Deserialize<T>(CertificateJson) ?? throw new JsonException("Missing certificate input");
    }

    [SupportedOSPlatform("windows")]
    private static CngKey OpenServerRequestKey(Guid id, bool create)
    {
        string name = "Kermaria-TLS-" + id.ToString("N");
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        bool exists = CngKey.Exists(name, provider, CngKeyOpenOptions.MachineKey);
        var key = !exists && create ? CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
        {
            Provider = provider, KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing
        }) : CngKey.Open(name, provider, CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent);
        if (key.IsMachineKey && !key.IsEphemeral && key.KeyName == name && key.Algorithm == CngAlgorithm.ECDsaP256 && key.ExportPolicy == CngExportPolicies.None &&
            key.KeyUsage == CngKeyUsages.Signing) return key;
        key.Dispose();
        throw new InvalidDataException("Certificate request key is unsuitable");
    }

    private static void MapRequests(WebApplication app, string root, Func<string> actor)
    {
        string catalog = Path.Combine(root, "server-certificate-requests");
        app.MapGet(RequestRoute, () =>
        {
            try
            {
                if (!Directory.Exists(catalog)) return Results.Ok(new { requests = Array.Empty<object>() });
                StorageSecurity.Verify(catalog, false);
                var requests = new List<object>();
                foreach (string directory in IncompleteRequests(catalog).Take(MaximumRequests))
                {
                    if (!Guid.TryParseExact(Path.GetFileName(directory), "N", out Guid id)) continue;
                    if (!File.Exists(Path.Combine(directory, "intent.json"))) continue;
                    var request = LoadCertificateRequest(directory, id);
                    if (request.Actor != actor()) continue;
                    string path = Path.Combine(directory, "request.pem");
                    requests.Add(new { request.RequestId, request.DnsName, request.CreatedAt,
                        requestPem = File.Exists(path) ? Encoding.ASCII.GetString(ReadCertificateArtifact(path, 8192)) : null });
                }
                return Results.Ok(new { requests });
            }
            catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error))
            { return Results.Conflict(new { error = "certificate_requests_unavailable" }); }
        });

        app.MapPost(RequestRoute, async (HttpContext context) =>
        {
            if (!OperatingSystem.IsWindows()) return Results.StatusCode(503);
            if (!await CertificateRequests.WaitAsync(0)) return Results.Conflict(new { error = "certificate_request_in_progress" });
            try
            {
                var input = await ReadCertificateInput<StartCertificateRequest>(context, 4096);
                string? dns = CanonicalServerDnsName(input.DnsName);
                string who = actor(), reason = CommercialAuditReason.Read(context);
                if (input.RequestId == Guid.Empty || dns is null || !ProductConfiguration.Id(who) || string.IsNullOrEmpty(reason))
                    return Results.BadRequest(new { error = "invalid_certificate_request" });
                StorageSecurity.EnsurePrivateDirectory(catalog, machineOwned: true);
                string directory = Path.Combine(catalog, input.RequestId.ToString("N"));
                if (!Directory.Exists(directory) && IncompleteRequests(catalog).Take(MaximumRequests).Count() >= MaximumRequests)
                    return Results.Conflict(new { error = "certificate_request_limit" });
                StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
                string intent = Path.Combine(directory, "intent.json"), path = Path.Combine(directory, "request.pem");
                if (!File.Exists(intent)) WriteNewCertificateArtifact(intent,
                    JsonSerializer.SerializeToUtf8Bytes(new CertificateRequestRecord(input.RequestId, dns, who, reason, DateTimeOffset.UtcNow), CertificateJson));
                var record = LoadCertificateRequest(directory, input.RequestId);
                if (record.DnsName != dns || record.Actor != who || File.Exists(Path.Combine(directory, "issued.der")))
                    return Results.Conflict(new { error = "certificate_request_changed" });
                if (!File.Exists(path))
                {
                    using var key = OpenServerRequestKey(input.RequestId, create: true);
                    using var signer = new ECDsaCng(key);
                    WriteNewCertificateArtifact(path, Encoding.ASCII.GetBytes(NewServerCertificateSigningRequest(dns, signer).CreateSigningRequestPem()));
                }
                return Results.Ok(new { input.RequestId, dnsName = dns, record.CreatedAt,
                    requestPem = Encoding.ASCII.GetString(ReadCertificateArtifact(path, 8192)) });
            }
            catch (JsonException) { return Results.BadRequest(new { error = "invalid_certificate_request" }); }
            catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error))
            { return Results.Conflict(new { error = "certificate_request_unavailable" }); }
            finally { CertificateRequests.Release(); }
        });

        app.MapPost(RequestRoute + "/{id:guid}/certificate", async (Guid id, HttpContext context) =>
        {
            if (!OperatingSystem.IsWindows()) return Results.StatusCode(503);
            if (!await CertificateRequests.WaitAsync(0)) return Results.Conflict(new { error = "certificate_request_in_progress" });
            try
            {
                var input = await ReadCertificateInput<IssuedCertificateInput>(context, 32768);
                string who = actor(), reason = CommercialAuditReason.Read(context);
                if (id == Guid.Empty || input.CertificateBase64 is not { Length: > 0 and <= 21848 } || string.IsNullOrEmpty(reason))
                    return Results.BadRequest(new { error = "invalid_issued_certificate" });
                string directory = Path.Combine(catalog, id.ToString("N"));
                if (!File.Exists(Path.Combine(directory, "intent.json"))) return Results.NotFound();
                var record = LoadCertificateRequest(directory, id);
                if (record.Actor != who) return Results.NotFound();
                string csr = Encoding.ASCII.GetString(ReadCertificateArtifact(Path.Combine(directory, "request.pem"), 8192));
                var request = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256);
                byte[] der = Convert.FromBase64String(input.CertificateBase64);
                if (der.Length is < 1 or > 16384) return Results.BadRequest(new { error = "invalid_issued_certificate" });
                X509Certificate2 decoded;
                try { decoded = X509CertificateLoader.LoadCertificate(der); }
                catch (CryptographicException) { return Results.BadRequest(new { error = "invalid_issued_certificate" }); }
                using var certificate = decoded;
                if (!certificate.RawData.AsSpan().SequenceEqual(der) || !MatchesIssuedServerCertificate(certificate, record.DnsName, request.PublicKey))
                    return Results.Conflict(new { error = "issued_certificate_does_not_match_request" });
                if (!CommercialPolicyAuthoringApi.SupportsServerCertificateForProfile(certificate, record.DnsName))
                    return Results.Conflict(new { error = "issued_certificate_trust_unavailable" });
                string issued = Path.Combine(directory, "issued.der");
                if (File.Exists(issued) && !CryptographicOperations.FixedTimeEquals(der, ReadCertificateArtifact(issued, 16384)))
                    return Results.Conflict(new { error = "certificate_request_already_completed" });
                using var key = OpenServerRequestKey(id, create: false);
                using var signer = new ECDsaCng(key);
                using var associated = certificate.CopyWithPrivateKey(signer);
                using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
                if (store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false).Count == 0)
                    store.Add(associated);
                using var stored = store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false).Single();
                using var actualKey = stored.GetECDsaPrivateKey();
                if (actualKey is not ECDsaCng cng || !cng.Key.IsMachineKey || cng.Key.KeyName != key.KeyName ||
                    !CryptographicOperations.FixedTimeEquals(der, stored.RawData))
                    throw new InvalidDataException("Stored certificate association is unverified");
                object selected = SelectCertificate(root, stored, who, reason, chainVerified: true);
                if (!File.Exists(issued)) WriteNewCertificateArtifact(issued, der);
                return Results.Ok(selected);
            }
            catch (Exception error) when (error is JsonException or FormatException)
            { return Results.BadRequest(new { error = "invalid_issued_certificate" }); }
            catch (Exception error) when (CommercialPolicyAuthoringApi.ProtectionStorageFailure(error))
            { return Results.Conflict(new { error = "issued_certificate_installation_unconfirmed" }); }
            finally { CertificateRequests.Release(); }
        });
    }
}
