using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

internal sealed record CheckpointCustodianSettings(string Schema, string ListenAddress, int ListenPort,
    string ServerCertificateSha256, string ClientCertificateSha256, string ProtectedRoot)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, AllowDuplicateProperties = false, MaxDepth = 4
    };

    internal static CheckpointCustodianSettings Load(string path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Explicit local configuration required");
        StorageSecurity.Verify(path, true);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        StorageSecurity.Verify(path, true);
        if (file.Length is < 2 or > 4096) throw new InvalidDataException("Invalid custodian settings");
        var settings = JsonSerializer.Deserialize<CheckpointCustodianSettings>(file, Json) ?? throw new InvalidDataException();
        settings.Validate();
        return settings;
    }

    internal void Validate()
    {
        if (Schema != "kermaria-checkpoint-custodian-host-v1" || !IPAddress.TryParse(ListenAddress, out _) ||
            ListenPort is < 1 or > 65535 || !Pin(ServerCertificateSha256) || !Pin(ClientCertificateSha256) ||
            string.Equals(ServerCertificateSha256, ClientCertificateSha256, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(ProtectedRoot) || !Path.IsPathFullyQualified(ProtectedRoot) ||
            ProtectedRoot.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(ProtectedRoot), ProtectedRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid custodian settings");
    }
    private static bool Pin(string value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
}

internal static class CheckpointCustodianHost
{
    internal const int MaxBody = 16 * 1024 * 1024 - 1024;
    private static readonly JsonDocumentOptions DocumentOptions = new() { MaxDepth = 16, AllowDuplicateProperties = false };

    internal static WebApplication Build(string configPath)
    {
        var settings = CheckpointCustodianSettings.Load(configPath);
        var certificate = CommercialControl.ManagementCertificate(settings.ServerCertificateSha256);
        return Build(settings, certificate, (bytes, stop) => EngineProvisionApi.RunCheckpointCustodian(settings.ProtectedRoot, bytes, stop));
    }

    internal static WebApplication Build(CheckpointCustodianSettings settings, X509Certificate2 certificate,
        Func<byte[], CancellationToken, Task<byte[]>> execute)
    {
        settings.Validate();
        byte[] clientPin = Convert.FromHexString(settings.ClientCertificateSha256);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], ContentRootPath = AppContext.BaseDirectory });
        // The configured endpoint is the only listener for this dedicated host.
        builder.Configuration.Sources.Clear();
        builder.Configuration.AddInMemoryCollection();
        builder.WebHost.UseSetting(WebHostDefaults.PreventHostingStartupKey, "true");
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = MaxBody;
            options.Limits.MaxConcurrentConnections = 16;
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            options.Listen(IPAddress.Parse(settings.ListenAddress), settings.ListenPort, listener =>
            {
                listener.Protocols = HttpProtocols.Http1;
                listener.UseHttps(https =>
                {
                    https.ServerCertificate = certificate;
                    https.SslProtocols = SslProtocols.Tls13;
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.ClientCertificateValidation = (client, _, _) => ClientAllowed(client, clientPin);
                });
            });
        });
        var app = builder.Build();
        app.Lifetime.ApplicationStopped.Register(certificate.Dispose);
        var gate = new SemaphoreSlim(1, 1);
        app.MapPost("/v1/checkpoint", async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            if (!context.Request.HasJsonContentType()) { context.Response.StatusCode = 415; return; }
            if (context.Request.ContentLength > MaxBody) { context.Response.StatusCode = 413; return; }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                using var buffer = new MemoryStream();
                byte[] chunk = new byte[8192];
                int count;
                while ((count = await context.Request.Body.ReadAsync(chunk, deadline.Token)) != 0)
                {
                    if (buffer.Length + count > MaxBody) { context.Response.StatusCode = 413; return; }
                    buffer.Write(chunk, 0, count);
                }
                string nonce, action;
                byte[] input;
                try
                {
                    using var request = JsonDocument.Parse(buffer.ToArray(), DocumentOptions);
                    (nonce, action, input) = ParseRequest(request.RootElement);
                }
                catch (Exception ex) when (ex is JsonException or InvalidDataException or FormatException or InvalidOperationException or OverflowException)
                { context.Response.StatusCode = 400; return; }
                await gate.WaitAsync(deadline.Token);
                byte[] output;
                try { output = await execute(input, deadline.Token); }
                finally { gate.Release(); }
                using var response = JsonDocument.Parse(output, DocumentOptions);
                object result = ParseResponse(nonce, action, response.RootElement);
                await context.Response.WriteAsJsonAsync(result, cancellationToken: deadline.Token);
            }
            catch (OperationCanceledException) { if (!context.Response.HasStarted) context.Response.StatusCode = 503; }
            catch (Exception) { if (!context.Response.HasStarted) context.Response.StatusCode = 503; }
        });
        return app;
    }

    private static bool ClientAllowed(X509Certificate2? certificate, byte[] pin)
    {
        if (certificate is null || DateTime.UtcNow < certificate.NotBefore.ToUniversalTime() || DateTime.UtcNow >= certificate.NotAfter.ToUniversalTime()) return false;
        if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(eku => eku.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"))) return false;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), pin);
    }

    private static bool ExactProperties(JsonElement element, params string[] names) =>
        element.ValueKind == JsonValueKind.Object && element.EnumerateObject().Count() == names.Length &&
        element.EnumerateObject().All(p => names.Contains(p.Name, StringComparer.Ordinal));

    private static bool Digest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static void Checkpoint(JsonElement checkpoint)
    {
        if (!ExactProperties(checkpoint, "revision", "publication_sha256") ||
            !checkpoint.GetProperty("revision").TryGetUInt64(out var revision) || revision == 0 ||
            checkpoint.GetProperty("publication_sha256").ValueKind != JsonValueKind.String ||
            !Digest(checkpoint.GetProperty("publication_sha256").GetString())) throw new InvalidDataException("Invalid checkpoint");
    }

    private static (string Nonce, string Action, byte[] Input) ParseRequest(JsonElement request)
    {
        if (request.ValueKind != JsonValueKind.Object || !request.TryGetProperty("action", out var a) || a.ValueKind != JsonValueKind.String ||
            !request.TryGetProperty("nonce", out var n) || n.ValueKind != JsonValueKind.String || !Digest(n.GetString()))
            throw new InvalidDataException("Invalid request");
        string nonce = n.GetString()!, action = a.GetString()!;
        if (action == "read" && ExactProperties(request, "action", "nonce"))
            return (nonce, action, JsonSerializer.SerializeToUtf8Bytes(new { action }));
        if (action != "advance" || !ExactProperties(request, "action", "nonce", "expected", "history"))
            throw new InvalidDataException("Invalid request");
        var expected = request.GetProperty("expected");
        Checkpoint(expected);
        var history = request.GetProperty("history");
        if (history.ValueKind != JsonValueKind.Array || history.GetArrayLength() is < 2 or > 256) throw new InvalidDataException("Invalid history");
        foreach (var item in history.EnumerateArray())
        {
            if (!ExactProperties(item, "document", "signature") || item.GetProperty("document").ValueKind != JsonValueKind.Array ||
                item.GetProperty("signature").ValueKind != JsonValueKind.Array || item.GetProperty("document").GetArrayLength() is < 1 or > 5242880 ||
                item.GetProperty("signature").GetArrayLength() != 64) throw new InvalidDataException("Invalid publication");
            foreach (var octet in item.GetProperty("document").EnumerateArray().Concat(item.GetProperty("signature").EnumerateArray()))
                if (!octet.TryGetByte(out _)) throw new InvalidDataException("Invalid publication");
        }
        byte[] input = JsonSerializer.SerializeToUtf8Bytes(new { action, request = new { expected, history } });
        if (input.Length > 16 * 1024 * 1024) throw new InvalidDataException("History too large");
        return (nonce, action, input);
    }

    private static object ParseResponse(string nonce, string action, JsonElement response)
    {
        if (action == "read") { Checkpoint(response); return new { nonce, checkpoint = response.Clone() }; }
        if (!ExactProperties(response, "checkpoint", "advanced") || response.GetProperty("advanced").ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException("Invalid authority response");
        var checkpoint = response.GetProperty("checkpoint");
        Checkpoint(checkpoint);
        return new { nonce, checkpoint = checkpoint.Clone(), advanced = response.GetProperty("advanced").GetBoolean() };
    }
}
