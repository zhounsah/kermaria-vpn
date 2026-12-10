using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Kermaria.Configuration;

internal static class CommercialIpsecRuntime
{
    internal sealed record Activation(string ConfigurationJson, string? Psk);
    private sealed record CommandRequest(string OrganizationId, string ConfigurationSha256);
    private sealed record Observation(string TunnelId, string ConfigurationSha256, string State, long? UptimeSeconds = null, string? BytesIn = null, string? BytesOut = null);
    private sealed record Snapshot(bool Available, string? OwnerNode, Observation[] Tunnels, string? Error = null);
    private sealed record Connection(string OrganizationId, string Host, int Port, string User, string IdentityFile,
        string KnownHostsFile, string[] Nodes);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    internal static void Map(WebApplication app, string root, Func<string> actor, Func<string?, bool> organizationExists,
        Func<string, string, string, Activation?> activation, Func<byte[], CancellationToken, Task<byte[]>> authority, bool standalone)
    {
        bool packaged = !standalone && OperatingSystem.IsWindows() && WindowsPackagedSiteDaemon.IsPackaged &&
            !ConfigurationStore.IsHaManaged(root) && WindowsHaStorage.Settings(root) is null && WindowsHaStorage.Ownership(root, null) is null;
        var windows = new WindowsLocalIpsecRuntime(root, authority, packaged);
        if (windows.OwnedByConsole(standalone))
            app.Lifetime.ApplicationStarted.Register(() => _ = windows.RestoreAsync(app.Lifetime.ApplicationStopping));
        if (packaged) app.Lifetime.ApplicationStopping.Register(windows.ShutdownPackaged);
        app.MapGet("/api/v1/site-to-site/runtime", async (string organizationId, HttpContext context) =>
        {
            if (!organizationExists(organizationId)) return Results.NotFound();
            try
            {
                if (windows.OwnedByConsole(standalone) && windows.Handles(organizationId))
                    return Results.Json(await windows.StatusAsync(organizationId, context.RequestAborted));
                var connection = Find(root, organizationId);
                if (connection is null) return Results.Json(Unavailable("appliance_unconfigured"));
                using var response = await Invoke(connection, new { operation = "status", organization_id = organizationId }, TimeSpan.FromSeconds(35), context.RequestAborted);
                return Results.Json(ReadSnapshot(response.RootElement, connection));
            }
            catch (Exception error) when (Known(error, context.RequestAborted))
            {
                return Results.Json(Unavailable("appliance_unavailable"));
            }
        });

        app.MapPost("/api/v1/site-to-site/runtime/{tunnelId}/{action}", async (string tunnelId, string action, HttpContext context) =>
        {
            if (!TunnelId(tunnelId) || action is not ("activate" or "deactivate") || !context.Request.HasJsonContentType() ||
                context.Request.ContentLength is null or < 1 or > 4096) return Results.BadRequest();
            using var doc = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted);
            ConfigurationStore.Unique(doc.RootElement);
            var request = doc.Deserialize<CommandRequest>(Json);
            if (request is null || !Digest(request.ConfigurationSha256)) return Results.BadRequest();
            if (!organizationExists(request.OrganizationId)) return Results.NotFound();
            string reason = CommercialAuditReason.Read(context);
            var operationId = Guid.NewGuid().ToString("N");
            try
            {
                if (windows.OwnedByConsole(standalone) && windows.Handles(request.OrganizationId))
                {
                    async Task<IResult> ChangeLocal()
                    {
                        var current = action == "activate" ? activation(request.OrganizationId, tunnelId, request.ConfigurationSha256) : null;
                        if (action == "activate" && current is null) return Results.Conflict(new { error = "draft_changed" });
                        if (current?.Psk is { } secret && reason.Contains(secret, StringComparison.Ordinal)) return Results.BadRequest();
                        string localAdministrator = actor();
                        Audit(root, operationId, "requested", localAdministrator, reason, request, tunnelId, action, null);
                        await windows.ChangeAsync(request.OrganizationId, tunnelId, request.ConfigurationSha256, action, current, context.RequestAborted);
                        Audit(root, operationId, "accepted", localAdministrator, reason, request, tunnelId, action, null);
                        return Results.Json(new { accepted = true });
                    }
                    return await RunLocalIpsecChange(action, ChangeLocal, context.RequestAborted);
                }
                var connection = Find(root, request.OrganizationId);
                if (connection is null) return Results.Json(new { error = "appliance_unconfigured" }, statusCode: 503);
                object payload = new { operation = action, organization_id = request.OrganizationId, tunnel_id = tunnelId, configuration_sha256 = request.ConfigurationSha256 };
                if (action == "activate")
                {
                    var saved = activation(request.OrganizationId, tunnelId, request.ConfigurationSha256);
                    if (saved is null) return Results.Conflict(new { error = "draft_changed" });
                    if (saved.Psk is { } psk && reason.Contains(psk, StringComparison.Ordinal)) return Results.BadRequest();
                    payload = new { operation = action, organization_id = request.OrganizationId, tunnel_id = tunnelId,
                        configuration_sha256 = request.ConfigurationSha256, configuration_json = saved.ConfigurationJson, psk = saved.Psk };
                }
                string administrator = actor();
                Audit(root, operationId, "requested", administrator, reason, request, tunnelId, action, null);
                using var reply = await Invoke(connection, payload, TimeSpan.FromSeconds(90), context.RequestAborted);
                if (reply.RootElement.TryGetProperty("accepted", out var accepted) && accepted.ValueKind == JsonValueKind.True)
                {
                    Audit(root, operationId, "accepted", administrator, reason, request, tunnelId, action, null);
                    return Results.Json(new { accepted = true });
                }
                string fault = DeviceError(reply.RootElement);
                Audit(root, operationId, "refused", administrator, reason, request, tunnelId, action, fault);
                int status = fault is "tunnel_not_authorized" or "deactivate_old_revision_first" or "configuration_hash_mismatch" ? 409 : 503;
                return Results.Json(new { error = fault }, statusCode: status);
            }
            catch (WindowsLocalIpsecRuntime.Refusal error)
            {
                Audit(root, operationId, "refused", actor(), reason, request, tunnelId, action, error.Code);
                return Results.Conflict(new { error = error.Code });
            }
            catch (CommercialPolicyAuthoringApi.LocalIpsecPolicyExpiredException)
            {
                const string code = "site_ipsec_policy_expired";
                return ExpiredPolicyRefusal(() => Audit(root, operationId, "refused", actor(), reason, request, tunnelId, action, code));
            }
            catch (CommercialPolicyAuthoringApi.LocalIpsecPolicyUnconfirmedException)
            {
                const string code = "site_ipsec_policy_not_applied";
                return UnconfirmedPolicyRefusal(() => Audit(root, operationId, "refused", actor(), reason, request, tunnelId, action, code));
            }
            catch (Exception error) when (Known(error, context.RequestAborted))
            {
                // The request audit remains durable if SSH went away before a receipt.
                return Results.Json(new { error = "appliance_command_unconfirmed" }, statusCode: 503);
            }
        });
    }

    internal static IResult ExpiredPolicyRefusal(Action audit)
    {
        audit();
        return Results.Conflict(new { error = "site_ipsec_policy_expired" });
    }

    internal static IResult UnconfirmedPolicyRefusal(Action audit)
    {
        audit();
        return Results.Conflict(new { error = "site_ipsec_policy_not_applied" });
    }

    // Stop remains available while a policy operation is in progress.
    internal static Task<IResult> RunLocalIpsecChange(string action, Func<Task<IResult>> operation, CancellationToken stop) => action switch
    {
        "activate" => EngineProvisionApi.WithEnginePolicyGate(operation, stop),
        "deactivate" => operation(),
        _ => throw new ArgumentException("Invalid site IPsec action", nameof(action))
    };

    private static Connection? Find(string root, string organization)
    {
        string path = Path.Combine(root, "site-to-site-appliances.json");
        if (!File.Exists(path)) return null;
        StorageSecurity.Verify(path, true);
        using var file = File.OpenRead(path);
        if (file.Length is < 1 or > 65536) throw new InvalidDataException("Invalid IPsec appliance registration size");
        using var doc = JsonDocument.Parse(file);
        ConfigurationStore.Unique(doc.RootElement);
        var entries = doc.Deserialize<Connection[]>(Json) ?? throw new InvalidDataException("Invalid IPsec appliance registration");
        if (entries.Length > 64 || entries.Any(x => x is null) || entries.Select(x => x.OrganizationId).Distinct(StringComparer.Ordinal).Count() != entries.Length)
            throw new InvalidDataException("Invalid IPsec appliance registry");
        var entry = entries.SingleOrDefault(x => x.OrganizationId == organization);
        if (entry is null) return null;
        bool SafeFile(string path) => Path.IsPathFullyQualified(path) && Path.GetFullPath(path).StartsWith(Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
            !path.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'' or '%');
        if (entry.Host is not {Length: > 0 and <= 253} || !Regex.IsMatch(entry.Host, @"\A[A-Za-z0-9][A-Za-z0-9.-]*\z", RegexOptions.CultureInvariant) ||
            entry.User is not {Length: > 0 and <= 32} || !Regex.IsMatch(entry.User, @"\A[a-z_][a-z0-9_-]*\z", RegexOptions.CultureInvariant) ||
            entry.Port is < 1 or > 65535 || entry.Nodes is not { Length: 2 } || entry.Nodes.Distinct(StringComparer.Ordinal).Count() != 2 || entry.Nodes.Any(x => !ProductConfiguration.Id(x)) ||
            !SafeFile(entry.IdentityFile) || !SafeFile(entry.KnownHostsFile)) throw new InvalidDataException("Invalid IPsec appliance registration");
        StorageSecurity.Verify(entry.IdentityFile, true);
        StorageSecurity.Verify(entry.KnownHostsFile, true);
        return entry;
    }

    private static Task<JsonDocument> Invoke(Connection entry, object body, TimeSpan timeout, CancellationToken requestAborted) =>
        InvokePinnedSsh(entry.Host, entry.Port, entry.User, entry.IdentityFile, entry.KnownHostsFile,
            "kermaria-ipsec", subsystem: true, body, null, timeout, requestAborted);

    internal static async Task<JsonDocument> InvokePinnedSsh(string host, int port, string user, string identityFile,
        string knownHostsFile, string command, bool subsystem, object body, JsonSerializerOptions? serialization,
        TimeSpan timeout, CancellationToken requestAborted)
    {
        if (!OperatingSystem.IsWindows()) throw new InvalidDataException("Windows OpenSSH management transport required");
        string executable = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        string[] args = ["-F", "none", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=none",
            "-o", $"UserKnownHostsFile={knownHostsFile}", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "RequestTTY=no", "-o", "UpdateHostKeys=no",
            "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none", "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
            "-i", identityFile, "-p", port.ToString(System.Globalization.CultureInfo.InvariantCulture)];
        foreach (string argument in args) start.ArgumentList.Add(argument);
        if (subsystem) start.ArgumentList.Add("-s");
        start.ArgumentList.Add($"{user}@{host}");
        start.ArgumentList.Add(command);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(requestAborted);
        deadline.CancelAfter(timeout);
        var stop = deadline.Token;
        using var process = Process.Start(start) ?? throw new IOException("SSH process unavailable");
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(body, serialization);
        try
        {
            if (payload.Length > 65536) throw new InvalidDataException("Oversized IPsec control request");
            var output = ReadReply(process.StandardOutput.BaseStream, stop);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, stop);
            await process.StandardInput.BaseStream.WriteAsync(payload, stop);
            process.StandardInput.Close();
            var reply = await output;
            await Task.WhenAll(stderr, process.WaitForExitAsync(stop));
            if (process.ExitCode != 0) throw new IOException("SSH request failed");
            return JsonDocument.Parse(reply);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }

    private static async Task<byte[]> ReadReply(Stream input, CancellationToken stop)
    {
        byte[] block = new byte[4096];
        using var buffer = new MemoryStream();
        int count;
        while ((count = await input.ReadAsync(block, stop)) > 0)
        {
            if (buffer.Length + count > 131072) throw new InvalidDataException("Oversized IPsec appliance response");
            buffer.Write(block, 0, count);
        }
        return buffer.ToArray();
    }

    private static Snapshot ReadSnapshot(JsonElement value, Connection registration)
    {
        ConfigurationStore.Unique(value);
        if (!value.TryGetProperty("available", out var available) || available.ValueKind != JsonValueKind.True)
            return Unavailable(DeviceError(value));
        var snapshot = value.Deserialize<Snapshot>(Json) ?? throw new InvalidDataException("IPsec observation missing");
        if (snapshot.OwnerNode is null || !registration.Nodes.Contains(snapshot.OwnerNode, StringComparer.Ordinal) || snapshot.Tunnels is not { Length: <= 64 } ||
            snapshot.Tunnels.Any(item => item is null || !TunnelId(item.TunnelId) || !Digest(item.ConfigurationSha256) || item.UptimeSeconds is < 0 ||
                !Counter(item.BytesIn) || !Counter(item.BytesOut) || item.State is not ("inactive" or "negotiating" or "established" or "partial" or "unavailable")) ||
            snapshot.Tunnels.Select(item => item.TunnelId).Distinct(StringComparer.Ordinal).Count() != snapshot.Tunnels.Length)
            throw new InvalidDataException("Invalid IPsec observation");
        return snapshot;
    }

    private static bool Counter(string? value) => value is null || value is { Length: > 0 and <= 40 } && value.All(char.IsAsciiDigit);
    private static bool Digest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static bool TunnelId(string? id) => id is { Length: > 0 and <= 48 } && char.IsAsciiLetterOrDigit(id[0]) && id.All(x => char.IsAsciiLetterOrDigit(x) || x is '-' or '_');
    private static Snapshot Unavailable(string fault) => new(false, null, [], fault);
    private static bool Known(Exception error, CancellationToken stopped) => error is InvalidDataException or IOException or JsonException or
        InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or ArgumentException or
        FormatException or CryptographicException or KeyNotFoundException || error is OperationCanceledException && !stopped.IsCancellationRequested;
    private static string DeviceError(JsonElement value) => value.ValueKind == JsonValueKind.Object && value.TryGetProperty("error", out var field) &&
        field.ValueKind == JsonValueKind.String && field.GetString() is { Length: > 0 and <= 96 } fault && fault.All(c => c == '_' || c is >= 'a' and <= 'z') ? fault : "appliance_unavailable";

    private static void Audit(string root, string id, string stage, string actor, string reason, CommandRequest request, string tunnel, string action, string? error)
    {
        if (!ProductConfiguration.Id(actor)) throw new InvalidDataException("IPsec audit actor required");
        string folder = Path.Combine(root, "site-to-site-runtime-audit");
        StorageSecurity.EnsurePrivateDirectory(folder);
        string path = Path.Combine(folder, $"{id}.{stage}.json");
        using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        JsonSerializer.Serialize(output, new { id, stage, actor, reason, organizationId = request.OrganizationId, tunnelId = tunnel,
            action, configurationSha256 = request.ConfigurationSha256, error, at = DateTimeOffset.UtcNow }, Json);
        output.Flush(true);
    }
}
