using System.Diagnostics;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record IngressRole(string Id, string Service, string Display, string Mode, string CheckMode);
    private static readonly IngressRole[] IngressRoles =
    [
        new("relay", "KermariaVpnTcpIngress", "Kermaria VPN TCP Ingress", "--ingress-service", "--check-ingress-config"),
        new("observation", "KermariaVpnIngressObservation", "Kermaria VPN Ingress Observation", "--observation-service", "--check-observation-config")
    ];
    private sealed record IngressInput(string? ConfigPath, string? ConfigSha256, string? ManifestSha256, string? Reason);
    private sealed record IngressOwner(string Schema, string OperationId, string Role, string Command,
        string ConfigSha256, string ManifestSha256);
    private static readonly SemaphoreSlim IngressOperationSlots = new(2, 2);
    private static readonly string[] IngressChildEnvironmentPrefixes = ["DOTNET_", "CORECLR_", "COR_", "COMPlus_", "KVPN_"];
    private static readonly JsonSerializerOptions IngressJson = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static string IngressRoot(string root, IngressRole role) => Path.Combine(root, "ingress-provision", role.Id);
    private static string IngressConfig(string root, IngressRole role) => Path.Combine(IngressRoot(root, role), "config.json");
    private static string IngressMarker(string root, IngressRole role) => Path.Combine(IngressRoot(root, role), "ownership.json");
    private static string IngressHostPath() => Path.Combine(
        Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory)) ??
        throw new Refusal("release_unavailable"), "host", "Kermaria.ServerProduction.Host.exe");

    private static string IngressCommand(IngressRole role, string host, string config, string digest)
    {
        if (!Local(host) || !Local(config) || !Digest(digest) ||
            host.Any(c => c == '"' || char.IsControl(c)) || config.Any(c => c == '"' || char.IsControl(c)))
            throw new Refusal("invalid_ingress_command");
        return $"\"{host}\" {role.Mode} --config \"{config}\" --config-sha256 {digest}";
    }

    private static void IngressAudit(string root, IngressRole role, string id, string operation,
        string phase, string actor, string reason)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || actor.Any(char.IsControl))
            throw new Refusal("invalid_actor");
        Write(Path.Combine(root, $"ingress-provision-{id}-{phase}.json"), JsonSerializer.SerializeToUtf8Bytes(new
        {
            operationId = id, role = role.Id, operation, phase, actor, reason, at = DateTimeOffset.UtcNow
        }));
    }

    private static async Task<IngressInput> ReadIngressInput(HttpContext context)
    {
        const int limit = 8192;
        if (!context.Request.HasJsonContentType() || context.Request.ContentLength is null or < 1 or > limit)
            throw new Refusal("invalid_request");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var body = new byte[(int)context.Request.ContentLength.Value];
        await context.Request.Body.ReadExactlyAsync(body, deadline.Token);
        using var json = JsonDocument.Parse(body);
        ConfigurationStore.Unique(json.RootElement);
        var input = json.Deserialize<IngressInput>(IngressJson) ?? throw new Refusal("invalid_request");
        if (string.IsNullOrWhiteSpace(input.Reason) || input.Reason.Length > 1024 || input.Reason.Any(char.IsControl))
            throw new Refusal("reason_required");
        return input;
    }

    [SupportedOSPlatform("windows")]
    private static FileStream LockIngressRole(string root, IngressRole role)
    {
        var parent = Path.Combine(root, "ingress-provision");
        var directory = IngressRoot(root, role);
        StorageSecurity.EnsurePrivateDirectory(parent, machineOwned: true);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        var path = Path.Combine(directory, "operation.lock");
        StorageSecurity.VerifyFileIfPresent(path, true);
        try
        {
            return new FileInfo(path).Create(FileMode.OpenOrCreate, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.None, StorageSecurity.CreateMachineCredentialSecurity());
        }
        catch (IOException error) when ((error.HResult & 0xffff) is 32 or 33)
        {
            throw new Refusal("operation_in_progress");
        }
    }

    private static void WriteIngressAtomic(string path, byte[] bytes, bool overwrite = false)
    {
        var draft = Path.Combine(Path.GetDirectoryName(path)!, "." + Guid.NewGuid().ToString("N") + ".pending");
        Write(draft, bytes);
        try { File.Move(draft, path, overwrite); }
        finally { if (File.Exists(draft)) File.Delete(draft); }
    }

    private sealed class IngressPayloadLease(Payload payload, List<FileStream> files) : IDisposable
    {
        public Payload Payload { get; } = payload;
        public void Dispose() { foreach (var file in files) file.Dispose(); }
    }

    private static IngressPayloadLease VerifyIngressPayload()
    {
        var payload = VerifyPayload();
        var root = Path.GetDirectoryName(payload.Manifest)!;
        var locked = new List<FileStream>();
        FileStream Open(string relative)
        {
            var path = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
            StorageSecurity.Verify(path, false);
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            locked.Add(stream);
            return stream;
        }
        try
        {
            var manifest = Open("manifest.json");
            if (!Equal(Convert.ToHexString(SHA256.HashData(manifest)), payload.ManifestHash))
                throw new Refusal("payload_changed");
            manifest.Position = 0;
            using var doc = JsonDocument.Parse(manifest);
            var entries = doc.RootElement.GetProperty("files").EnumerateArray()
                .Select(entry => (Path: entry.GetProperty("path").GetString(), Entry: entry))
                .Where(entry => entry.Path is not null && entry.Path.StartsWith("host/", StringComparison.Ordinal))
                .ToDictionary(entry => entry.Path!, entry => entry.Entry, StringComparer.OrdinalIgnoreCase);
            string[] required =
            [
                "host/Kermaria.ServerProduction.Host.exe", "host/Kermaria.ServerProduction.Host.dll",
                "host/Kermaria.ServerProduction.Host.deps.json", "host/Kermaria.ServerProduction.Host.runtimeconfig.json",
                "host/Kermaria.TcpIngress.dll"
            ];
            if (entries.Count > 4096 || required.Any(relative => !entries.ContainsKey(relative)))
                throw new Refusal("ingress_payload_unavailable");
            var applicationFiles = new HashSet<string>(
                required.Where(relative => !relative.EndsWith(".json", StringComparison.Ordinal)),
                StringComparer.OrdinalIgnoreCase);
            var pending = new Stack<DirectoryInfo>();
            pending.Push(new DirectoryInfo(Path.Combine(root, "host")));
            int directories = 0;
            while (pending.TryPop(out var directory))
            {
                if (++directories > 4096) throw new Refusal("ingress_payload_unavailable");
                StorageSecurity.Verify(directory.FullName, false);
                foreach (var item in directory.EnumerateFileSystemInfos())
                {
                    if ((item.Attributes & FileAttributes.ReparsePoint) != 0)
                        throw new Refusal("ingress_payload_redirected");
                    if (item is DirectoryInfo subdirectory)
                    {
                        pending.Push(subdirectory);
                        continue;
                    }
                    var relative = Path.GetRelativePath(root, item.FullName).Replace('\\', '/');
                    if (!entries.Remove(relative, out var entry))
                        throw new Refusal("unmanifested_ingress_file");
                    var file = Open(relative);
                    if (file.Length != entry.GetProperty("bytes").GetInt64() ||
                        !Equal(Convert.ToHexString(SHA256.HashData(file)), entry.GetProperty("sha256").GetString() ?? ""))
                        throw new Refusal("payload_changed");
                    if (applicationFiles.Contains(relative))
                    {
                        file.Position = 0;
                        UpdatePackageAuthenticode.Verify(file.Name, file, payload.Signer);
                    }
                }
            }
            if (entries.Count != 0) throw new Refusal("ingress_payload_unavailable");
            return new IngressPayloadLease(payload, locked);
        }
        catch
        {
            foreach (var file in locked) file.Dispose();
            throw;
        }
    }

    private static async Task CheckIngressConfig(Payload payload, IngressRole role, string config, string digest)
    {
        var start = new ProcessStartInfo(payload.Host)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(payload.Host)!
        };
        foreach (var key in start.Environment.Keys.Where(key =>
            IngressChildEnvironmentPrefixes.Any(prefix => key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))).ToArray())
            start.Environment.Remove(key);
        foreach (var argument in new[] { role.CheckMode, "--config", config, "--config-sha256", digest })
            start.ArgumentList.Add(argument);
        using var child = Process.Start(start) ?? throw new Refusal("ingress_check_unavailable");
        var discard = Task.WhenAll(child.StandardOutput.BaseStream.CopyToAsync(Stream.Null),
            child.StandardError.BaseStream.CopyToAsync(Stream.Null));
        try
        {
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));
            await discard.WaitAsync(TimeSpan.FromSeconds(2));
        }
        catch (System.TimeoutException)
        {
            try { child.Kill(true); } catch (Exception error) when (Known(error)) { }
            throw new Refusal("ingress_check_timeout");
        }
        if (child.ExitCode != 0) throw new Refusal("ingress_config_rejected");
    }

    private static IngressOwner? FindIngressOwner(string root, IngressRole role)
    {
        var marker = IngressMarker(root, role);
        if (!File.Exists(marker)) return null;
        using var json = JsonDocument.Parse(Read(marker, 8192, true));
        ConfigurationStore.Unique(json.RootElement);
        var owner = json.Deserialize<IngressOwner>(IngressJson);
        if (owner is null || owner.Schema != "kermaria-ingress-ownership-v1" || owner.Role != role.Id ||
            !Guid.TryParseExact(owner.OperationId, "N", out _) || !Digest(owner.ConfigSha256) || !Digest(owner.ManifestSha256) ||
            owner.Command != IngressCommand(role, IngressHostPath(), IngressConfig(root, role), owner.ConfigSha256))
            throw new Refusal("ingress_ownership_invalid");
        return owner;
    }

    [SupportedOSPlatform("windows")]
    private static ServiceControllerStatus IngressState(IngressRole role, IngressOwner owner)
    {
        AssertService(owner.Command, role.Service, exact: true);
        using var service = new ServiceController(role.Service);
        return service.Status;
    }

    private static string ReviewedIngressPath(IngressInput input)
    {
        if (input.ConfigPath is not { } path || !Local(path) || path.Any(c => c == '"' || char.IsControl(c)))
            throw new Refusal("ingress_config_path_required");
        return path;
    }

    // Inspect the exact administrator-supplied bytes independently of the Host's full validation.
    // The Host remains responsible for the relay schema and runtime admission enforcement.
    private static void CheckIngressVipAuthority(string root, IngressRole role, byte[] bytes)
    {
        if (role.Id != "relay") return;
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        ConfigurationStore.Unique(json.RootElement);
        if (json.RootElement.ValueKind != JsonValueKind.Object ||
            !json.RootElement.TryGetProperty("listenAddress", out var addressValue) ||
            addressValue.ValueKind != JsonValueKind.String ||
            !IPAddress.TryParse(addressValue.GetString(), out var address))
            throw new Refusal("ingress_config_rejected");
        bool supplied = json.RootElement.TryGetProperty("vipAuthority", out var authority) &&
            authority.ValueKind != JsonValueKind.Null;
        var ha = ConfigurationStore.IsHaManaged(root) ? CommercialHaConfiguration.Load(root) : null;
        var vip = ha?.IngressVip;
        bool targetsVip = vip is not null && (address.Equals(IPAddress.Parse(vip.ServiceAddress)) ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.IsIPv4MappedToIPv6 && address.MapToIPv4().Equals(IPAddress.Parse(vip.ServiceAddress)));
        if (!targetsVip && !supplied) return;
        if (ha is null || vip is null || !address.Equals(IPAddress.Parse(vip.ServiceAddress)) ||
            !supplied || authority.ValueKind != JsonValueKind.Object)
            throw new Refusal("ingress_vip_authority_required");
        if (!authority.TryGetProperty("authorityDirectory", out var directory) || directory.ValueKind != JsonValueKind.String ||
            !string.Equals(directory.GetString(), ConfigurationStore.AuthorityDirectory(root), StringComparison.OrdinalIgnoreCase) ||
            !authority.TryGetProperty("clusterId", out var cluster) || cluster.ValueKind != JsonValueKind.String ||
            cluster.GetString() != ha.Topology.ClusterId ||
            !authority.TryGetProperty("generation", out var generation) || !generation.TryGetUInt64(out var generationValue) ||
            generationValue != ha.Topology.Generation ||
            !authority.TryGetProperty("localNode", out var node) || node.ValueKind != JsonValueKind.String ||
            node.GetString() != ha.Topology.LocalNode ||
            !authority.TryGetProperty("prefixLength", out var prefix) || !prefix.TryGetInt32(out var prefixValue) ||
            prefixValue != vip.PrefixLength)
            throw new Refusal("ingress_vip_authority_mismatch");
    }

    internal static IDisposable GuardExistingRelayForVip(string root)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var role = IngressRoles.Single(role => role.Id == "relay");
        FileStream? guard = null;
        try
        {
            guard = LockIngressRole(root, role);
            if (Exists(role.Service))
            {
                var owner = FindIngressOwner(root, role) ?? throw new Refusal("ingress_ownership_missing");
                AssertService(owner.Command, role.Service, exact: true);
                var bytes = Read(IngressConfig(root, role), 65536, true);
                if (!Equal(Hash(bytes), owner.ConfigSha256)) throw new Refusal("ingress_owned_config_changed");
                CheckIngressVipAuthority(root, role, bytes);
            }
            return guard;
        }
        catch (Exception error)
        {
            guard?.Dispose();
            if (error is Refusal) throw new InvalidOperationException("Existing ingress relay is not verified for the VIP.", error);
            throw;
        }
    }

    private static async Task<IResult> PrepareIngress(string root, IngressRole role, IngressInput input)
    {
        if (input.ConfigSha256 is not null || input.ManifestSha256 is not null)
            throw new Refusal("invalid_request");
        var path = ReviewedIngressPath(input);
        var bytes = Read(path, 65536, true);
        var hash = Hash(bytes);
        CheckIngressVipAuthority(root, role, bytes);
        using var lease = VerifyIngressPayload();
        await CheckIngressConfig(lease.Payload, role, path, hash);
        return Results.Json(new { role = role.Id, configSha256 = hash,
            manifestSha256 = lease.Payload.ManifestHash, configurationValidated = true });
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IResult> RegisterIngress(string root, IngressRole role, IngressInput input, string actor)
    {
        var bytes = Read(ReviewedIngressPath(input), 65536, true);
        var hash = Hash(bytes);
        if (!Equal(hash, input.ConfigSha256!)) throw new Refusal("ingress_review_changed");
        CheckIngressVipAuthority(root, role, bytes);
        using var lease = VerifyIngressPayload();
        var payload = lease.Payload;
        if (!Equal(payload.ManifestHash, input.ManifestSha256!)) throw new Refusal("ingress_review_changed");
        await CheckIngressConfig(payload, role, ReviewedIngressPath(input), hash);
        var config = IngressConfig(root, role);
        var command = IngressCommand(role, payload.Host, config, hash);
        if (command != IngressCommand(role, IngressHostPath(), config, hash))
            throw new Refusal("ingress_host_path_changed");
        var current = FindIngressOwner(root, role);
        bool installed = Exists(role.Service);
        if (current is not null && (!Equal(current.ConfigSha256, hash) || current.Command != command))
            throw new Refusal("ingress_ownership_conflict");
        if (current is null && (installed || File.Exists(config))) throw new Refusal("existing_ingress_service_or_config");
        var rebind = current is not null && !Equal(current.ManifestSha256, payload.ManifestHash);
        if (installed && IngressState(role, current!) != ServiceControllerStatus.Stopped && rebind)
            throw new Refusal("ingress_not_stopped");

        var id = Guid.NewGuid().ToString("N");
        IngressAudit(root, role, id, "register", "prepared", actor, input.Reason!);
        var owner = current ?? new IngressOwner("kermaria-ingress-ownership-v1", id, role.Id, command, hash, payload.ManifestHash);
        if (current is null)
            WriteIngressAtomic(IngressMarker(root, role), JsonSerializer.SerializeToUtf8Bytes(owner, IngressJson));
        if (!File.Exists(config) && !installed) WriteIngressAtomic(config, bytes);
        var ownedBytes = Read(config, 65536, true);
        if (!Equal(Hash(ownedBytes), owner.ConfigSha256))
            throw new Refusal("ingress_owned_config_changed");
        CheckIngressVipAuthority(root, role, ownedBytes);
        if (!installed || rebind)
        {
            await CheckIngressConfig(payload, role, config, owner.ConfigSha256);
            if (rebind)
            {
                if (installed && IngressState(role, owner) != ServiceControllerStatus.Stopped)
                    throw new Refusal("ingress_not_stopped");
                owner = owner with { ManifestSha256 = payload.ManifestHash };
                WriteIngressAtomic(IngressMarker(root, role), JsonSerializer.SerializeToUtf8Bytes(owner, IngressJson),
                    overwrite: true);
            }
            if (!installed) Create(command, role.Service, role.Display);
        }
        var state = IngressState(role, owner);
        IngressAudit(root, role, id, "register", "completed", actor, input.Reason!);
        return Results.Json(new { role = role.Id, operationId = id, serviceState = state.ToString(),
            owned = true, releaseRebound = rebind, registrationStartsService = false, vpnConnected = false });
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IResult> ChangeIngress(string root, IngressRole role, string action, IngressInput input, string actor)
    {
        var owner = FindIngressOwner(root, role) ?? throw new Refusal("ingress_ownership_missing");
        bool installed = Exists(role.Service);
        var state = installed ? IngressState(role, owner) : ServiceControllerStatus.Stopped;
        var config = IngressConfig(root, role);
        var id = Guid.NewGuid().ToString("N");
        IngressAudit(root, role, id, action, "prepared", actor, input.Reason!);
        if (action == "start")
        {
            if (!installed || state != ServiceControllerStatus.Stopped) throw new Refusal("ingress_not_stopped");
            using var lease = VerifyIngressPayload();
            if (!Equal(lease.Payload.ManifestHash, owner.ManifestSha256))
                throw new Refusal("ingress_release_changed");
            var bytes = Read(config, 65536, true);
            if (!Equal(Hash(bytes), owner.ConfigSha256)) throw new Refusal("ingress_owned_config_changed");
            CheckIngressVipAuthority(root, role, bytes);
            await CheckIngressConfig(lease.Payload, role, config, owner.ConfigSha256);
            AssertService(owner.Command, role.Service, exact: true);
            using var service = new ServiceController(role.Service);
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
            state = ServiceControllerStatus.Running;
        }
        else if (action == "stop")
        {
            if (!installed) throw new Refusal("owned_service_missing");
            if (state != ServiceControllerStatus.Stopped)
            {
                using var service = new ServiceController(role.Service);
                if (state != ServiceControllerStatus.StopPending) service.Stop();
                await Wait(service, ServiceControllerStatus.Stopped);
            }
            state = ServiceControllerStatus.Stopped;
        }
        else
        {
            if (state != ServiceControllerStatus.Stopped) throw new Refusal("ingress_not_stopped");
            if (File.Exists(config) && !Equal(Hash(Read(config, 65536, true)), owner.ConfigSha256))
                throw new Refusal("ingress_owned_config_changed");
            if (installed) Delete(owner.Command, role.Service, exact: true);
            if (Exists(role.Service)) throw new Refusal("ingress_removal_pending");
            if (File.Exists(config)) File.Delete(config);
            File.Delete(IngressMarker(root, role));
        }
        IngressAudit(root, role, id, action, "completed", actor, input.Reason!);
        return Results.Json(new { role = role.Id, operationId = id,
            serviceState = action == "remove" ? "Absent" : state.ToString(), runtimeVerified = false, vpnConnected = false });
    }

    internal static void MapIngressProvisioning(WebApplication app, string root, Func<string> actor)
    {
        MapIngressPreference(app, root, actor);
        MapIngressRuntime(app, root);
        foreach (var role in IngressRoles)
        {
            string route = "/api/v1/engine-setup/ingress/" + role.Id;
            app.MapGet(route, () =>
            {
                if (!OperatingSystem.IsWindows())
                    return Results.Json(new { role = role.Id, serviceName = role.Service, serviceState = "Unavailable", owned = false });
                try
                {
                    var owner = FindIngressOwner(root, role);
                    bool installed = Exists(role.Service);
                    var state = installed ? owner is null ? "Unowned" : IngressState(role, owner).ToString()
                        : owner is null ? "Absent" : "Pending";
                    var config = IngressConfig(root, role);
                    bool configVerified = owner is not null && File.Exists(config) &&
                        Equal(Hash(Read(config, 65536, true)), owner.ConfigSha256);
                    return Results.Json(new { role = role.Id, serviceName = role.Service, serviceState = state,
                        owned = owner is not null, configVerified, runtimeVerified = false });
                }
                catch (Exception error) when (Known(error))
                {
                    return Results.Json(new { role = role.Id, serviceName = role.Service, serviceState = "Unverifiable", owned = false });
                }
            });
            foreach (string action in new[] { "prepare", "register", "start", "stop", "remove" })
            {
                app.MapPost(route + "/" + action, async (HttpContext context) =>
                {
                    try
                    {
                        if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                        var input = await ReadIngressInput(context);
                        if (action == "register")
                        {
                            _ = ReviewedIngressPath(input);
                            if (!Digest(input.ConfigSha256) || !Digest(input.ManifestSha256))
                                throw new Refusal("ingress_review_required");
                        }
                        else if (action != "prepare" &&
                            (input.ConfigPath is not null || input.ConfigSha256 is not null || input.ManifestSha256 is not null))
                            throw new Refusal("invalid_request");
                        if (!IngressOperationSlots.Wait(0)) throw new Refusal("operation_in_progress");
                        try
                        {
                            if (action == "prepare") return await PrepareIngress(root, role, input);
                            using var guard = LockIngressRole(root, role);
                            return action == "register" ? await RegisterIngress(root, role, input, actor())
                                : await ChangeIngress(root, role, action, input, actor());
                        }
                        finally { IngressOperationSlots.Release(); }
                    }
                    catch (Exception error) when (Known(error))
                    {
                        return Results.Conflict(new { role = role.Id,
                            reason = error is Refusal ? error.Message : "ingress_operation_failed" });
                    }
                });
            }
        }
    }
}
