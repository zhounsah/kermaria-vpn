using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;
using Microsoft.Win32;

public static partial class EngineProvisionApi
{
    private const string NativeGatewayService = "KermariaVpnNativeGateway";
    private const string NativeGatewayExecutable = "native-gateway/Kermaria.NativeGateway.Host.exe";
    private sealed record NativeProtocolsInput(long ExpectedRevision, string[] EnabledProtocols, bool ExpectedRecipe = false);

    internal static void MapNativeGateway(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        const string route = "/api/v1/administration/native-gateway/protocols";
        app.MapGet(route, async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            if (!OperatingSystem.IsWindows()) return Results.Ok(new { state = "unavailable" });
            try
            {
                bool local = Exists(NativeGatewayService);
                var recipe = local ? null : NativeProtocolRecipe.Read(root, store);
                if (!local && recipe is null) return Results.Ok(new { state = "not_configured" });
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                var request = new NativeBackendRequest("protocols", Guid.NewGuid(), Guid.Empty);
                if (recipe is not null)
                    return Results.Ok(NativeProtocolSnapshot(await recipe.Call(request, TimeSpan.FromSeconds(5), deadline.Token), recipe: true));
                using var service = new ServiceController(NativeGatewayService);
                if (service.Status == ServiceControllerStatus.Stopped) return Results.Ok(new { state = "stopped" });
                var reply = await ReadOrChangeNativeProtocols(store, service, request, deadline.Token);
                return Results.Ok(NativeProtocolSnapshot(reply));
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Ok(new { state = "unavailable" }); }
        });
        app.MapPut(route, async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { error = "operation_in_progress" });
            try
            {
                if (!OperatingSystem.IsWindows() || !HasStandaloneRenewalAuthority(root, store))
                    return Results.Conflict(new { error = "native_gateway_unavailable" });
                var input = await TransitionBody<NativeProtocolsInput>(context);
                if (input.ExpectedRevision is < 1 or >= 9007199254740991 ||
                    !ValidNativeProtocolSet(input.EnabledProtocols))
                    return Results.BadRequest(new { error = "invalid_native_protocol_selection" });
                string administrator = actor();
                _ = SessionBinding(context, administrator);
                string reason = CommercialAuditReason.Read(context);
                bool local = Exists(NativeGatewayService);
                var recipe = local ? null : NativeProtocolRecipe.Read(root, store);
                if (input.ExpectedRecipe != (recipe is not null))
                    return Results.Conflict(new { error = "native-protocols-changed" });
                using var service = local ? new ServiceController(NativeGatewayService) : null;
                if (recipe is null && service?.Status != ServiceControllerStatus.Running)
                    return Results.Conflict(new { error = "native_gateway_unavailable" });
                Guid operation = Guid.NewGuid();
                Audit(root, operation.ToString("N"), recipe is null ? "native-protocols-requested" : "native-recipe-protocols-requested", administrator, reason);
                // An accepted durable change must be observed even if the tab closes.
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var request = new NativeBackendRequest("set-protocols", operation, Guid.Empty,
                    ExpectedProtocolRevision: input.ExpectedRevision, EnabledProtocols: input.EnabledProtocols);
                var reply = recipe is null
                    ? await ReadOrChangeNativeProtocols(store, service!, request, deadline.Token)
                    : await recipe.Call(request, TimeSpan.FromSeconds(15), deadline.Token);
                if (!reply.Success)
                    return Results.Conflict(new { error = reply.State is "native-protocols-changed" or "native-protocols-in-use"
                        or "native-protocol-not-provisioned" ? reply.State : "native_gateway_unavailable" });
                var selection = reply.ProtocolSelection!;
                if (!selection.Enabled.ToHashSet(StringComparer.Ordinal).SetEquals(input.EnabledProtocols) ||
                    selection.Revision < input.ExpectedRevision || selection.Revision > input.ExpectedRevision + 1)
                    return Results.Conflict(new { error = "native_protocol_selection_unconfirmed" });
                Audit(root, operation.ToString("N"), recipe is null ? "native-protocols-observed" : "native-recipe-protocols-observed", administrator, reason);
                return Results.Ok(NativeProtocolSnapshot(reply, recipe is not null));
            }
            catch (Exception error) when (Known(error) || error is FormatException)
            { return Results.Conflict(new { error = "native_protocol_selection_unconfirmed" }); }
            finally { Gate.Release(); }
        });
    }

    private static object NativeProtocolSnapshot(NativeBackendReply reply, bool recipe = false)
    {
        var selection = reply.ProtocolSelection;
        if (!reply.Success || selection is null) return new { state = "unavailable" };
        return new { state = "ready", revision = selection.Revision, provisioned = selection.Provisioned,
            enabled = selection.Enabled, canChange = selection.CanChange, recipe };
    }

    private static bool ValidNativeProtocolSet(string[]? values) => values is { Length: <= 3 } &&
        values.All(ManagedNativeContract.Protocol) && values.Distinct(StringComparer.Ordinal).Count() == values.Length;

    [SupportedOSPlatform("windows")]
    private static (NativeGatewayRuntimeConfig Configuration, string Binary) ReadVerifiedNativeGateway(ConfigurationStore store)
    {
        var package = VerifyPayload();
        string release = Path.GetDirectoryName(package.Manifest)!;
        string binary = Path.GetFullPath(Path.Combine(release, NativeGatewayExecutable));
        var manifest = JsonSerializer.Deserialize<JsonElement>(Read(package.Manifest, 67108864, false));
        var entries = manifest.GetProperty("files").EnumerateArray()
            .Where(file => file.GetProperty("path").GetString() == NativeGatewayExecutable).ToArray();
        if (entries.Length != 1) throw new Refusal("native_gateway_not_packaged");
        using var image = new FileStream(binary, FileMode.Open, FileAccess.Read, FileShare.Read);
        StorageSecurity.Verify(binary, false);
        UpdatePackageAuthenticode.Verify(binary, image, package.Signer);
        image.Position = 0;
        if (!Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(image)), entries[0].GetProperty("sha256").GetString()!))
            throw new Refusal("native_gateway_binary_changed");

        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + NativeGatewayService);
        string prefix = $"\"{binary}\" --config \"";
        if (key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string command ||
            !command.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !command.EndsWith('"'))
            throw new Refusal("native_gateway_service_identity_changed");
        string configPath = command[prefix.Length..^1];
        if (!Local(configPath) || configPath.Contains('"')) throw new Refusal("native_gateway_config_unavailable");
        AssertService(command, NativeGatewayService, exact: true);
        var configuration = ManagedNativeContract.Read<NativeGatewayRuntimeConfig>(Read(configPath, 65536, true));
        if (configuration.Schema != "kermaria-native-gateway-runtime-v1" || configuration.Mode != ManagedNativeContract.Mode ||
            configuration.PipeName is not { Length: > 0 and <= 128 } ||
            configuration.PipeName.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) ||
            !store.Read().Hubs.Any(hub => hub.Id == configuration.Hub && hub.OrganizationId == configuration.Organization))
            throw new Refusal("native_gateway_scope_changed");

        return (configuration, binary);
    }

    [SupportedOSPlatform("windows")]
    private static Process OpenVerifiedNativeGatewayProcess(ServiceController service, string binary)
    {
        if (!QueryServiceStatusEx(service.ServiceHandle.DangerousGetHandle(), 0, out var status,
                (uint)Marshal.SizeOf<IngressServiceStatus>(), out _) || status.CurrentState != 4 ||
            status.ServiceType != 0x10 || status.ProcessId is 0 or > int.MaxValue)
            throw new Refusal("native_gateway_unavailable");
        var process = Process.GetProcessById((int)status.ProcessId);
        try
        {
            _ = process.Handle;
            if (process.HasExited || !Equal(process.MainModule?.FileName ?? "", binary))
                throw new Refusal("native_gateway_service_identity_changed");
            return process;
        }
        catch { process.Dispose(); throw; }
    }

    [SupportedOSPlatform("windows")]
    internal static bool VerifyNativeBrokerGateway(ConfigurationStore store, ManagedNativeApiSettings settings,
        string organization, string hub, Microsoft.Win32.SafeHandles.SafePipeHandle pipe)
    {
        using var service = new ServiceController(NativeGatewayService);
        var (configuration, binary) = ReadVerifiedNativeGateway(store);
        if (configuration.Organization != organization || configuration.Hub != hub ||
            configuration.ServerName != settings.ServerName || configuration.PipeName != settings.PipeName ||
            configuration.ControlPort != settings.Port) return false;
        using var process = OpenVerifiedNativeGatewayProcess(service, binary);
        return GetNamedPipeServerProcessId(pipe, out uint serverPid) && serverPid == (uint)process.Id && !process.HasExited;
    }

    [SupportedOSPlatform("windows")]
    private static async Task<NativeBackendReply> ReadOrChangeNativeProtocols(ConfigurationStore store,
        ServiceController service, NativeBackendRequest request, CancellationToken stop)
    {
        var (configuration, binary) = ReadVerifiedNativeGateway(store);
        using var process = OpenVerifiedNativeGatewayProcess(service, binary);
        uint pid = (uint)process.Id;
        var response = await new ManagedNativePipeClient(configuration.PipeName).Call(request, stop,
            handle => !process.HasExited && GetNamedPipeServerProcessId(handle, out uint serverPid) && serverPid == pid);
        if (process.HasExited) throw new Refusal("native_gateway_unavailable");
        if (!response.Success) return response;
        var provisioned = configuration.EnabledProtocols ?? ["ikev2", "l2tp_ipsec", "wireguard"];
        VerifyProtocolSelection(response, configuration.ServerMachineId, configuration.Organization, configuration.Hub, provisioned);
        return response;
    }

    internal static void VerifyProtocolSelection(NativeBackendReply response, Guid machine, string organization, string hub, string[] provisioned)
    {
        var selection = response.ProtocolSelection;
        if (response.State != "ready" || selection is null || selection.Revision is < 1 or > 9007199254740991 ||
            selection.ServerMachineId != machine || selection.Organization != organization ||
            selection.Hub != hub || !ValidNativeProtocolSet(selection.Provisioned) ||
            !ValidNativeProtocolSet(selection.Enabled) || !selection.Provisioned.ToHashSet(StringComparer.Ordinal).SetEquals(provisioned) ||
            selection.Enabled.Except(provisioned, StringComparer.Ordinal).Any())
            throw new Refusal("native_protocol_selection_unconfirmed");
    }
}
