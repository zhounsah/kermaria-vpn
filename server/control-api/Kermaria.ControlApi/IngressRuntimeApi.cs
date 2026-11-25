using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct IngressServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode,
            CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int level, out IngressServiceStatus status,
        uint size, out uint needed);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    private static int RunningIngressPid(IngressRole role)
    {
        // Only SCM_CONNECT and SERVICE_QUERY_STATUS; this path never opens a service for mutation.
        IntPtr manager = OpenSCManager(null, null, 0x0001), service = IntPtr.Zero;
        if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            service = OpenService(manager, role.Service, 0x0004);
            if (service == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<IngressServiceStatus>(), out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (status.ServiceType != 0x10 || status.CurrentState != 4 || status.ProcessId is 0 or > int.MaxValue)
                throw new Refusal("ingress_runtime_unavailable");
            return (int)status.ProcessId;
        }
        finally
        {
            if (service != IntPtr.Zero) CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
    }

    private sealed record IngressRuntimeConfig(IngressOwner Owner, string Digest, string[] BackendIds, bool DynamicPreference,
        string ConfiguredPreference);

    private static IngressRuntimeConfig ReadIngressRuntimeConfig(string root, IngressRole role)
    {
        var owner = FindIngressOwner(root, role) ?? throw new Refusal("ingress_ownership_missing");
        AssertService(owner.Command, role.Service, exact: true);
        var bytes = Read(IngressConfig(root, role), 65536, true);
        string digest = Hash(bytes).ToLowerInvariant();
        if (!Equal(digest, owner.ConfigSha256)) throw new Refusal("ingress_owned_config_changed");
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        ConfigurationStore.Unique(json.RootElement);
        var config = json.RootElement;
        if (config.ValueKind != JsonValueKind.Object || !config.TryGetProperty("backends", out var backends) ||
            backends.ValueKind != JsonValueKind.Array || backends.GetArrayLength() is < 1 or > 32)
            throw new Refusal("ingress_config_invalid");
        bool dynamicPreference = false;
        if (config.TryGetProperty("dynamicPreference", out var dynamicValue))
        {
            if (dynamicValue.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new Refusal("ingress_config_invalid");
            dynamicPreference = dynamicValue.GetBoolean();
        }
        var ids = new List<string>();
        foreach (var backend in backends.EnumerateArray())
        {
            if (backend.ValueKind != JsonValueKind.Object || !backend.TryGetProperty("id", out var id) ||
                id.ValueKind != JsonValueKind.String || id.GetString() is not { Length: > 0 and <= 128 } value ||
                string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) throw new Refusal("ingress_config_invalid");
            ids.Add(value);
        }
        if (ids.Distinct(StringComparer.Ordinal).Count() != ids.Count ||
            !config.TryGetProperty("preferredBackendId", out var preferred) || preferred.ValueKind != JsonValueKind.String ||
            preferred.GetString() is not { } preferredId || !ids.Contains(preferredId, StringComparer.Ordinal))
            throw new Refusal("ingress_config_invalid");
        return new(owner, digest, ids.ToArray(), dynamicPreference, preferredId);
    }

    private static async Task<byte[]?> ReadIngressRuntimeFrame(string digest, int pid, CancellationToken stop)
    {
        using var pipe = new NamedPipeClientStream(".", IngressRuntimeProtocol.PipeName(digest, pid),
            PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(stop);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid) || serverPid != (uint)pid)
            throw new Refusal("ingress_runtime_unavailable");
        await IngressRuntimeProtocol.WriteRequestAsync(pipe, stop);
        return await IngressRuntimeProtocol.ReadFrameAsync(pipe, stop);
    }

    private static void MapIngressRuntime(WebApplication app, string root)
    {
        app.MapGet("/api/v1/engine-setup/ingress/relay/runtime", async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(TimeSpan.FromSeconds(3));
                var role = IngressRoles.Single(r => r.Id == "relay");
                var config = ReadIngressRuntimeConfig(root, role);
                int pid = RunningIngressPid(role);
                using var process = Process.GetProcessById(pid);
                _ = process.Handle; // Retain a handle to this particular process until all checks complete.
                if (process.HasExited || !Equal(process.MainModule?.FileName ?? "", IngressHostPath()))
                    throw new Refusal("ingress_runtime_unavailable");
                byte[]? frame = await ReadIngressRuntimeFrame(config.Digest, pid, deadline.Token);
                if (frame is null) throw new Refusal("ingress_runtime_unavailable");
                if (process.HasExited || RunningIngressPid(role) != pid) throw new Refusal("ingress_runtime_unavailable");
                var after = ReadIngressRuntimeConfig(root, role);
                if (after.Owner != config.Owner || after.Digest != config.Digest ||
                    after.DynamicPreference != config.DynamicPreference || !after.BackendIds.SequenceEqual(config.BackendIds))
                    throw new Refusal("ingress_runtime_unavailable");
                deadline.Token.ThrowIfCancellationRequested();
                var status = IngressRuntimeProtocol.Parse(frame, config.Digest, config.BackendIds, DateTimeOffset.UtcNow);
                if (config.DynamicPreference
                    ? (status.PreferredBackendId is null) != (status.PreferenceRevision is null)
                    : status.PreferenceRevision is not null || status.PreferredBackendId != config.ConfiguredPreference)
                    throw new Refusal("ingress_runtime_unavailable");
                string scope = IngressPreferenceScope(role.Id, config.Owner.OperationId, config.Digest);
                return Results.Json(new { schema = status.SchemaVersion, scope, status.ConfigSha256, status.ObservedAtUtc,
                    status.ListenerBound, status.SelectionReady, status.PreferredBackendId, status.PreferenceRevision,
                    status.Backends }, IngressJson);
            }
            catch (Exception error) when (Known(error) || error is NotSupportedException)
            {
                return Results.Json(new { available = false }, statusCode: 503);
            }
        });
    }
}
