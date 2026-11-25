using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

// LAB ONLY. The caller must independently verify the guest SMBIOS UUID before invoking.
// Link ../ingress-runtime-scm/Scm.cs into the consuming project.
internal sealed class ProductServices : IAsyncDisposable
{
    private const string ManagementName = "KermariaVpnServerManagement";
    private const string IngressName = "KermariaVpnTcpIngress";
    private const string BaseAddress = "http://127.0.0.1:49477";
    private const string VipRoute = "/api/v1/ha/ingress-vip";
    private const string ConfigurationRoleRoute = "/api/v1/ha/configuration";
    private const string CoordinationRoute = "/api/v1/ha/coordination";
    private const string ConfigurationRoute = "/api/v1/configuration";
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    private readonly Scm management;
    private readonly string command;
    private readonly string executable;
    private readonly bool configurationAuthority;
    private readonly HttpClient http;
    private byte[]? token;
    private bool created;
    private bool disposed;
    internal string AuthorityDirectory { get; }
    internal int ManagementPid { get; private set; }
    internal DateTimeOffset? ManagementStartedUtc { get; private set; }
    internal string DataDirectory { get; }

    internal static bool ManagementAbsent()
    {
        using var service = new Scm(ManagementName);
        return !service.Exists();
    }

    private ProductServices(Scm management, string command, string executable, string data, bool configurationAuthority)
    {
        this.management = management;
        this.command = command;
        this.executable = executable;
        this.configurationAuthority = configurationAuthority;
        DataDirectory = data;
        AuthorityDirectory = ConfigurationStore.AuthorityDirectory(data);
        http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(BaseAddress), Timeout = Timeout.InfiniteTimeSpan };
    }

    internal static async Task<ProductServices> StartAsync(string root, string node, Guid run, Guid interfaceId,
        IPAddress proofIp, IPAddress peerProofIp, string localServerPin, string localClientPin,
        string peerServerPin, string peerClientPin, CancellationToken stop,
        bool configurationAuthority = false, bool partitionAuthority = false)
    {
        if (!OperatingSystem.IsWindows() || node is not ("a" or "b") || run == Guid.Empty || interfaceId == Guid.Empty ||
            configurationAuthority && partitionAuthority)
            throw new InvalidOperationException("Invalid LAB_ONLY scope.");
        using var identity = WindowsIdentity.GetCurrent();
        var fullRoot = Path.GetFullPath(root);
        var expectedRoot = Path.Combine(@"C:\LAB_ONLY", "KVP-VIP-HANDOFF-" + run.ToString("D"));
        if (!string.Equals(root, fullRoot, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(fullRoot, expectedRoot, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(fullRoot) ||
            Environment.MachineName != (node == "a" ? "KVP-SPEED8-CLI" : "KVP-WIN-GW") ||
            identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new InvalidOperationException("Prepared LAB_ONLY guest, run root and LocalSystem are required.");
        StorageSecurity.Verify(fullRoot, false);
        string expectedProof = node == "a" ? "198.18.90.2" : "198.18.90.1";
        string expectedPeer = node == "a" ? "198.18.90.1" : "198.18.90.2";
        if (!proofIp.Equals(IPAddress.Parse(expectedProof)) || !peerProofIp.Equals(IPAddress.Parse(expectedPeer)))
            throw new InvalidOperationException("Unexpected proof endpoints.");
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(x => Guid.TryParse(x.Id, out var id) && id == interfaceId);
        if (adapter.OperationalStatus != OperationalStatus.Up || !adapter.GetIPProperties().UnicastAddresses.Any(x => x.Address.Equals(proofIp)))
            throw new InvalidOperationException("Proof address is not present on the selected interface.");
        string exe = Path.Combine(fullRoot, "app", "Kermaria.ControlApi.exe");
        if (!File.Exists(exe)) throw new FileNotFoundException("Published commercial management executable missing.", exe);
        StorageSecurity.Verify(exe, false);
        string data = Path.Combine(fullRoot, "product-data");
        if (Directory.Exists(data) || File.Exists(data)) throw new InvalidOperationException("Product data must be new for this run.");
        var peer = node == "a" ? "b" : "a";
        using var fixtureSigner = partitionAuthority ? RSA.Create(3072) : null;
        var config = new CommercialHaConfiguration("kermaria-configuration-ha-v1",
            new HaRoleTopology((configurationAuthority ? "cfg-" : "vip-") + run.ToString("N"), 1, node, peer, "a", "a"),
            proofIp.ToString(), 49473, peerProofIp.ToString(), 49473, "node-" + peer + ".example.test",
            localServerPin, localClientPin, peerServerPin, peerClientPin, 8, 5000,
            ReplicationIntervalMs: configurationAuthority ? 1500 : null,
            IngressVip: configurationAuthority ? null : new CommercialIngressVip("192.0.2.23", 24, interfaceId),
            Coordination: partitionAuthority ? new HaCoordinationSettings("ADAPTIVE", PreferredNode: "a",
                HeartbeatIntervalMs: 1000, HeartbeatTimeoutMs: 750, EvidenceMaxAgeMs: 5000,
                AutoResumeLocalAuthorities: true) : null,
            // No token is provisioned. This exercises isolation of an unavailable monitoring source.
            Zabbix: partitionAuthority ? new CommercialHaZabbixObservation("https://127.0.0.1:49512/api_jsonrpc.php",
                new string('0', 64), "1", PollIntervalMs: 1000, TimeoutMs: 750, MaxAgeMs: 5000) : null,
            // Only the public fixture key is configured. There is no client identity or exclusion server.
            ExternalExclusion: fixtureSigner is not null ? new CommercialHaExternalExclusionSettings("https://127.0.0.2:49513/receipt",
                new string('1', 64), new string('2', 64), Convert.ToBase64String(fixtureSigner.ExportSubjectPublicKeyInfo())) : null);
        config.Validate();
        using var ingress = new Scm(IngressName);
        if (ingress.Exists()) throw new InvalidOperationException("An ingress service already exists on this guest.");
        var scm = new Scm(ManagementName);
        ProductServices? instance = null;
        bool ownsData = false;
        try
        {
            if (scm.Exists()) throw new InvalidOperationException("Management service already exists.");
            StorageSecurity.EnsurePrivateDirectory(data, machineOwned: true);
            ownsData = true;
            string configPath = Path.Combine(data, "configuration-ha.json");
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(config, WebJson);
            using (var file = new FileInfo(configPath).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None,
                4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity()))
            { file.Write(bytes); file.Flush(true); }
            StorageSecurity.Verify(configPath, true);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(90));
            await InitializeAsync(exe, data, deadline.Token);
            string tokenPath = Path.Combine(data, "administrator.token");
            StorageSecurity.Verify(tokenPath, true);
            byte[] credential = await File.ReadAllBytesAsync(tokenPath, deadline.Token);
            if (credential.Length is < 32 or > 256 || credential.Any(b => b < 33 || b > 126))
            { CryptographicOperations.ZeroMemory(credential); throw new InvalidDataException("Invalid generated administrator credential."); }
            string command = $"\"{exe}\" --windows-service true --data-dir \"{data}\" --management-url {BaseAddress}";
            instance = new ProductServices(scm, command, exe, data, configurationAuthority || partitionAuthority) { token = credential };
            scm.Create(command);
            instance.created = true;
            await instance.StartAndVerifyAsync(deadline.Token);
            return instance;
        }
        catch (Exception failure)
        {
            try
            {
                if (instance is not null) await instance.DisposeAsync();
                else
                {
                    scm.Dispose();
                    if (ownsData) RemoveCredential(data);
                }
            }
            catch (Exception cleanup) { throw new AggregateException("Management startup and cleanup failed.", failure, cleanup); }
            throw;
        }
    }

    private async Task StartAndVerifyAsync(CancellationToken stop)
    {
        management.AssertCommand(command);
        management.Start();
        ManagementPid = await management.WaitRunning(stop);
        using (var process = Process.GetProcessById(ManagementPid))
            ManagementStartedUtc = new DateTimeOffset(process.StartTime.ToUniversalTime());
        string route = configurationAuthority ? ConfigurationRoleRoute : VipRoute;
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            AssertProcess(executable);
            try
            {
                AssertListener();
                using var request = new HttpRequestMessage(HttpMethod.Get, route);
                using var response = await http.SendAsync(request, stop);
                if (response.StatusCode != HttpStatusCode.Unauthorized)
                    throw new InvalidOperationException("Anonymous management request did not return 401.");
                AssertListener();
                var observed = await SendAsync(HttpMethod.Get, route, null, stop);
                if (observed.Status == 200 && observed.Body.ValueKind == JsonValueKind.Object &&
                    observed.Body.TryGetProperty("peerListenerRunning", out var ready) && ready.ValueKind == JsonValueKind.True)
                    return;
            }
            catch (HttpRequestException) { }
            catch (ListenerNotReadyException) { }
            await Task.Delay(200, stop);
        }
    }

    internal async Task StopManagementAsync(CancellationToken stop)
    {
        if (!configurationAuthority || !created || disposed || ManagementPid <= 0)
            throw new InvalidOperationException("A running configuration lab service is required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(40));
        management.AssertCommand(command);
        AssertProcess(executable);
        using var former = Process.GetProcessById(ManagementPid);
        await management.StopAndWait(deadline.Token);
        await former.WaitForExitAsync(deadline.Token);
        if (FindListeners(49477).Count != 0 || FindListeners(49473).Count != 0)
            throw new InvalidOperationException("Management or peer port remains open after stopping the management process.");
        ManagementPid = 0;
        ManagementStartedUtc = null;
    }

    internal async Task<int> RestartManagementAsync(CancellationToken stop)
    {
        if (!configurationAuthority || !created || disposed || ManagementPid != 0)
            throw new InvalidOperationException("A stopped configuration lab service is required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(40));
        await StartAndVerifyAsync(deadline.Token);
        return ManagementPid;
    }

    internal Task<JsonElement> ObserveAsync(CancellationToken stop) =>
        ReadAuthorityObservationAsync(VipRoute, "ingress_vip_observation_unavailable", stop);
    internal Task<JsonElement> ReadCoordinationAsync(CancellationToken stop) => ReadObjectAsync(CoordinationRoute, stop);

    internal Task<(int Status, JsonElement Body)> RequestExternalExclusionAsync(HaExclusiveRole role, CancellationToken stop)
    {
        string route = role switch
        {
            HaExclusiveRole.Configuration => ConfigurationRoleRoute,
            HaExclusiveRole.IngressVip => VipRoute,
            _ => throw new ArgumentOutOfRangeException(nameof(role))
        };
        return SendAsync(HttpMethod.Post, route + "/acquire-after-exclusion", "LAB_ONLY missing independent proof identity", stop);
    }
    internal Task<JsonElement> ReadConfigurationAsync(CancellationToken stop) => ReadObjectAsync(ConfigurationRoute, stop);

    internal Task<JsonElement> ReadConfigurationRoleAsync(CancellationToken stop) =>
        ReadAuthorityObservationAsync(ConfigurationRoleRoute, "configuration_authority_unverifiable", stop);

    private async Task<JsonElement> ReadAuthorityObservationAsync(string route, string unavailable, CancellationToken stop)
    {
        // Proof and replica work can briefly hold the observation guards.
        // Retry only the exact temporary read refusal, and require a successful later observation.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            while (true)
            {
                var result = await SendAsync(HttpMethod.Get, route, null, deadline.Token);
                if (result.Status != 503 ||
                    result.Body.ValueKind != JsonValueKind.Object ||
                    !result.Body.TryGetProperty("error", out var error) ||
                    error.GetString() != unavailable)
                    return RequireObject(result);
                await Task.Delay(200, deadline.Token);
            }
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException("No verified authority observation before the read deadline.", error);
        }
    }

    internal string? PersistedHistorySha256()
    {
        if (!configurationAuthority) throw new InvalidOperationException("Configuration lab mode required.");
        var path = Path.Combine(DataDirectory, "configuration-history.json");
        if (!File.Exists(path)) return null;
        StorageSecurity.Verify(path, confidential: true);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    private async Task<JsonElement> ReadObjectAsync(string route, CancellationToken stop) =>
        RequireObject(await SendAsync(HttpMethod.Get, route, null, stop));

    private static JsonElement RequireObject((int Status, JsonElement Body) result)
    {
        if (result.Status != 200)
            throw new HttpRequestException($"Management observation returned HTTP {result.Status}.", null, (HttpStatusCode)result.Status);
        if (result.Body.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Management observation is not a JSON object.");
        return result.Body;
    }

    internal Task<(int Status, JsonElement Body)> TransitionAsync(string operation, CancellationToken stop)
    {
        if (operation is not ("initialize" or "acquire" or "release")) throw new ArgumentException("Unknown VIP operation.", nameof(operation));
        return SendAsync(HttpMethod.Post, VipRoute + "/" + operation, "LAB_ONLY VIP handoff", stop);
    }

    internal Task<(int Status, JsonElement Body)> ConfigurationTransitionAsync(string operation, CancellationToken stop)
    {
        if (!configurationAuthority || operation is not ("initialize" or "acquire" or "release" or "confirm-replica"))
            throw new ArgumentException("Unknown configuration authority operation.", nameof(operation));
        return SendAsync(HttpMethod.Post, ConfigurationRoleRoute + "/" + operation, "LAB_ONLY configuration authority", stop);
    }

    internal Task<(int Status, JsonElement Body)> WriteConfigurationAsync(ProductConfiguration configuration, ulong expected, CancellationToken stop)
    {
        if (!configurationAuthority) throw new InvalidOperationException("Configuration lab mode required.");
        return SendAsync(HttpMethod.Put, ConfigurationRoute, "LAB_ONLY configuration authority", stop,
            JsonSerializer.SerializeToUtf8Bytes(configuration, WebJson), expected);
    }

    private async Task<(int Status, JsonElement Body)> SendAsync(HttpMethod method, string route, string? reason, CancellationToken stop,
        byte[]? payload = null, ulong? expected = null)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        // VIP transitions can run several bounded Windows address commands and a peer proof.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(reason is null ? 22 : 58));
        try { return await SendWithinDeadlineAsync(method, route, reason, payload, expected, deadline.Token); }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException($"Management {method} exceeded the fixture request deadline.", error); }
    }

    private async Task<(int Status, JsonElement Body)> SendWithinDeadlineAsync(HttpMethod method, string route, string? reason,
        byte[]? payload, ulong? expected, CancellationToken stop)
    {
        AssertListener();
        using var request = new HttpRequestMessage(method, route);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Encoding.ASCII.GetString(token!));
        if (reason is not null)
        {
            request.Headers.Add("X-Change-Reason", Uri.EscapeDataString(reason));
            request.Headers.Add("X-Change-Reason-Encoding", "uri-component");
            request.Content = new ByteArrayContent(payload ?? []);
        }
        if (payload is not null) request.Content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        if (expected is { } revision)
            request.Headers.TryAddWithoutValidation("If-Match", revision.ToString(CultureInfo.InvariantCulture));
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop);
        AssertListener();
        if (response.Content.Headers.ContentLength is > 65536) throw new InvalidDataException("Management response exceeded the fixture limit.");
        await using var stream = await response.Content.ReadAsStreamAsync(stop);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(chunk, stop);
            if (read == 0) break;
            if (buffer.Length + read > 65536) throw new InvalidDataException("Management response exceeded the fixture limit.");
            buffer.Write(chunk, 0, read);
        }
        byte[] bytes = buffer.ToArray();
        JsonElement body = JsonSerializer.SerializeToElement<object?>(null);
        if (bytes.Length != 0)
        {
            using var json = JsonDocument.Parse(bytes);
            body = json.RootElement.Clone();
        }
        return ((int)response.StatusCode, body);
    }

    private void AssertProcess(string exe)
    {
        if (management.RunningPid() != ManagementPid) throw new InvalidOperationException("Management PID changed.");
        using var process = Process.GetProcessById(ManagementPid);
        if (process.HasExited || new DateTimeOffset(process.StartTime.ToUniversalTime()) != ManagementStartedUtc ||
            !string.Equals(process.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Management process identity mismatch.");
    }

    private sealed class ListenerNotReadyException : Exception;
    private void AssertListener()
    {
        if (management.RunningPid() != ManagementPid) throw new InvalidOperationException("Management PID changed.");
        var matches = FindListeners(49477);
        if (matches.Count == 0) throw new ListenerNotReadyException();
        if (matches.Count != 1 || matches[0].LocalAddress != 0x0100007f || matches[0].Pid != (uint)ManagementPid)
            throw new InvalidOperationException("Management listener is not exclusively owned by the SCM PID.");
    }

    private static List<TcpRow> FindListeners(int port)
    {
        int size = 0;
        uint result = GetExtendedTcpTable(IntPtr.Zero, ref size, true, 2, 3, 0);
        if (result != 122 || size <= 0 || size > 16 * 1024 * 1024) throw new InvalidOperationException("TCP listener table unavailable.");
        IntPtr table = Marshal.AllocHGlobal(size);
        try
        {
            result = GetExtendedTcpTable(table, ref size, true, 2, 3, 0);
            if (result != 0) throw new System.ComponentModel.Win32Exception((int)result);
            int count = Marshal.ReadInt32(table), rowSize = Marshal.SizeOf<TcpRow>();
            if (count < 0 || count > (size - 4) / rowSize) throw new InvalidDataException("Invalid TCP listener table.");
            var matches = new List<TcpRow>();
            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<TcpRow>(IntPtr.Add(table, 4 + i * rowSize));
                int localPort = ((int)row.LocalPort & 255) * 256 + (((int)row.LocalPort >> 8) & 255);
                if (row.State == 2 && localPort == port) matches.Add(row);
            }
            return matches;
        }
        finally { Marshal.FreeHGlobal(table); }
    }

    private static async Task InitializeAsync(string exe, string data, CancellationToken stop)
    {
        var start = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string arg in new[] { "--initialize-commercial-admin", "--data-dir", data, "--administrator-id", "lab-admin" }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Administrator initializer failed to start.");
        var stdout = process.StandardOutput.ReadToEndAsync(stop);
        var stderr = process.StandardError.ReadToEndAsync(stop);
        try { await process.WaitForExitAsync(stop); await Task.WhenAll(stdout, stderr); }
        catch { try { if (!process.HasExited) { process.Kill(true); await process.WaitForExitAsync(CancellationToken.None); } } catch { } throw; }
        if (process.ExitCode != 0) throw new InvalidOperationException($"Administrator initializer failed with exit code {process.ExitCode}.");
    }

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true;
        try
        {
            if (created)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                management.AssertCommand(command);
                await management.StopAndWait(cleanup.Token);
                management.AssertCommand(command);
                management.Delete();
                management.DisposeService();
                await management.WaitAbsent(cleanup.Token);
                created = false;
            }
        }
        finally
        {
            http.Dispose();
            if (token is not null) CryptographicOperations.ZeroMemory(token);
            token = null;
            management.Dispose();
            RemoveCredential(DataDirectory);
        }
    }

    private static void RemoveCredential(string data)
    {
        string path = Path.Combine(data, "administrator.token");
        if (!File.Exists(path)) return;
        StorageSecurity.Verify(path, confidential: true);
        File.Delete(path);
        if (File.Exists(path)) throw new IOException("Temporary administrator credential removal is unconfirmed.");
    }

    [StructLayout(LayoutKind.Sequential)] private struct TcpRow { public uint State, LocalAddress, LocalPort, RemoteAddress, RemotePort, Pid; }
    [DllImport("iphlpapi.dll", SetLastError = true)] private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
}
