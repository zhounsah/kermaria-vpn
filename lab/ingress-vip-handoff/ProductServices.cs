using System.Diagnostics;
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
    private const string Route = "/api/v1/ha/ingress-vip";
    private readonly Scm management;
    private readonly string command;
    private readonly HttpClient http;
    private byte[]? token;
    private bool created;
    private bool disposed;
    internal string AuthorityDirectory { get; }
    internal int ManagementPid { get; private set; }
    internal string DataDirectory { get; }

    internal static bool ManagementAbsent()
    {
        using var service = new Scm(ManagementName);
        return !service.Exists();
    }

    private ProductServices(Scm management, string command, string data)
    {
        this.management = management;
        this.command = command;
        DataDirectory = data;
        AuthorityDirectory = ConfigurationStore.AuthorityDirectory(data);
        http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(BaseAddress), Timeout = Timeout.InfiniteTimeSpan };
    }

    internal static async Task<ProductServices> StartAsync(string root, string node, Guid run, Guid interfaceId,
        IPAddress proofIp, IPAddress peerProofIp, string localServerPin, string localClientPin,
        string peerServerPin, string peerClientPin, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows() || node is not ("a" or "b") || run == Guid.Empty || interfaceId == Guid.Empty)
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
        var config = new CommercialHaConfiguration("kermaria-configuration-ha-v1",
            new HaRoleTopology("vip-" + run.ToString("N"), 1, node, peer, "a", "a"),
            proofIp.ToString(), 49473, peerProofIp.ToString(), 49473, "node-" + peer + ".example.test",
            localServerPin, localClientPin, peerServerPin, peerClientPin, 8, 5000,
            IngressVip: new CommercialIngressVip("192.0.2.23", 24, interfaceId));
        config.Validate();
        using var ingress = new Scm(IngressName);
        if (ingress.Exists()) throw new InvalidOperationException("An ingress service already exists; the product relay must run in process.");
        var scm = new Scm(ManagementName);
        ProductServices? instance = null;
        bool ownsData = false;
        try
        {
            if (scm.Exists()) throw new InvalidOperationException("Management service already exists.");
            StorageSecurity.EnsurePrivateDirectory(data, machineOwned: true);
            ownsData = true;
            string configPath = Path.Combine(data, "configuration-ha.json");
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(config, new JsonSerializerOptions(JsonSerializerDefaults.Web));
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
            instance = new ProductServices(scm, command, data) { token = credential };
            scm.Create(command);
            instance.created = true;
            scm.AssertCommand(command);
            scm.Start();
            instance.ManagementPid = await scm.WaitRunning(deadline.Token);
            instance.AssertProcess(exe);
            while (true)
            {
                deadline.Token.ThrowIfCancellationRequested();
                instance.AssertProcess(exe);
                try
                {
                    instance.AssertListener();
                    using var request = new HttpRequestMessage(HttpMethod.Get, Route);
                    using var response = await instance.http.SendAsync(request, deadline.Token);
                    if (response.StatusCode != HttpStatusCode.Unauthorized) throw new InvalidOperationException("Anonymous management request did not return 401.");
                    instance.AssertListener();
                    var observed = await instance.SendAsync(HttpMethod.Get, Route, null, deadline.Token);
                    if (observed.Status == 200 && observed.Body.ValueKind == JsonValueKind.Object &&
                        observed.Body.TryGetProperty("peerListenerRunning", out var ready) && ready.ValueKind == JsonValueKind.True)
                        break;
                }
                catch (HttpRequestException) { }
                catch (ListenerNotReadyException) { }
                await Task.Delay(200, deadline.Token);
            }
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

    internal async Task<JsonElement> ObserveAsync(CancellationToken stop)
    {
        var result = await SendAsync(HttpMethod.Get, Route, null, stop);
        if (result.Status != 200)
            throw new HttpRequestException($"Management observation returned HTTP {result.Status}.", null, (HttpStatusCode)result.Status);
        if (result.Body.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Management observation is not a JSON object.");
        return result.Body;
    }

    internal Task<(int Status, JsonElement Body)> TransitionAsync(string operation, CancellationToken stop)
    {
        if (operation is not ("initialize" or "acquire" or "release")) throw new ArgumentException("Unknown VIP operation.", nameof(operation));
        return SendAsync(HttpMethod.Post, Route + "/" + operation, "LAB_ONLY VIP handoff", stop);
    }

    private async Task<(int Status, JsonElement Body)> SendAsync(HttpMethod method, string route, string? reason, CancellationToken stop)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        // VIP transitions can run several bounded Windows address commands and a peer proof.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(reason is null ? 22 : 58));
        try { return await SendWithinDeadlineAsync(method, route, reason, deadline.Token); }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException($"Management {method} exceeded the fixture request deadline.", error); }
    }

    private async Task<(int Status, JsonElement Body)> SendWithinDeadlineAsync(HttpMethod method, string route, string? reason, CancellationToken stop)
    {
        AssertListener();
        using var request = new HttpRequestMessage(method, route);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Encoding.ASCII.GetString(token!));
        if (reason is not null)
        {
            request.Headers.Add("X-Change-Reason", Uri.EscapeDataString(reason));
            request.Headers.Add("X-Change-Reason-Encoding", "uri-component");
            request.Content = new ByteArrayContent([]);
        }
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
        if (process.HasExited || !string.Equals(process.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Management executable mismatch.");
    }

    private sealed class ListenerNotReadyException : Exception;
    private void AssertListener()
    {
        if (management.RunningPid() != ManagementPid) throw new InvalidOperationException("Management PID changed.");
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
                int port = ((int)row.LocalPort & 255) * 256 + (((int)row.LocalPort >> 8) & 255);
                if (row.State == 2 && port == 49477 && (row.LocalAddress == 0 || row.LocalAddress == 0x0100007f)) matches.Add(row);
            }
            if (matches.Count == 0) throw new ListenerNotReadyException();
            if (matches.Count != 1 || matches[0].LocalAddress != 0x0100007f || matches[0].Pid != (uint)ManagementPid)
                throw new InvalidOperationException("Management listener is not exclusively owned by the SCM PID.");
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
