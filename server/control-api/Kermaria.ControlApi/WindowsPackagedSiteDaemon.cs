using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;
using Kermaria.ServerTls;
using Microsoft.Win32.SafeHandles;

internal sealed class WindowsPackagedSiteDaemon(string dataRoot) : IDisposable
{
    private const ushort IkePort = 500, NatPort = 4500;
    private readonly object gate = new();
    private Instance? instance;
    private bool disposed;

    internal static bool IsPackaged => OperatingSystem.IsWindows() &&
        File.Exists(Path.Combine(AppContext.BaseDirectory, "..", "site-to-site", "Kermaria.SiteIpsec.exe"));
    internal string StateDirectory => Path.Combine(dataRoot, "site-to-site-runtime");
    internal bool Running { get { lock (gate) return IsAlive(instance); } }

    internal async Task StartAsync(IPAddress localAddress, string remoteEndpoint, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        stop.ThrowIfCancellationRequested();
        if (localAddress.GetAddressBytes() is not ([10, _, _, _] or [172, >= 16 and <= 31, _, _] or [192, 168, _, _]))
            throw new InvalidDataException("Site IPsec requires one specific private IPv4 listener.");
        IPAddress[] peers = (await Dns.GetHostAddressesAsync(remoteEndpoint, AddressFamily.InterNetwork, stop)).Distinct().ToArray();
        if (peers.Length != 1 || peers[0].Equals(localAddress) || peers[0].Equals(IPAddress.Any) ||
            peers[0].GetAddressBytes()[0] >= 224 || IPAddress.IsLoopback(peers[0]))
            throw new InvalidDataException("Site IPsec needs one unambiguous IPv4 peer.");
        IPAddress peer = peers[0];

        Instance value;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (IsAlive(instance) && instance!.Address.Equals(localAddress) && instance.Peer.Equals(peer)) return;
            StopCore();
            if (WindowsUdpEndpointOwners.Read().Any(binding => binding.Port is IkePort or NatPort &&
                (binding.Address.Equals(localAddress) || binding.Address.Equals(IPAddress.Any) || binding.Address.Equals(IPAddress.IPv6Any))))
                throw new IOException("An existing process owns the required IKE listener.");
            value = Create(localAddress, peer);
            instance = value;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromSeconds(9));
            while (true)
            {
                timeout.Token.ThrowIfCancellationRequested();
                if (!IsAlive(value)) throw new IOException("The packaged IPsec process exited before readiness.");
                var listeners = WindowsUdpEndpointOwners.Read().Where(binding => binding.ProcessId == value.Process.Id).ToArray();
                if (listeners.Any(binding => !binding.Address.Equals(localAddress) || binding.Port is not (IkePort or NatPort)))
                    throw new UnauthorizedAccessException("The packaged IPsec process has an unexpected UDP listener.");
                if (File.Exists(value.Socket) && listeners.Length == 2 &&
                    listeners.Select(binding => binding.Port).ToHashSet().SetEquals([IkePort, NatPort]))
                {
                    var ready = await RunAsync(timeout.Token, "--stats");
                    if (ready.ExitCode != 0) throw new IOException("The packaged IPsec control socket did not respond.");
                    lock (gate)
                    {
                        if (!ReferenceEquals(instance, value) || !IsAlive(value)) throw new IOException("Site IPsec startup was interrupted.");
                    }
                    return;
                }
                await Task.Delay(150, timeout.Token);
            }
        }
        catch
        {
            lock (gate) if (ReferenceEquals(instance, value)) StopCore();
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private Instance Create(IPAddress address, IPAddress peer)
    {
        StorageSecurity.EnsurePrivateDirectory(StateDirectory, machineOwned: true);
        var id = Guid.NewGuid().ToString("N")[..10];
        string configuration = Path.Combine(StateDirectory, $"ike-{id}.conf");
        string socket = Path.Combine(StateDirectory, $"ike-{id}.sock");
        string uri = "unix://" + socket.Replace('\\', '/');
        if (Encoding.UTF8.GetByteCount(uri.AsSpan(7)) >= 104 || uri.Contains('"'))
            throw new InvalidDataException("The private IPsec socket path is too long or invalid.");
        var assets = EngineProvisionApi.OpenPackagedSiteIpsec();
        SafeFileHandle? job = null;
        WindowsIkeIngressFence? fence = null;
        try
        {
            fence = WindowsIkeIngressFence.Open(address, peer, IkePort, NatPort);
            using (var file = new FileInfo(configuration).Create(FileMode.CreateNew,
                System.Security.AccessControl.FileSystemRights.FullControl, FileShare.None, 4096,
                FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity()))
            using (var writer = new StreamWriter(file, new UTF8Encoding(false)))
                writer.Write($$"""
                    charon-svc {
                      threads = 8
                      port = {{IkePort}}
                      port_nat_t = {{NatPort}}
                      load = nonce! openssl! kernel-wfp! kernel-iph! socket-win! vici! counters
                      plugins {
                        socket-win {
                          private_bind_address = {{address}}
                        }
                        kernel-wfp {
                          isolated_probe = yes
                        }
                        vici {
                          socket = "{{uri}}"
                        }
                      }
                    }
                    """);
            job = Job.Create();
            var process = Job.Start(job, assets.Daemon, Path.GetDirectoryName(assets.Daemon)!, "STRONGSWAN_CONF", configuration);
            return new(address, peer, configuration, socket, assets, job, process, fence);
        }
        catch
        {
            job?.Dispose(); fence?.Dispose(); assets.Dispose(); File.Delete(configuration); File.Delete(socket);
            throw;
        }
    }

    internal async Task<(int ExitCode, string StandardOutput)> RunAsync(CancellationToken stop, params string[] arguments)
    {
        stop.ThrowIfCancellationRequested();
        Process process;
        lock (gate)
        {
            var value = instance;
            if (!IsAlive(value)) throw new IOException("The packaged IPsec process is unavailable.");
            var start = new ProcessStartInfo(value!.Assets.Control)
            {
                WorkingDirectory = Path.GetDirectoryName(value.Assets.Control)!, UseShellExecute = false,
                CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.Environment["STRONGSWAN_CONF"] = value.Configuration;
            start.Environment["SWANCTL_DIR"] = StateDirectory;
            foreach (string argument in arguments) start.ArgumentList.Add(argument);
            start.ArgumentList.Add("--uri");
            start.ArgumentList.Add("unix://" + value.Socket.Replace('\\', '/'));
            process = Process.Start(start) ?? throw new IOException("Unable to start the packaged IPsec control client.");
        }
        using (process)
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            deadline.CancelAfter(TimeSpan.FromSeconds(8));
            try
            {
                var output = ReadBoundedAsync(process.StandardOutput, deadline.Token);
                var error = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
                await Task.WhenAll(error, process.WaitForExitAsync(deadline.Token), output);
                return (process.ExitCode, await output);
            }
            finally { if (!process.HasExited) process.Kill(true); }
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken token)
    {
        var output = new StringBuilder();
        char[] buffer = new char[4096];
        int length;
        while ((length = await reader.ReadAsync(buffer.AsMemory(), token)) != 0)
        {
            if (output.Length + length > 1024 * 1024) throw new IOException("IPsec response exceeds its bound.");
            output.Append(buffer, 0, length);
        }
        return output.ToString();
    }

    private static bool IsAlive(Instance? value) => value is not null && !value.Process.HasExited;
    internal void Stop() { lock (gate) StopCore(); }
    private void StopCore()
    {
        var value = instance;
        if (value is null) return;
        value.Job.Dispose();
        // Keep the peer fence and file pins if exit has not been observed.
        if (!value.Process.WaitForExit(5000)) throw new IOException("Packaged IPsec shutdown was not observed.");
        instance = null;
        try
        {
            File.Delete(value.Socket); File.Delete(value.Configuration);
        }
        finally { value.Process.Dispose(); value.Fence.Dispose(); value.Assets.Dispose(); }
    }

    public void Dispose() { lock (gate) { disposed = true; StopCore(); } }

    private sealed record Instance(IPAddress Address, IPAddress Peer, string Configuration, string Socket,
        EngineProvisionApi.SiteIpsecAssets Assets, SafeFileHandle Job, Process Process, WindowsIkeIngressFence Fence);
}

public static partial class EngineProvisionApi
{
    internal sealed class SiteIpsecAssets(FileStream daemon, FileStream control, FileStream crypto) : IDisposable
    {
        internal string Daemon => daemon.Name;
        internal string Control => control.Name;
        public void Dispose() { daemon.Dispose(); control.Dispose(); crypto.Dispose(); }
    }

    internal static SiteIpsecAssets OpenPackagedSiteIpsec()
    {
        var payload = VerifyPayload();
        string release = Path.GetDirectoryName(payload.Manifest)!;
        byte[] manifest = Read(payload.Manifest, 67108864, false);
        if (!Equal(Hash(manifest), payload.ManifestHash)) throw new InvalidDataException("The verified package manifest changed.");
        using var document = JsonDocument.Parse(manifest);
        FileStream VerifyAsset(string name)
        {
            string relative = "site-to-site/" + name;
            var entries = document.RootElement.GetProperty("files").EnumerateArray().Where(entry => entry.GetProperty("path").GetString() == relative).ToArray();
            if (entries.Length != 1) throw new InvalidDataException("Missing trusted Windows IPsec file.");
            string path = Path.Combine(release, "site-to-site", name);
            StorageSecurity.Verify(path, false);
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                UpdatePackageAuthenticode.Verify(path, stream, payload.Signer);
                stream.Position = 0;
                if (!Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)), entries[0].GetProperty("sha256").GetString() ?? ""))
                    throw new InvalidDataException("Packaged Windows IPsec file changed.");
                return stream;
            }
            catch { stream.Dispose(); throw; }
        }
        var daemon = VerifyAsset("Kermaria.SiteIpsec.exe");
        FileStream? control = null;
        try { control = VerifyAsset("swanctl.exe"); return new(daemon, control, VerifyAsset("libcrypto-4-x64.dll")); }
        catch { daemon.Dispose(); control?.Dispose(); throw; }
    }
}
