using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Runtime.InteropServices;
using Kermaria.Agent;

// Deliberately outside all commercial entry points and packaging.
record Config(string Mode, string Machine, Guid Smbios, string Role, string TransportLocal,
    string TransportRemote, ushort TransportPort, string LocalIp, string PeerIp,
    string Adapter, Guid AdapterId, string LocalMac, string PeerMac, uint Port, ushort Vlan,
    ulong Revision, string[] DnsServers, int MaximumSeconds = 900, int MaximumReconnects = 4,
    string? CrlUrl = null, SplitRoute[]? Routes = null, string? TapPnpInstanceId = null);

static class Program
{
    static Config? RunningConfig;
    static readonly Dictionary<Guid, string> OwnedInstances = [];
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate void VendorLogger(int level, ulong timestamp, IntPtr message);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate void SetVendorLogger(VendorLogger logger);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);
    [DllImport("iphlpapi.dll")] static extern uint GetCurrentThreadCompartmentId();
    static readonly VendorLogger VendorLog = (level, timestamp, message) => {
        try { Emit(new { eventName = "wintun_vendor", level, timestamp, message = Marshal.PtrToStringUni(message), utc = DateTimeOffset.UtcNow }); } catch { }
    };
    static void Emit(object value) { Console.WriteLine(JsonSerializer.Serialize(value)); Console.Out.Flush(); }
    static Config Load(string path)
    {
        var c = JsonSerializer.Deserialize<Config>(File.ReadAllBytes(path), new JsonSerializerOptions {
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
            RespectRequiredConstructorParameters = true, AllowDuplicateProperties = false }) ?? throw new InvalidDataException();
        if (c.Mode != "INDEPENDENT_LAB_FIXTURE_ONLY" || !c.Machine.StartsWith("KVP-", StringComparison.Ordinal) ||
            c.Machine != Environment.MachineName || c.Smbios == Guid.Empty || c.AdapterId == Guid.Empty ||
            c.Role is not ("a" or "b" or "unbound") || c.MaximumSeconds is < 1 or > 3600 ||
            c.MaximumReconnects is < 0 or > 8) throw new AuthenticationException("LAB identity/configuration refused");
        using var systems = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        if (systems.Get().Cast<ManagementObject>().Select(x => Guid.Parse((string)x["UUID"])).Single() != c.Smbios)
            throw new AuthenticationException("LAB SMBIOS mismatch");
        using var machine = new ManagementObjectSearcher("SELECT PartOfDomain FROM Win32_ComputerSystem");
        if (machine.Get().Cast<ManagementObject>().Any(x => (bool)x["PartOfDomain"])) throw new AuthenticationException("Domain guest refused");
        WintunIpConfigActive.ValidatePair(IPAddress.Parse(c.LocalIp), IPAddress.Parse(c.PeerIp));
        return c;
    }
    static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Length != 2) throw new ArgumentException("tunnel|tap-tunnel|probe|serve-probes CONFIG");
            var c = Load(args[1]);
            RunningConfig = c;
            if (args[0] == "probe") { await Probe(c); return 0; }
            if (args[0] == "serve-probes") { await ServeProbes(c); return 0; }
            bool useTap = args[0] == "tap-tunnel";
            if (args[0] != "tunnel" && !useTap) throw new ArgumentException();
            string dir = Path.GetDirectoryName(Path.GetFullPath(args[1]))!;
            var stopFile = Path.Combine(dir, "stop-" + c.Role);
            if (useTap && File.Exists(stopFile)) throw new InvalidDataException("A fresh fixture stop marker is required");
            using var root = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "ca.der"));
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(c.MaximumSeconds));
            X509Certificate2? client = null;
            ECDsaCng? privateKey = null;
            Task watch = Task.CompletedTask;
            try
            {
                client = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(dir, c.Role + ".pfx"), null,
                    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                privateKey = client.GetECDsaPrivateKey() as ECDsaCng ?? throw new AuthenticationException("CNG fixture key required");
                File.WriteAllText(Path.Combine(dir, "owned-key-" + c.Role + ".json"), JsonSerializer.Serialize(new {
                    name = privateKey.Key.KeyName, provider = privateKey.Key.Provider!.Provider, machine = privateKey.Key.IsMachineKey }));
                watch = Task.Run(async () => { while (!stop.IsCancellationRequested && !File.Exists(stopFile)) await Task.Delay(200); stop.Cancel(); });
                if (useTap)
                    await TapTunnel(c, dir, root, client, stopFile, stop.Token);
                else
                {
                    for (int attempt = 0; ; attempt++)
                    {
                        try { await Tunnel(c, dir, root, client, stop.Token); break; }
                        catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                        catch (Exception e) when (e is IOException or ActiveConnectivityException && !stop.IsCancellationRequested && attempt < c.MaximumReconnects)
                        { Emit(new { eventName = "reconnecting", attempt, error = e.GetType().Name, utc = DateTimeOffset.UtcNow }); await Task.Delay(1000, stop.Token); }
                    }
                }
            }
            finally
            {
                stop.Cancel();
                try { await watch; }
                finally
                {
                    try
                    {
                        if (privateKey is not null)
                        {
                            string name = privateKey.Key.KeyName!;
                            var provider = privateKey.Key.Provider!;
                            var options = privateKey.Key.IsMachineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
                            privateKey.Key.Delete();
                            bool remains = CngKey.Exists(name, provider, options);
                            Emit(new { eventName = "fixture_key_deleted", remains });
                            if (remains) throw new IOException("Fixture key cleanup unconfirmed");
                        }
                    }
                    finally { privateKey?.Dispose(); client?.Dispose(); }
                }
            }
            return 0;
        }
        catch (Exception e)
        {
            Emit(new { eventName = "failed", type = e.GetType().Name, message = e.Message, utc = DateTimeOffset.UtcNow });
            if (RunningConfig is { } config && Environment.GetEnvironmentVariable("KVPN_LAB_FAILURE_HOLD") == "LAB_ONLY")
            {
                Emit(new { eventName = "failure_handle_snapshot", snapshot = NativeHandleSnapshot.Capture(), present = WintunDevice.NativeInterfacePresent(config.AdapterId), compartment = GetCurrentThreadCompartmentId(), utc = DateTimeOffset.UtcNow });
                await Task.Delay(3000);
                GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
                Emit(new { eventName = "failure_after_gc", snapshot = NativeHandleSnapshot.Capture(), present = WintunDevice.NativeInterfacePresent(config.AdapterId), utc = DateTimeOffset.UtcNow });
                await Task.Delay(150000);
                Emit(new { eventName = "failure_hold_end", present = WintunDevice.NativeInterfacePresent(config.AdapterId), utc = DateTimeOffset.UtcNow });
            }
            return 1;
        }
    }
    static CandidateVpnRevocation FixtureRevocation(Config c, string dir, X509Certificate2 root)
    {
        if (!Uri.TryCreate(c.CrlUrl, UriKind.Absolute, out var crlUri) || crlUri.Scheme != "http" || crlUri.UserInfo.Length != 0)
            throw new InvalidDataException("Explicit fixture CRL URL required");
        string checkpoint = Path.Combine(dir, "checkpoint-" + c.Role);
        if (!Directory.Exists(checkpoint))
        {
            var acl = new System.Security.AccessControl.DirectorySecurity();
            var sid = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
            acl.SetOwner(sid); acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
            new DirectoryInfo(checkpoint).Create(acl);
        }
        return new CandidateVpnRevocation(new("kermaria-candidate-trust-v1", "independent-fixture",
            root.GetCertHashString(HashAlgorithmName.SHA256), c.CrlUrl!, checkpoint));
    }

    static async Task TapTunnel(Config c, string dir, X509Certificate2 root, X509Certificate2 client,
        string stopFile, CancellationToken stop)
    {
        if (c.Role is not ("a" or "b") || c.DnsServers is not { Length: 0 } || c.Routes is { Length: > 0 })
            throw new InvalidDataException("TAP fixture requires a bound peer and no fixture DNS or routes");
        var binding = new TapWindows6Binding(c.AdapterId, c.TapPnpInstanceId ?? "", c.LocalMac);
        binding.Validate();
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        var local = IPAddress.Parse(c.LocalIp);
        var source = IPAddress.Parse(c.TransportLocal);
        var remote = IPAddress.Parse(c.TransportRemote);
        var peerIp = IPAddress.Parse(c.PeerIp);
        const string serverName = "server.g1g2.invalid";
        TlsTransportActive.ValidateEndpoint(new(source, 0), new(remote, c.TransportPort), serverName, null);
        if (source.Equals(local) || source.Equals(peerIp) || remote.Equals(local) || remote.Equals(peerIp) ||
            !ActiveTransportBinding.IsAssigned(source, c.Adapter))
            throw new InvalidDataException("TAP data and TLS transport must use distinct interfaces and addresses");

        NetworkInterface ReadTap()
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces().Single(n =>
                Guid.TryParse(n.Id, out var guid) && guid == binding.InterfaceId);
            if (!string.Equals(nic.Name, c.Adapter, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Convert.ToHexString(nic.GetPhysicalAddress().GetAddressBytes()), binding.MacHex, StringComparison.OrdinalIgnoreCase) ||
                nic.GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled != false)
                throw new InvalidDataException("TAP fixture interface identity or static IPv4 changed");
            return nic;
        }

        var baseline = ReadTap().OperationalStatus;
        if (baseline is not (OperationalStatus.Down or OperationalStatus.LowerLayerDown))
            throw new InvalidDataException("TAP fixture expects media down before ON");
        using var server = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "server.der"));
        var profile = new L3ActiveProfile("tap-fixture-" + c.Role, "Independent TAP fixture",
            c.LocalMac, c.PeerMac, c.LocalIp, c.PeerIp, c.Port, c.Vlan, c.Revision, c.Adapter,
            c.TransportLocal, c.TransportRemote, c.TransportPort, serverName, "independent-g1g2-fixture", "fixture",
            root.GetCertHashString(HashAlgorithmName.SHA256), client.GetCertHashString(HashAlgorithmName.SHA256),
            TlsServerCertificateSha256: server.GetCertHashString(HashAlgorithmName.SHA256));

        bool ready = false;
        string? kind = null;
        try
        {
            await ActiveEthernetSession.RunAsync(profile, binding.InterfaceId, null, root, client,
                FixtureRevocation(c, dir, root), source, null, null, connected =>
                {
                    if (!connected) return;
                    if (kind != "tls_tcp") throw new InvalidDataException("TAP fixture requires TLS/TCP");
                    ready = true;
                    Emit(new { eventName = "tap_ready", c.Role, c.AdapterId, c.LocalIp, c.PeerIp,
                        c.Port, c.Vlan, c.Revision, transport = kind, utc = DateTimeOffset.UtcNow });
                }, value => kind = value, stop);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        TapWindows6NativeDevice.VerifyInstalledBinding(binding);
        if (!ready || !stop.IsCancellationRequested || !File.Exists(stopFile))
            throw new IOException("TAP activation or requested OFF was not confirmed");
        long closedAt = Stopwatch.GetTimestamp();
        while (ReadTap().OperationalStatus != baseline)
        {
            if (Stopwatch.GetElapsedTime(closedAt) >= TimeSpan.FromSeconds(5))
                throw new IOException("TAP media did not return to baseline after OFF");
            await Task.Delay(100);
        }
        Emit(new { eventName = "tap_media_restored", c.Role, c.AdapterId, media = baseline.ToString(), utc = DateTimeOffset.UtcNow });
    }

    static async Task Tunnel(Config c, string dir, X509Certificate2 root, X509Certificate2 client, CancellationToken stop)
    {
        var mac = Convert.FromHexString(c.LocalMac);
        var codec = new IpOverEthernetAdapter(mac, Convert.FromHexString(c.PeerMac), IPAddress.Parse(c.LocalIp), IPAddress.Parse(c.PeerIp));
        using var server = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "server.der"));
        var fresh = FixtureRevocation(c, dir, root);
        var transport = await TlsTransportActive.ConnectAsync(new(IPAddress.Parse(c.TransportLocal), 0),
            new(IPAddress.Parse(c.TransportRemote), c.TransportPort), "server.g1g2.invalid", root, client,
            "independent-g1g2-fixture", "fixture", fresh, stop, serverCertificateSha256: server.GetCertHashString(HashAlgorithmName.SHA256));
        bool channelCloseAttempted = false;
        async ValueTask CloseChannel()
        {
            if (channelCloseAttempted) return;
            channelCloseAttempted = true;
            await transport.DisposeAsync();
        }
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        var admission = transport.Admission;
        void Check() { if (!admission.Mac.Span.SequenceEqual(mac) || admission.Port != c.Port || admission.Vlan != c.Vlan || admission.Revision != c.Revision) throw new AuthenticationException("Admission binding mismatch"); _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl); }
        Check();
        Emit(new { eventName = "authenticated_admission", transport = transport.Kind, admission.Port, admission.Vlan, admission.Revision, session = Convert.ToHexString(admission.SessionId.Span), utc = DateTimeOffset.UtcNow });
        var device = WintunDevice.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"), WintunDevice.OfficialAmd64Sha256);
        IntPtr diagnosticModulePin = IntPtr.Zero;
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        if (Environment.GetEnvironmentVariable("KVPN_LAB_FAILURE_HOLD") == "LAB_ONLY")
            Emit(new { eventName = "connected_handle_snapshot", snapshot = NativeHandleSnapshot.Capture(), utc = DateTimeOffset.UtcNow });
        device.LifecycleTrace = stage => Emit(new { eventName = "wintun_lifecycle", stage, handles = Process.GetCurrentProcess().HandleCount, utc = DateTimeOffset.UtcNow });
        var module = GetModuleHandleW(Path.Combine(AppContext.BaseDirectory, "wintun.dll"));
        if (module == IntPtr.Zero) throw new InvalidOperationException("Loaded Wintun module not found for diagnostics");
        Marshal.GetDelegateForFunctionPointer<SetVendorLogger>(NativeLibrary.GetExport(module, "WintunSetLogger"))(VendorLog);
        if (Environment.GetEnvironmentVariable("KVPN_LAB_PIN_WINTUN") == "LAB_ONLY")
        {
            diagnosticModulePin = NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"));
            Emit(new { eventName = "module_retention_diagnostic", enabled = true, utc = DateTimeOffset.UtcNow });
        }
        foreach (var existing in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.Name == c.Adapter || Guid.TryParse(n.Id, out var id) && id == c.AdapterId))
        {
            // Only an identity created by this process and positively retired
            // through Configuration Manager may have residual IP Helper data.
            if (Guid.TryParse(existing.Id, out var id) && id == c.AdapterId &&
                OwnedInstances.TryGetValue(id, out string? previous) && !WintunDevice.NativePnpDevicePresent(previous)) continue;
            throw new InvalidDataException("Preserve existing adapter");
        }
        device.Open(c.Adapter, true, "KermariaFixture", c.AdapterId); device.Start();
        if (device.GetInterfaceGuid() != c.AdapterId || device.CreatedPnpInstance is not { } instance)
            throw new InvalidDataException("Created fixture adapter identity mismatch");
        OwnedInstances[c.AdapterId] = instance;
        var ip = await WintunIpConfigActive.ConfigureAsync(device, IPAddress.Parse(c.LocalIp), IPAddress.Parse(c.PeerIp), stop, c.DnsServers.Select(IPAddress.Parse).ToArray());
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        var routes = new FixtureRoutes(device, c);
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        long tx = 0, rx = 0, txBytes = 0, rxBytes = 0, dropped = 0;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop);
        async Task Tx() { while (true) { var packet = await device.ReadPacketAsync(linked.Token); Check(); byte[] frame; try { frame = codec.EncodePacket(packet); } catch (InvalidDataException) { Interlocked.Increment(ref dropped); continue; } await transport.WriteAsync(frame, linked.Token); Interlocked.Increment(ref tx); Interlocked.Add(ref txBytes, packet.Length); } }
        Task Rx() => L3ActiveSession.ReceiveAsync(transport.ReadAsync, Check, frame => codec.DecodeFrame(frame), packet => {
            if (!device.TryWritePacket(packet)) return false;
            Interlocked.Increment(ref rx); Interlocked.Add(ref rxBytes, packet.Length); return true;
        }, discardInvalidFrames: true, linked.Token);
        async Task Watch() { while (true) { await Task.Delay(1000, linked.Token); Check(); await transport.RevalidateAsync(linked.Token); Emit(new { eventName = "counters", tx, rx, txBytes, rxBytes, dropped, utc = DateTimeOffset.UtcNow }); } }
        try { await WintunDevice.RunWithCleanupAsync(() => L3ActiveSession.SuperviseAsync([Tx(), Rx(), Watch()], linked,
            () => Emit(new { eventName = "wintun_configured", index = device.GetInterfaceIndex(), id = device.GetInterfaceGuid(), pnpInstance = device.CreatedPnpInstance, c.LocalIp, c.PeerIp, c.DnsServers, c.Routes, utc = DateTimeOffset.UtcNow }),
            () => Emit(new { eventName = "tunnel_stopping", tx, rx, txBytes, rxBytes, dropped, utc = DateTimeOffset.UtcNow })), CloseChannel); }
        finally { Emit(new { eventName = "pumps_drained", tx, rx, txBytes, rxBytes, dropped }); }
        }, () => { routes.Dispose(); return ValueTask.CompletedTask; });
        }, ip.DisposeAsync);
        }, async () => {
            try { await device.DisposeAsync(); }
            finally { if (diagnosticModulePin != IntPtr.Zero) { NativeLibrary.Free(diagnosticModulePin); diagnosticModulePin = IntPtr.Zero; } }
        });
        }, CloseChannel);
    }
    // Native route backend, with administrator fixture data only. This does not
    // assert that a production network-grant service issued these test routes.
    sealed class FixtureRoutes : IDisposable
    {
        readonly WindowsIpv4RouteBackend backend;
        readonly NetworkChangeSet set;
        readonly List<NetworkOperation> created = [];
        internal FixtureRoutes(WintunDevice device, Config config)
        {
            var routes = config.Routes ?? [];
            if (routes.Any(r => r.Prefix != config.PeerIp + "/32" || r.NextHop != config.PeerIp))
                throw new InvalidDataException("Fixture supports explicit peer host routes only");
            var id = device.GetInterfaceGuid();
            int index = checked((int)device.GetInterfaceIndex());
            backend = new(new WindowsRouteApi(), (identity, expectedIndex) => {
                if (identity != id.ToString() || expectedIndex != index || device.GetInterfaceGuid() != id || device.GetInterfaceIndex() != index)
                    throw new InvalidDataException("Fixture route adapter ownership changed");
            });
            set = new("fixture-route", Guid.NewGuid(), id.ToString(), index, routes.Select(r => r.Prefix).ToArray(), [], routes, []);
            try
            {
                foreach (var route in routes)
                {
                    var operation = new NetworkOperation(Guid.NewGuid(), "route", route.Prefix, route.NextHop);
                    backend.VerifyAdapter(set.AdapterIdentity, index);
                    backend.Create(set, operation); created.Add(operation);
                    if (backend.Inspect(set, operation) != NetworkObjectState.Owned) throw new IOException("Fixture route ownership unconfirmed");
                }
            }
            catch (Exception original)
            {
                try { Dispose(); } catch (Exception cleanup) { throw new AggregateException(original, cleanup); }
                throw;
            }
        }
        public void Dispose()
        {
            foreach (var operation in created.AsEnumerable().Reverse()) backend.DeleteOwned(set, operation);
            created.Clear();
        }
    }
    static async Task ServeProbes(Config c)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(c.MaximumSeconds));
        var tcp = new TcpListener(IPAddress.Parse(c.LocalIp), 18080); tcp.Start();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Parse(c.LocalIp), 18081));
        Emit(new { eventName = "probe_servers", c.LocalIp });
        async Task Tcp() { while (true) { using var peer = await tcp.AcceptTcpClientAsync(stop.Token); using var stream = peer.GetStream(); byte[] buffer = new byte[65536]; int n; while ((n = await stream.ReadAsync(buffer, stop.Token)) != 0) await stream.WriteAsync(buffer.AsMemory(0, n), stop.Token); } }
        async Task Udp() { while (true) { var packet = await udp.ReceiveAsync(stop.Token); if (packet.RemoteEndPoint.Address.ToString() != c.PeerIp) throw new InvalidDataException("Unexpected probe peer"); await udp.SendAsync(packet.Buffer, packet.RemoteEndPoint, stop.Token); } }
        try { await Task.WhenAll(Tcp(), Udp()); } catch (OperationCanceledException) when (stop.IsCancellationRequested) { } finally { tcp.Stop(); }
    }
    static async Task Probe(Config c)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var ping = new Ping(); var rtts = new List<long>();
        for (int i = 0; i < 20; i++) { var reply = await ping.SendPingAsync(IPAddress.Parse(c.PeerIp), 1000, new byte[256]); if (reply.Status == IPStatus.Success) rtts.Add(reply.RoundtripTime); }
        if (rtts.Count == 0) throw new IOException("No native ICMP replies");
        var payload = RandomNumberGenerator.GetBytes(1024 * 1024); var timer = Stopwatch.StartNew();
        using var tcp = new TcpClient(new IPEndPoint(IPAddress.Parse(c.LocalIp), 0));
        await tcp.ConnectAsync(IPAddress.Parse(c.PeerIp), 18080, stop.Token); using var stream = tcp.GetStream();
        var received = new byte[payload.Length];
        var read = stream.ReadExactlyAsync(received, stop.Token).AsTask();
        await stream.WriteAsync(payload, stop.Token); await read; timer.Stop();
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(payload), SHA256.HashData(received))) throw new IOException("Native TCP integrity mismatch");
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Parse(c.LocalIp), 0));
        udp.Connect(IPAddress.Parse(c.PeerIp), 18081); int udpReceived = 0;
        for (int i = 0; i < 100; i++) { byte[] packet = RandomNumberGenerator.GetBytes(1024); await udp.SendAsync(packet, stop.Token); using var one = CancellationTokenSource.CreateLinkedTokenSource(stop.Token); one.CancelAfter(500); try { var response = await udp.ReceiveAsync(one.Token); if (!response.Buffer.AsSpan().SequenceEqual(packet)) throw new IOException("Native UDP integrity mismatch"); udpReceived++; } catch (OperationCanceledException) when (!stop.IsCancellationRequested) { } }
        Emit(new { eventName = "native_probe", from = c.LocalIp, to = c.PeerIp, icmpSent = 20, icmpReceived = rtts.Count, icmpLossPercent = (20-rtts.Count)*5, rttMinMs = rtts.Min(), rttMeanMs = rtts.Average(), rttMaxMs = rtts.Max(), tcpBytes = payload.Length, tcpSha256 = Convert.ToHexString(SHA256.HashData(payload)), tcpElapsedMs = timer.Elapsed.TotalMilliseconds, tcpMbitPerSecond = payload.Length*8/timer.Elapsed.TotalSeconds/1e6, udpSent = 100, udpReceived, udpLossPercent = 100-udpReceived, utc = DateTimeOffset.UtcNow });
        if (rtts.Count != 20 || udpReceived != 100) throw new IOException("Native probe packet loss observed");
    }
}
