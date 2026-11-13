using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;

try
{
    if (args.Length == 1 && args[0] == "--self-test") { await Tests.Run(); return 0; }
    if (args.Length == 3 && args[0] is "--sign" or "--sign-envelope")
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows requis");
        await CheckGuest("28A326A2-2BB1-4480-899E-71825C2B9405");
        using var signingCert = Policy.Find(StoreName.My, Policy.ControllerHash, true);
        Signer.Run(args[0], args[1], args[2], signingCert);
        Log("signed", new { mode = args[0], output = Path.GetFullPath(args[2]) }); return 0;
    }
    if (args.Length != 4 || args[0] != "LAB_ONLY") throw new ArgumentException("Usage: LAB_ONLY policy.json policy.sig chemin-absolu-wintun.dll");
    if (!OperatingSystem.IsWindows() || !QuicListener.IsSupported) throw new PlatformNotSupportedException("Windows et MsQuic sont requis");
    using var controller = Policy.Find(StoreName.My, Policy.ControllerHash, true);
    using var root = Policy.Find(StoreName.Root, Policy.RootHash, false);
    var p = Policy.Load(args[1], args[2], controller);
    await CheckGuest(p.GuestUuid);
    ValidateChain(controller, root, "1.3.6.1.5.5.7.3.1");
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    stop.CancelAfter(TimeSpan.FromSeconds(p.ExpiresAtUnixSeconds - DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1));
    _ = WatchStopFile(Path.GetFullPath(args[1]) + ".stop", stop);
    stop.Token.ThrowIfCancellationRequested();
    using var device = WintunDevice.Load(Path.GetFullPath(args[3]), WintunDevice.OfficialAmd64Sha256);
    var adapterId = Guid.NewGuid();
    var adapterName = "KVP Speed8 LAB " + adapterId.ToString("N");
    if (NetworkInterface.GetAllNetworkInterfaces().Any(n => n.Name.Equals(adapterName, StringComparison.OrdinalIgnoreCase) || n.Id.Equals(adapterId.ToString("D"), StringComparison.OrdinalIgnoreCase)))
        throw new AuthenticationException("Identité d'adaptateur déjà présente");
    device.Open(adapterName, true, "KermariaSpeed8", adapterId);
    device.Start();
    await using var ipConfig = await WintunIpConfigActive.ConfigureAsync(device, IPAddress.Parse(p.PeerIp), IPAddress.Parse(p.ClientIp), stop.Token);
    Log("adapter_ready", new { interfaceIndex = device.GetInterfaceIndex(), adapterName, peerIp = p.PeerIp, clientIp = p.ClientIp });
    var alpn = new SslApplicationProtocol("kermaria/3");
    byte[]? clientDer = null;
    var listenerOptions = new QuicListenerOptions {
        ListenEndPoint = new IPEndPoint(IPAddress.Parse("198.18.10.1"), 4438), ApplicationProtocols = [alpn], ListenBacklog = 1,
        ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions {
            DefaultCloseErrorCode = 1, DefaultStreamErrorCode = 1, MaxInboundBidirectionalStreams = 1, MaxInboundUnidirectionalStreams = 0,
            HandshakeTimeout = TimeSpan.FromSeconds(5), IdleTimeout = TimeSpan.FromSeconds(30), KeepAliveInterval = TimeSpan.FromSeconds(5),
            ServerAuthenticationOptions = new SslServerAuthenticationOptions {
                ServerCertificate = controller, ClientCertificateRequired = true, EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [alpn], AllowTlsResume = false,
                CertificateChainPolicy = Chain(root, "1.3.6.1.5.5.7.3.2"),
                RemoteCertificateValidationCallback = (_, cert, chain, errors) => {
                    byte[]? der = cert?.GetRawCertData();
                    using var presented = der is null ? null : X509CertificateLoader.LoadCertificate(der);
                    var decision = ClientCertificateDecision.Evaluate(presented, errors, Convert.FromHexString(p.ClientSha256), c => {
                        ValidateChain(c, root, "1.3.6.1.5.5.7.3.2"); return true;
                    });
                    Log("tls_client_validation", new { certificatePresent = cert is not null, policyErrors = errors.ToString(), pinMatches = decision.PinMatches,
                        expectedClientNameMatches = decision.ExpectedClientNameMatches, allowedErrors = decision.AllowedErrors, chainValidated = decision.ChainValidated, accepted = decision.Accepted,
                        chainStatus = chain?.ChainStatus.Take(16).Select(s => s.Status.ToString()).Distinct().ToArray() ?? [] });
                    if (!decision.Accepted) return false;
                    Interlocked.CompareExchange(ref clientDer, der!, null); return true;
                }
            }
        })
    };
    await using var listener = await QuicListener.ListenAsync(listenerOptions, stop.Token);
    Log("listening", new { address = "198.18.10.1", port = 4438, alpn = "kermaria/3", expires = p.ExpiresAtUnixSeconds });
    while (!stop.IsCancellationRequested)
    {
        string stage = "accept_tls";
        void Step(string next) { stage = next; Log("session_stage", new { stage }); }
        try
        {
            Step("accept_tls");
            await using var connection = await listener.AcceptConnectionAsync(stop.Token);
            Step("tls_accepted");
            if (connection.SslProtocol != SslProtocols.Tls13 || connection.NegotiatedApplicationProtocol != alpn) throw new PeerFailure("tls_or_alpn_mismatch");
            using var client = X509CertificateLoader.LoadCertificate(clientDer ?? throw new PeerFailure("client_certificate_missing"));
            Step("client_chain_recheck");
            ValidateChain(client, root, "1.3.6.1.5.5.7.3.2");
            using var session = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            session.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, p.ExpiresAtUnixSeconds - DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1)));
            using var firstStream = CancellationTokenSource.CreateLinkedTokenSource(session.Token); firstStream.CancelAfter(TimeSpan.FromSeconds(5));
            Step("accept_stream");
            await using var stream = await connection.AcceptInboundStreamAsync(firstStream.Token);
            Step("admission_start");
            await Admission.Serve(stream, p, firstStream.Token, Step);
            Log("admitted", new { p.Organization, p.Hub, p.Port, p.Vlan, p.Revision });
            Step("relay_running");
            using var frame = new QuicFrameCodecLab(stream, false);
            var adapter = new IpOverEthernetAdapter(Convert.FromHexString(p.PeerMac), Convert.FromHexString(p.ClientMac), IPAddress.Parse(p.PeerIp), IPAddress.Parse(p.ClientIp));
            long inbound = 0, outbound = 0, inboundBytes = 0, outboundBytes = 0, dropped = 0;
            async Task Tx() { await Task.Yield(); while (true) { var packet = await device.ReadPacketAsync(session.Token); p.Validate(); try { var data = adapter.EncodePacket(packet); await frame.WriteAsync(data, session.Token); Interlocked.Increment(ref outbound); Interlocked.Add(ref outboundBytes, packet.Length); } catch (InvalidDataException) { Interlocked.Increment(ref dropped); } } }
            async Task Rx() { await Task.Yield(); while (true) { var data = await frame.ReadAsync(session.Token); p.Validate(); try { var packet = adapter.DecodeFrame(data); if (!device.TryWritePacket(packet)) throw new IOException("Anneau Wintun plein"); Interlocked.Increment(ref inbound); Interlocked.Add(ref inboundBytes, packet.Length); } catch (InvalidDataException) { Interlocked.Increment(ref dropped); } } }
            async Task Monitor() { await Task.Yield(); int count = 0; while (true) { await Task.Delay(TimeSpan.FromSeconds(5), session.Token); p.Validate();
                if (++count % 6 == 0) { ValidateChain(client, root, "1.3.6.1.5.5.7.3.2"); ValidateChain(controller, root, "1.3.6.1.5.5.7.3.1"); }
                Log("counters", new { rxFrames = Interlocked.Read(ref inbound), rxBytes = Interlocked.Read(ref inboundBytes), txFrames = Interlocked.Read(ref outbound), txBytes = Interlocked.Read(ref outboundBytes), dropped = Interlocked.Read(ref dropped) }); } }
            var tx = Tx(); var rx = Rx(); var monitor = Monitor(); await Task.WhenAny(tx, rx, monitor); session.Cancel();
            try { await Task.WhenAll(tx, rx, monitor); } finally { Log("session_closed", new { inbound, outbound, inboundBytes, outboundBytes, dropped }); }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
        catch (Exception e) { Log("session_error", new { stage, type = e.GetType().Name, innerType = e.InnerException?.GetType().Name,
            reason = e is PeerFailure failure ? failure.Code : null }); }
    }
    return 0;
}
catch (OperationCanceledException) { return 0; }
catch (Exception e) { Log("fatal", new { type = e.GetType().Name, innerType = e.InnerException?.GetType().Name,
    reason = NativeDiagnostic.Reason(e), methods = (new StackTrace(e, true).GetFrames() ?? []).Take(8).Select(f => new { method = f.GetMethod()?.DeclaringType?.FullName + "." + f.GetMethod()?.Name, line = f.GetFileLineNumber() }).ToArray() }); return 1; }

static X509ChainPolicy Chain(X509Certificate2 root, string usage)
{
    var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
        RevocationFlag = X509RevocationFlag.ExcludeRoot, VerificationFlags = X509VerificationFlags.NoFlag,
        DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(3) };
    policy.CustomTrustStore.Add(root); policy.ApplicationPolicy.Add(new Oid(usage)); return policy;
}
static void ValidateChain(X509Certificate2 cert, X509Certificate2 root, string usage)
{
    using var chain = new X509Chain { ChainPolicy = Chain(root, usage) };
    if (cert.RawData.AsSpan().SequenceEqual(root.RawData)) throw new PeerFailure("leaf_is_root");
    if (!chain.Build(cert))
    {
        Log("certificate_chain_rejected", new { usage = usage == "1.3.6.1.5.5.7.3.2" ? "client" : "server",
            chainStatus = chain.ChainStatus.Take(16).Select(s => s.Status.ToString()).Distinct().ToArray() });
        throw new PeerFailure("chain_or_revocation_invalid");
    }
}
static async Task CheckGuest(string uuid)
{
    var info = new ProcessStartInfo("powershell.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
    info.ArgumentList.Add("-NoProfile"); info.ArgumentList.Add("-NonInteractive"); info.ArgumentList.Add("-Command");
    info.ArgumentList.Add("$s=Get-CimInstance Win32_ComputerSystem; $p=@(Get-CimInstance Win32_ComputerSystemProduct); if($env:COMPUTERNAME -eq 'KVP-MCTRL-LAB' -and $s.HypervisorPresent -and $s.Manufacturer -eq 'Microsoft Corporation' -and $s.Model -eq 'Virtual Machine' -and $p.Count -eq 1){$p[0].UUID}else{exit 2}");
    using var process = Process.Start(info) ?? throw new AuthenticationException("Contrôle VM impossible");
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    string output = await process.StandardOutput.ReadToEndAsync(deadline.Token); await process.WaitForExitAsync(deadline.Token);
    if (process.ExitCode != 0 || !string.Equals(output.Trim(), uuid, StringComparison.OrdinalIgnoreCase)) throw new AuthenticationException("Identité Hyper-V refusée");
}
static void Log(string name, object data) => Console.WriteLine(JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow, @event = name, data }));
static async Task WatchStopFile(string path, CancellationTokenSource stop)
{
    try
    {
        while (!stop.IsCancellationRequested)
        {
            if (File.Exists(path)) { Log("stop_requested", new { path }); stop.Cancel(); return; }
            await Task.Delay(TimeSpan.FromSeconds(1), stop.Token);
        }
    }
    catch (OperationCanceledException) { }
}
