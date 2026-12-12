using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.Agent;

// Schannel requires a named key. Use a non-exportable, CurrentUser CNG fixture
// key and delete precisely that key in finally. No certificate store is changed.
static class WssInteropProbe
{
    internal static byte[] Take(Stream input)
    {
        Span<byte> size = stackalloc byte[4]; input.ReadExactly(size);
        int length = checked((int)BinaryPrimitives.ReadUInt32BigEndian(size));
        if (length is < 1 or > 524288) throw new InvalidDataException("fixture size");
        var bytes = new byte[length]; input.ReadExactly(bytes); return bytes;
    }

    static async Task Main(string[] args)
    {
        if (args is ["--issue-cross-grant"])
        {
            CommercialCross.IssueFixtureGrant();
            return;
        }
        string keyName = "KVP-WSS-CROSS-" + Guid.NewGuid().ToString("N");
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        using var cng = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, new CngKeyCreationParameters {
            Provider = provider, KeyUsage = CngKeyUsages.Signing, ExportPolicy = CngExportPolicies.None });
        using var key = new ECDsaCng(cng);
        Console.WriteLine(JsonSerializer.Serialize(new { fixtureClientSpki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()) }));
        Console.Out.Flush();
        try { await Run(args[0], key); }
        finally
        {
            cng.Delete();
            if (CngKey.Exists(keyName, provider)) throw new InvalidOperationException("Fixture key cleanup unconfirmed");
            Console.WriteLine("{\"fixtureKeyDeleted\":true,\"fixtureKeyExportPolicy\":\"None\"}");
        }
    }

    static async Task Run(string scenario, ECDsa key)
    {
        using var input = Console.OpenStandardInput();
        using var root = X509CertificateLoader.LoadCertificate(Take(input));
        using var leaf = X509CertificateLoader.LoadCertificate(Take(input));
        int port = int.Parse(Encoding.ASCII.GetString(Take(input)));
        if (scenario.StartsWith("commercial-", StringComparison.Ordinal))
        {
            using var fixtureClient = scenario.Contains("-certificate-", StringComparison.Ordinal)
                ? leaf.CopyWithPrivateKey(key) : null;
            await CommercialCross.RunAsync(scenario, port, input, root, fixtureClient);
            return;
        }
        if (scenario.StartsWith("live-", StringComparison.Ordinal))
        {
            string url = Encoding.ASCII.GetString(Take(input));
            string checkpointBase = Encoding.UTF8.GetString(Take(input));
            using var fixtureClient = leaf.CopyWithPrivateKey(key);
            await RunLive(scenario, port, root, fixtureClient, url, checkpointBase);
            return;
        }
        if (scenario == "concurrent-revocation")
        {
            using var revokedLeaf = X509CertificateLoader.LoadCertificate(Take(input));
            using var fixtureClient = leaf.CopyWithPrivateKey(key);
            using var revokedClient = revokedLeaf.CopyWithPrivateKey(key);
            await RunConcurrentRevocation(port, root, fixtureClient, revokedClient);
            return;
        }
        if (scenario == "concurrent-isolation")
        {
            using var fixtureClient = leaf.CopyWithPrivateKey(key);
            await RunConcurrent(port, root, fixtureClient);
            return;
        }
        bool proxyCase = scenario.StartsWith("proxy-", StringComparison.Ordinal);
        int proxyPort = proxyCase ? int.Parse(Encoding.ASCII.GetString(Take(input))) : 0;
        using var client = leaf.CopyWithPrivateKey(key);
        if (scenario == "proxy-backpressure")
        {
            string pauseUrl = Encoding.ASCII.GetString(Take(input));
            await RunProxyBackpressure(port, proxyPort, pauseUrl, root, client);
            return;
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(scenario == "proxy-cancel" ? 800 : 6000));
        var elapsed = Stopwatch.StartNew();
        bool websocketOpened = false, admissionReturned = false;
        string stage = "connect", result = "", errorType = "";
        var errors = new List<string>();
        var chainDiagnostics = new List<string>();
        try
        {
            if (scenario is "bad-path" or "bad-subprotocol" or "missing-client" or "bad-alpn" or "bad-tls12" or "origin" or "text" or "revoked-client" or "expired-crl")
            {
                (websocketOpened, result) = await RawNegative(scenario, port, root, client, deadline.Token);
            }
            else
            {
                string name = scenario is "wrong-name" or "proxy-tls-failure" ? "wrong.invalid" : "localhost";
                string pin = scenario == "wrong-root-pin" ? new string('0', 64) : root.GetCertHashString(HashAlgorithmName.SHA256);
                await using var opened = await WssDataTransport.OpenSocketAsync(
                    new Uri($"wss://{name}:{port}/kermaria/data/v1"), new IPEndPoint(IPAddress.Loopback, 0),
                    new IPEndPoint(IPAddress.Loopback, port), proxyCase ? new HttpConnectProxy(new IPEndPoint(IPAddress.Loopback, proxyPort)) : null, name, root, pin, client,
                    client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
                websocketOpened = true; stage = "admission";
                // Exact production client codec; the Rust endpoint has zero grants.
                if (scenario == "fragmented-kvp3")
                {
                    var request = QuicAdmissionV3Lab.Request("org-cross", "hub-cross", RandomNumberGenerator.GetBytes(16));
                    await opened.Stream.WriteAsync(request.AsMemory(0, 7), deadline.Token);
                    await opened.Stream.WriteAsync(request.AsMemory(7), deadline.Token);
                    if (await opened.Stream.ReadAsync(new byte[1], deadline.Token) != 0) throw new InvalidOperationException("Unexpected admission data");
                    result = "closed";
                }
                else
                {
                await QuicAdmissionV3Lab.AdmitAsync(opened.Stream, "org-cross", "hub-cross", client.RawData, deadline.Token);
                admissionReturned = true; throw new InvalidOperationException("Unexpected data admission");
                }
            }
        }
        catch (Exception error) when (!admissionReturned)
        {
            errorType = error.GetType().Name; result = "refused";
            for (Exception? current = error; current is not null && errors.Count < 8; current = current.InnerException)
                errors.Add(current.GetType().Name + ": " + current.Message);
            if (scenario == "proxy-200" && error.Message.Contains("révocation non vérifiable", StringComparison.Ordinal))
            {
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(2);
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
                chainDiagnostics.Add("post-failure Build=" + chain.Build(client));
                chainDiagnostics.AddRange(chain.ChainStatus.Select(status => status.Status.ToString()));
            }
        }
        Console.WriteLine(JsonSerializer.Serialize(new { scenario, websocketOpened, admissionReturned, stage, result, errorType,
            activeTransportCreated = false, vpnConnected = false, elapsedMs = elapsed.ElapsedMilliseconds, errors, chainDiagnostics }));
        if (admissionReturned) Environment.ExitCode = 2;
    }

    static async Task RunProxyBackpressure(int port, int proxyPort, string pauseUrl, X509Certificate2 root, X509Certificate2 client)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(7));
        await using var opened = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port),
            new HttpConnectProxy(new IPEndPoint(IPAddress.Loopback, proxyPort)), "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false });
        using var response = await http.PostAsync(pauseUrl, new ByteArrayContent([]), deadline.Token);
        response.EnsureSuccessStatusCode();
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        // Bounded pre-admission fixture bytes. The proxy is paused before the first write.
        var data = new byte[32 * 1024 * 1024];
        var write = opened.Stream.WriteAsync(data, cancel.Token).AsTask();
        await Task.Delay(150, deadline.Token);
        bool pending = !write.IsCompleted;
        var elapsed = Stopwatch.StartNew();
        cancel.Cancel();
        bool cancelled = false;
        try { await write.WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (OperationCanceledException) { cancelled = true; }
        elapsed.Stop();
        bool canWrite = opened.Stream.CanWrite;
        Console.WriteLine(JsonSerializer.Serialize(new { scenario = "proxy-backpressure", websocketOpened = true,
            pauseAck = true, pendingBeforeCancel = pending, cancelled, cancelElapsedMs = elapsed.ElapsedMilliseconds,
            canWriteAfterCancel = canWrite, fixtureBytes = data.Length, admissionReturned = false,
            activeTransportCreated = false, vpnConnected = false }));
        if (!pending || !cancelled || elapsed.ElapsedMilliseconds > 2000 || canWrite) Environment.ExitCode = 2;
    }

    static async Task RunConcurrent(int port, X509Certificate2 root, X509Certificate2 client)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        // Socket type is inferred below: retain ownership in nested await-using scopes.
        await using var first = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        await using var second = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        await using var idle = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        async Task<bool> Denied(Stream stream, string org)
        {
            try { await QuicAdmissionV3Lab.AdmitAsync(stream, org, "hub-cross", client.RawData, deadline.Token); return false; }
            catch (Exception e) when (e is IOException or System.Net.WebSockets.WebSocketException) { return true; }
        }
        async Task<bool> CancelIdle()
        {
            using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(700));
            try { await idle.Stream.ReadExactlyAsync(new byte[1], cancel.Token); return false; }
            catch (OperationCanceledException) { return true; }
        }
        var denied1 = Denied(first.Stream, "org-one");
        var denied2 = Denied(second.Stream, "org-two");
        var text = RawNegative("text", port, root, client, deadline.Token);
        var cancelled = CancelIdle();
        await Task.WhenAll(denied1, denied2, text, cancelled);
        bool success = denied1.Result && denied2.Result && text.Result == (true, "textClosed") && cancelled.Result;
        Console.WriteLine(JsonSerializer.Serialize(new { scenario = "concurrent-isolation", simultaneousOpened = 3,
            denied1 = denied1.Result, denied2 = denied2.Result, textClosed = text.Result == (true, "textClosed"),
            idleReadCancelled = cancelled.Result, admissionReturned = false, activeTransportCreated = false, vpnConnected = false }));
        if (!success) Environment.ExitCode = 2;
    }

    static async Task RunConcurrentRevocation(int port, X509Certificate2 root, X509Certificate2 client, X509Certificate2 revoked)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await using var first = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        await using var second = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        await using var idle = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
            new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
            root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token);
        async Task<bool> Denied(Stream stream, string org)
        {
            try { await QuicAdmissionV3Lab.AdmitAsync(stream, org, "hub-cross", client.RawData, deadline.Token); return false; }
            catch (Exception e) when (e is IOException or System.Net.WebSockets.WebSocketException) { return true; }
        }
        async Task<bool> RefusedRevoked()
        {
            try { await RawNegative("revoked-client", port, root, revoked, deadline.Token); return false; }
            catch (Exception e) when (e is IOException or AuthenticationException) { return true; }
        }
        async Task<bool> CancelIdle()
        {
            using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(700));
            try { await idle.Stream.ReadExactlyAsync(new byte[1], cancel.Token); return false; }
            catch (OperationCanceledException) { return true; }
        }
        var deny1 = Denied(first.Stream, "org-one");
        var deny2 = Denied(second.Stream, "org-two");
        var reject = RefusedRevoked();
        var cancelled = CancelIdle();
        await Task.WhenAll(deny1, deny2, reject, cancelled);
        Console.WriteLine(JsonSerializer.Serialize(new { scenario = "concurrent-revocation", simultaneousOpened = 3,
            denied1 = deny1.Result, denied2 = deny2.Result, revokedRefused = reject.Result, idleReadCancelled = cancelled.Result,
            admissionReturned = false, activeTransportCreated = false, vpnConnected = false }));
        if (!(deny1.Result && deny2.Result && reject.Result && cancelled.Result)) Environment.ExitCode = 2;
    }

    internal static string CreatePrivateCheckpoint(string checkpointBase)
    {
        string checkpoint = Path.Combine(checkpointBase, Guid.NewGuid().ToString("N"));
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        var sid = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("No current SID");
        acl.SetOwner(sid);
        acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(checkpointBase);
        new DirectoryInfo(checkpoint).Create(acl);
        var actualAcl = new DirectoryInfo(checkpoint).GetAccessControl();
        var rules = actualAcl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        bool checkpointAclRestricted = actualAcl.AreAccessRulesProtected && rules.Length == 1 && !rules[0].IsInherited &&
            rules[0].IdentityReference.Equals(sid) && rules[0].AccessControlType == AccessControlType.Allow &&
            (rules[0].FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl;
        if (!checkpointAclRestricted) throw new InvalidOperationException("Checkpoint ACL not restricted to current user");
        return checkpoint;
    }

    static async Task RunLive(string scenario, int port, X509Certificate2 root, X509Certificate2 client, string url, string checkpointBase)
    {
        string checkpoint = CreatePrivateCheckpoint(checkpointBase);
        const bool checkpointAclRestricted = true;
        bool websocketOpened = false, firstCheckPassed = false, secondCheckPassed = false;
        bool transitionServed = false, checkRejected = false, socketDisposed = false, checkpointCleaned = false;
        string errorType = "", stage = "connect";
        var errors = new List<string>();
        var elapsed = Stopwatch.StartNew();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try
        {
            var fresh = new CandidateVpnRevocation(new CandidateVpnTrust("kermaria-candidate-trust-v1", "PREPRODUCTION_CANDIDATE",
                root.GetCertHashString(HashAlgorithmName.SHA256), url, checkpoint));
            await using (var opened = await WssDataTransport.OpenSocketAsync(new Uri($"wss://localhost:{port}/kermaria/data/v1"),
                new IPEndPoint(IPAddress.Loopback, 0), new IPEndPoint(IPAddress.Loopback, port), null, "localhost", root,
                root.GetCertHashString(HashAlgorithmName.SHA256), client, client.GetCertHashString(HashAlgorithmName.SHA256), deadline.Token))
            {
                try
                {
                    websocketOpened = true; stage = "first-check";
                    await SessionCertificateRevalidation.CheckAsync(client, opened.Server, root, fresh, deadline.Token);
                    firstCheckPassed = true;
                    using var http = new HttpClient(new HttpClientHandler { UseProxy = false });
                    async Task Transition(string value)
                    {
                        using var response = await http.PostAsync(url + "/transition", new StringContent(value, Encoding.ASCII), deadline.Token);
                        response.EnsureSuccessStatusCode();
                        using var served = await http.GetAsync(url, deadline.Token);
                        if ((int)served.StatusCode != (value == "503" ? 503 : 200)) throw new InvalidOperationException("Transition was not served");
                        transitionServed = true;
                    }
                    if (scenario == "live-crl-replay")
                    {
                        await Transition("crl2");
                        stage = "second-check";
                        await SessionCertificateRevalidation.CheckAsync(client, opened.Server, root, fresh, deadline.Token);
                        secondCheckPassed = true;
                        await Transition("crl1");
                    }
                    else await Transition(scenario == "live-http-503" ? "503" : "revoked");
                    stage = "reject-check";
                    try { await SessionCertificateRevalidation.CheckAsync(client, opened.Server, root, fresh, deadline.Token); }
                    catch (Exception error)
                    {
                        checkRejected = true; errorType = error.GetType().Name;
                        for (Exception? e = error; e is not null && errors.Count < 8; e = e.InnerException) errors.Add(e.GetType().Name + ": " + e.Message);
                    }
                }
                finally { stage = checkRejected ? "rejected" : stage; }
            }
            socketDisposed = true;
        }
        catch (Exception error)
        {
            errorType = error.GetType().Name;
            for (Exception? e = error; e is not null && errors.Count < 8; e = e.InnerException) errors.Add(e.GetType().Name + ": " + e.Message);
        }
        finally
        {
            Directory.Delete(checkpoint, true);
            checkpointCleaned = !Directory.Exists(checkpoint);
        }
        Console.WriteLine(JsonSerializer.Serialize(new { scenario, websocketOpened, firstCheckPassed, secondCheckPassed, transitionServed,
            checkRejected, socketDisposed, checkpointCleaned, checkpointAclRestricted, stage, errorType, errors, elapsedMs = elapsed.ElapsedMilliseconds,
            admissionReturned = false, activeTransportCreated = false, vpnConnected = false }));
    }

    // Negative wire probes use normal .NET TLS/name/online-CRL validation. They
    // intentionally send invalid upgrade/frame bytes, never an admitted transport.
    static async Task<(bool, string)> RawNegative(string scenario, int port,
        X509Certificate2 root, X509Certificate2 client, CancellationToken stop)
    {
        using var socket = new TcpClient(AddressFamily.InterNetwork);
        await socket.ConnectAsync(IPAddress.Loopback, port, stop);
        await using var tls = new SslStream(socket.GetStream(), false);
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag, DisableCertificateDownloads = true,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(2) };
        policy.CustomTrustStore.Add(root); policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost",
            EnabledSslProtocols = scenario == "bad-tls12" ? SslProtocols.Tls12 : SslProtocols.Tls13, AllowTlsResume = false,
            ApplicationProtocols = [new SslApplicationProtocol(scenario == "bad-alpn" ? "kermaria/3" : "http/1.1")],
            ClientCertificates = scenario == "missing-client" ? [] : new X509CertificateCollection { client },
            CertificateChainPolicy = policy }, stop);
        if (tls.SslProtocol != SslProtocols.Tls13) throw new AuthenticationException("TLS version");
        string path = scenario == "bad-path" ? "/machine/v1/managed-adapters/channel" : "/kermaria/data/v1";
        string protocol = scenario == "bad-subprotocol" ? "management-invalid" : "kermaria-data-v1";
        string origin = scenario == "origin" ? "Origin: http://localhost\r\n" : "";
        byte[] request = Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OUFCQ0RFRg==\r\nSec-WebSocket-Protocol: {protocol}\r\n{origin}\r\n");
        await tls.WriteAsync(request, stop);
        var header = new List<byte>(); var one = new byte[1];
        while (header.Count < 8192 && await tls.ReadAsync(one, stop) != 0)
        {
            header.Add(one[0]);
            if (header.Count >= 4 && header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
        }
        string status = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n")[0];
        if (scenario is "bad-path" or "bad-subprotocol" or "origin")
        {
            if (!status.StartsWith("HTTP/1.1 400 ", StringComparison.Ordinal)) throw new InvalidOperationException("Expected HTTP400: " + status);
            return (false, "http400");
        }
        if (!status.StartsWith("HTTP/1.1 101 ", StringComparison.Ordinal)) throw new IOException("No upgrade");
        if (scenario != "text") throw new InvalidOperationException("Invalid peer reached WSS");
        // Masked client text is forbidden by the Rust data stream.
        await tls.WriteAsync(new byte[] { 0x81, 0x81, 1, 2, 3, 4, (byte)('X' ^ 1) }, stop);
        try { if (await tls.ReadAsync(one, stop) != 0) throw new InvalidOperationException("Unexpected data after text"); }
        catch (IOException) { } // An abrupt TLS close is also a refused text frame.
        return (true, "textClosed");
    }
}
