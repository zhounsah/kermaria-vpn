using System.Net;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NetworkAccess;

// Loopback fixture. The production physical address guard deliberately refuses
// loopback, so enter at the existing socket boundary after testing selection.
internal static class CommercialCross
{
    private sealed record CrossRequest(string Organization, string Hub, byte[] SubjectHash,
        byte[] Generation, byte[] Nonce, ulong Revision, uint Port, ushort Vlan, string LocalIp, string GatewayIp,
        string LocalMac, string GatewayMac, long ExpiresAtUnixSeconds, string[] Routes, PasswordNetworkDns[] Dns);

    // Test process only. The client gets the public anchor before connection.
    // This ephemeral key never enters the client, the server, or a store.
    internal static void IssueFixtureGrant()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Console.WriteLine(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
        Console.Out.Flush();
        using var input = Console.OpenStandardInput();
        var r = ManagedNativeContract.Read<CrossRequest>(WssInteropProbe.Take(input));
        if (r.Organization != "org-cross" || r.Hub != "client" || r.Port != 2 || r.Revision != 1 || r.Vlan != 10 ||
            r.LocalIp != "10.77.1.2" || r.GatewayIp != "10.77.1.1" ||
            r.Routes is not ["10.77.2.2/32"] ||
            r.Dns is not [{ Suffix: "fixture.example", Servers: ["10.77.2.2"] }])
            throw new InvalidDataException("Unexpected network grant scope in the WSS fixture");
        var now = DateTimeOffset.UtcNow;
        var grant = new PasswordNetworkGrant(PasswordNetworkGrantVerifier.Schema, r.Organization, r.Hub,
            r.SubjectHash, r.Generation, r.Nonce, r.Revision, r.Port, r.Vlan, r.LocalIp, r.GatewayIp, r.LocalMac,
            r.GatewayMac, now.AddSeconds(-30), DateTimeOffset.FromUnixTimeSeconds(r.ExpiresAtUnixSeconds), r.Routes, r.Dns);
        Console.WriteLine(JsonSerializer.Serialize(PasswordNetworkGrantVerifier.Sign(grant, key, now), ManagedNativeContract.Json));
    }

    internal static async Task RunAsync(string scenario, int port, Stream input, X509Certificate2 root, X509Certificate2? client)
    {
        using var fixture = JsonDocument.Parse(WssInteropProbe.Take(input));
        var setup = fixture.RootElement;
        string serverPin = setup.GetProperty("serverSha256").GetString()!;
        string url = Encoding.ASCII.GetString(WssInteropProbe.Take(input));
        string checkpoint = WssInteropProbe.CreatePrivateCheckpoint(Encoding.UTF8.GetString(WssInteropProbe.Take(input)));
        int proxyPort = int.Parse(Encoding.ASCII.GetString(WssInteropProbe.Take(input)));
        byte layer = setup.GetProperty("layer").GetByte();
        string hub = setup.GetProperty("hub").GetString()!;
        byte[] sourceMac = Convert.FromHexString("020000000002");
        byte[] routerMac = Convert.FromHexString("020000000102");
        var localIp = IPAddress.Parse("10.77.1.2");
        var routerIp = IPAddress.Parse("10.77.1.1");
        var uri = new Uri($"wss://localhost:{port}{WssDataTransport.DataPath}");
        var local = new IPEndPoint(IPAddress.Loopback, 0);
        var proxy = new HttpConnectProxy(new IPEndPoint(IPAddress.Loopback, proxyPort));
        var rootPin = root.GetCertHashString(HashAlgorithmName.SHA256);
        var clientPin = client?.GetCertHashString(HashAlgorithmName.SHA256) ?? "";
        bool certificate = client is not null;
        bool wrongPin = scenario.EndsWith("-wrong-pin", StringComparison.Ordinal);
        bool wrongPassword = scenario.EndsWith("-wrong-password", StringComparison.Ordinal);
        bool unapproved = scenario == "commercial-password-l3-unapproved";
        bool signedTransit = scenario == "commercial-password-l3";
        bool readmission = scenario == "commercial-password-l2-readmission";
        var profile = new L3ActiveProfile("cross", "Cross", Convert.ToHexString(sourceMac), Convert.ToHexString(routerMac),
            localIp.ToString(), routerIp.ToString(), 2, 10, 1, "fixture", "127.0.0.1", "127.0.0.1", (ushort)port,
            "localhost", "org-cross", hub, rootPin, clientPin, "CROSS_FIXTURE", WssEndpoint: uri,
            TlsServerCertificateSha256: wrongPin ? new string('0', 64) : serverPin,
            Authentication: certificate ? "CommercialCertificate" : "DirectoryPassword",
            PasswordNetworkGrantSigningSpki: signedTransit ? setup.GetProperty("grantSpki").GetString() : null);
        var fresh = new CandidateVpnRevocation(new CandidateVpnTrust("kermaria-candidate-trust-v1", "CROSS_FIXTURE",
            rootPin, url, checkpoint));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var stop = deadline.Token;
        bool wssOpened = false;
        try
        {
            Task<WssDataTransport> Connect() => WssDataTransport.SelectAsync<WssDataTransport>(profile, fresh, proxy,
                (_, _) => throw new InvalidOperationException("Unexpected fallback to TLS/TCP"),
                async (selected, path, token) =>
                {
                    var socket = await WssDataTransport.OpenSocketAsync(selected, local, path.Target, path.Proxy,
                        profile.ServerName, root, rootPin, client, clientPin, token, fresh,
                        path.EffectiveServerPin(profile), path.AdditionalServerCertificateSha256, passwordOnly: !certificate);
                    wssOpened = true;
                    // KVP4 erases the credential after each attempt.
                    using var credential = certificate ? null : new DirectoryCredential("local\\cross"u8.ToArray(),
                        wrongPassword ? "bad-fixture-password"u8.ToArray() : "fixture-password"u8.ToArray());
                    return await WssDataTransport.AdmitSocketAsync(socket, profile, root, client, fresh, credential, layer, token);
                }, stop);
            if (readmission)
            {
                await RunReadmissionAsync(Connect, setup, input, stop);
                return;
            }
            await using var transport = await Connect();
            if (wrongPin || wrongPassword || unapproved) throw new InvalidOperationException("Unexpected admission");
            var admission = transport.Admission;
            if (signedTransit
                ? admission.PasswordGrant is not { Routes: ["10.77.2.2/32"], Dns: [{ Suffix: "fixture.example", Servers: ["10.77.2.2"] }] }
                : admission.PasswordGrant is not null)
                throw new AuthenticationException("Wrong signed WSS network scope");
            if (transport.Kind != "wss_data" || admission.Organization != "org-cross" || admission.Port != 2 ||
                admission.Vlan != 10 || admission.Revision != 1 || !admission.Mac.Span.SequenceEqual(sourceMac) ||
                (certificate ? admission.DirectoryIdentity is not null : admission.DirectoryIdentity?.Layer != layer))
                throw new AuthenticationException("Wrong signed fixture admission");
            await transport.WriteAsync(Convert.FromHexString(setup.GetProperty("outbound").GetString()!), stop);
            var expected = Convert.FromHexString(setup.GetProperty("inbound").GetString()!);
            var received = await transport.ReadAsync(stop);
            if (layer == 3 && received is not null &&
                L3ActiveSession.CreateRouterArpReply(received, sourceMac, routerMac, localIp, routerIp) is { } arpReply)
            {
                await transport.WriteAsync(arpReply, stop);
                received = await transport.ReadAsync(stop);
            }
            if (received is null || !received.AsSpan().SequenceEqual(expected))
                throw new InvalidDataException("Unexpected payload on the commercial WSS session");
            await transport.RevalidateAsync(stop);
            Console.WriteLine(JsonSerializer.Serialize(new { admitted = true, layer, transport = transport.Kind,
                port = admission.Port, revision = admission.Revision, payloadBytes = received.Length, revalidated = true,
                signedRouteAndDns = admission.PasswordGrant is not null }));
        }
        catch (WebSocketException error) when (wrongPin && !wssOpened && HasAuthenticationFailure(error))
        {
            Console.WriteLine("""{"admitted":false,"stage":"tls-pin"}""");
        }
        catch (AuthenticationException error) when ((wrongPassword || unapproved) && wssOpened &&
            error.InnerException is EndOfStreamException or WebSocketException { WebSocketErrorCode: WebSocketError.ConnectionClosedPrematurely })
        {
            Console.WriteLine("""{"admitted":false,"stage":"admission"}""");
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(checkpoint)) File.Delete(file);
            Directory.Delete(checkpoint);
            Console.WriteLine("""{"checkpointDeleted":true}""");
        }
    }

    private static async Task RunReadmissionAsync(Func<Task<WssDataTransport>> connect,
        JsonElement setup, Stream input, CancellationToken stop)
    {
        async Task<(string Generation, string SubjectHash)> Exchange(
            WssDataTransport transport, string outbound, string inbound)
        {
            var admission = transport.Admission;
            if (transport.Kind != "wss_data" ||
                !admission.MatchesAccess("org-cross", "shared", 2, 10, Convert.FromHexString("020000000002")) ||
                admission.Revision != 1 || admission.DirectoryIdentity is not { Layer: 2 } identity ||
                admission.PasswordGrant is not null)
                throw new AuthenticationException("Wrong WSS readmission fixture identity");
            await transport.WriteAsync(Convert.FromHexString(setup.GetProperty(outbound).GetString()!), stop);
            var frame = await transport.ReadAsync(stop);
            if (frame is null || !frame.AsSpan().SequenceEqual(Convert.FromHexString(setup.GetProperty(inbound).GetString()!)))
                throw new InvalidDataException("Unexpected WSS readmission fixture frame");
            await transport.RevalidateAsync(stop);
            return (Convert.ToHexString(admission.SessionId.Span).ToLowerInvariant(),
                Convert.ToHexString(identity.SubjectHash.AsSpan()).ToLowerInvariant());
        }

        (string Generation, string SubjectHash) before;
        string closure;
        await using (var first = await connect())
        {
            before = await Exchange(first, "outbound", "inbound");
            EmitReadmission(new { stage = "before-cut", generation = before.Generation, subjectHash = before.SubjectHash,
                bytesSent = 60, bytesReceived = 60, revalidated = true });
            try
            {
                if (await first.ReadAsync(stop) is not null)
                    throw new InvalidDataException("Unexpected first-tunnel payload during the cut");
                closure = "eof";
            }
            catch (WebSocketException error) when (!stop.IsCancellationRequested &&
                error.WebSocketErrorCode == WebSocketError.ConnectionClosedPrematurely)
            {
                closure = "websocket-closed-prematurely";
            }
        }
        EmitReadmission(new { stage = "closed", closure });
        if (!WssInteropProbe.Take(input).AsSpan().SequenceEqual("reconnect"u8))
            throw new InvalidDataException("Reconnect barrier not released");

        await using var second = await connect();
        var after = await Exchange(second, "outboundAfter", "inboundAfter");
        if (before.Generation == after.Generation || before.SubjectHash != after.SubjectHash)
            throw new AuthenticationException("WSS readmission did not renew the same subject's generation");
        EmitReadmission(new { stage = "readmitted", generation = after.Generation, subjectHash = after.SubjectHash,
            bytesSent = 60, bytesReceived = 60, revalidated = true });
    }

    private static void EmitReadmission<T>(T result)
    {
        Console.WriteLine(JsonSerializer.Serialize(result));
        Console.Out.Flush();
    }

    private static bool HasAuthenticationFailure(Exception error)
    {
        for (Exception? cause = error; cause is not null; cause = cause.InnerException)
            if (cause is AuthenticationException) return true;
        return false;
    }
}
