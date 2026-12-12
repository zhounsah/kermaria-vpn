using System.Security.Authentication;
using System.Net;
using System.Net.Sockets;
using Kermaria.Agent;

internal static class ActiveTlsSelectionTests
{
    internal static async Task RunAsync()
    {
        static void Check(bool value) { if (!value) throw new Exception("Sélection TLS invalide"); }
        static void Reject(Action action)
        {
            try { action(); } catch (InvalidDataException) { return; }
            throw new Exception("Endpoints invalides acceptés");
        }
        var defaults = ActiveTlsSelection.Endpoints(null, "192.0.2.4");
        Check(defaults.Length == 1 && defaults[0] == new ActiveTlsEndpoint("192.0.2.4", 443));
        Check(ActiveTlsSelection.Endpoints([], "192.0.2.4")[0].Port == 443);
        ActiveTlsEndpoint[] configured = [new("192.0.2.5", 8443), new("192.0.2.6", 443)];
        Check(ActiveTlsSelection.Endpoints(configured, "192.0.2.4").SequenceEqual(configured));
        Reject(() => ActiveTlsSelection.Endpoints([new("192.0.2.5", 443), new("192.0.2.5", 443)], "192.0.2.4"));
        Reject(() => ActiveTlsSelection.Endpoints([new("bad", 443)], "192.0.2.4"));
        Reject(() => ActiveTlsSelection.Endpoints([new("192.0.2.5", 0)], "192.0.2.4"));
        var production = new L3ActiveProfile("p", "Production", "020000000001", "020000000002", "10.9.0.2", "10.9.0.1", 1, 10, 1, "adapter", "10.0.0.1", "10.0.0.2", 9443, "vpn.example", "org", "hub", new string('A', 64), new string('B', 64));
        Check(ActiveTlsSelection.ProfileEndpoints(production).Single() == new ActiveTlsEndpoint("10.0.0.2", 9443));
        var multi = production with { TlsEndpoints = [new("10.0.0.2", 9443), new("10.0.0.3", 9443)] };
        Check(ActiveTlsSelection.ProfileEndpoints(multi).Length == 2);
        Check(ActiveTlsSelection.ProfileEndpoints(production with { TransportRemotePort = 443 }).Single().Port == 443);
        Check(ActiveTlsSelection.ProfileEndpoints(production with { TransportRemotePort = 8443 }).Single().Port == 8443);
        Reject(() => ActiveTlsSelection.ProfileEndpoints(production with { TransportRemotePort = 0 }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(production with { TlsEndpoints = [] }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(production with { TlsEndpoints = [new("10.0.0.2", 443)] }));
        ActiveTlsEndpoint[] serviceEndpoints = [new("10.0.0.2", 443), new("10.0.0.2", 9443)];
        var serviceProfile = production with { TransportRemotePort = 443, TlsEndpoints = serviceEndpoints };
        Check(ActiveTlsSelection.ProfileEndpoints(serviceProfile).SequenceEqual(serviceEndpoints));
        string primaryPin = new('C', 64);
        string backupPin = new('D', 64);
        var pinnedService = serviceProfile with
        {
            TlsServerCertificateSha256 = primaryPin,
            TlsEndpoints = [serviceEndpoints[0], serviceEndpoints[1] with { ServerCertificateSha256 = backupPin }]
        };
        Reject(() => ActiveTlsSelection.ProfileEndpoints(pinnedService with { TlsServerCertificateSha256 = null }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(pinnedService with { LabAuthorization = "lab" }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(pinnedService with
            { TlsEndpoints = [serviceEndpoints[0] with { ServerCertificateSha256 = primaryPin }, serviceEndpoints[1]] }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(pinnedService with
            { TlsEndpoints = [serviceEndpoints[0], serviceEndpoints[1] with { ServerCertificateSha256 = "invalid" }] }));
        Reject(() => WssDataTransport.ProfileEndpoint(pinnedService with
            { TlsServerCertificateSha256 = null, WssEndpoint = new Uri("wss://vpn.example/kermaria/data/v1") }));
        var attemptedPins = new List<string?>();
        var backupPath = await WssDataTransport.SelectAsync(pinnedService, null, null, (path, _) =>
        {
            attemptedPins.Add(path.EffectiveServerPin(pinnedService));
            return path.Target.Port == 443
                ? Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("offline", new SocketException()))
                : Task.FromResult(path);
        }, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
        Check(backupPath.Target.Port == 9443 && attemptedPins.SequenceEqual(new[] { primaryPin, backupPin }));
        string primaryExtra = new('E', 64);
        string backupExtra = new('F', 64);
        var primaryWithSet = serviceEndpoints[0] with { AdditionalServerCertificateSha256 = [primaryExtra] };
        var fallbackWithSet = serviceEndpoints[1] with { ServerCertificateSha256 = backupPin, AdditionalServerCertificateSha256 = [backupExtra] };
        var withSets = pinnedService with { TlsEndpoints = [primaryWithSet, fallbackWithSet] };
        Check(ActiveTlsSelection.ProfileEndpoints(withSets).SequenceEqual(withSets.TlsEndpoints));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(withSets with { TlsServerCertificateSha256 = null }));
        foreach (var invalid in new string[][] { [], [primaryPin.ToLowerInvariant()], [primaryExtra, primaryExtra.ToLowerInvariant()],
            [production.RootSha256], [production.ClientSha256], [null!], ["invalid"], [primaryExtra, backupExtra, new('1', 64), new('2', 64)] })
            Reject(() => ActiveTlsSelection.ProfileEndpoints(withSets with
                { TlsEndpoints = [primaryWithSet with { AdditionalServerCertificateSha256 = invalid }, fallbackWithSet] }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(withSets with { LabAuthorization = "lab" }));
        Reject(() => WssDataTransport.ProfileEndpoint(withSets with { WssEndpoint = new Uri("wss://vpn.example/kermaria/data/v1") }));
        var wssCommercial = withSets with { Authentication = "DirectoryPassword", DeploymentScope = "fixture",
            WssEndpoint = new Uri("wss://vpn.example/kermaria/data/v1") };
        var wssPins = new List<(int Port, string? Base, string? Extra)>();
        var fresh = new CandidateVpnRevocation(new("fixture", "fixture", new string('A', 64), "http://fixture.invalid/crl", "unused"));
        _ = await WssDataTransport.SelectAsync(wssCommercial, fresh, null,
            (_, _) => throw new Exception("WSS attempted to fall back to raw TLS"), (uri, path, _) =>
            {
                Check(uri.Port == path.Target.Port && uri.IdnHost == wssCommercial.ServerName);
                wssPins.Add((uri.Port, path.EffectiveServerPin(wssCommercial), path.AdditionalServerCertificateSha256?.Single()));
                return uri.Port == 443
                    ? Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("offline", new IOException()))
                    : Task.FromResult(path);
            }, CancellationToken.None);
        Check(wssPins.SequenceEqual([(443, primaryPin, primaryExtra), (9443, backupPin, backupExtra)]));
        var seenPins = new List<(string? Base, string? Extra)>();
        _ = await WssDataTransport.SelectAsync(withSets, null, null, (path, _) =>
        {
            seenPins.Add((path.EffectiveServerPin(withSets), path.AdditionalServerCertificateSha256?.Single()));
            return path.Target.Port == 443
                ? Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("offline", new SocketException()))
                : Task.FromResult(path);
        }, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
        Check(seenPins.SequenceEqual([(primaryPin, primaryExtra), (backupPin, backupExtra)]));
        var inherited = withSets with { TlsEndpoints = [primaryWithSet, serviceEndpoints[1]] };
        _ = await WssDataTransport.SelectAsync(inherited, null, null, (path, _) =>
        {
            if (path.Target.Port == 443) return Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("offline", new SocketException()));
            Check(path.EffectiveServerPin(inherited) == primaryPin && path.AdditionalServerCertificateSha256 is null);
            return Task.FromResult(path);
        }, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
        Reject(() => ActiveTlsSelection.ProfileEndpoints(serviceProfile with { TlsEndpoints = [serviceEndpoints[0], serviceEndpoints[0]] }));
        Reject(() => ActiveTlsSelection.ProfileEndpoints(production with { TlsEndpoints = [new("10.0.0.3", 9443)] }));
        Check(ActiveTlsSelection.ProfileEndpoints(production with { TransportRemotePort = 7777, LabAuthorization = "lab" }).Single().Port == 443);
        int profileCalls = 0;
        try { await WssDataTransport.SelectAsync(serviceProfile with { WssEndpoint = new Uri("wss://vpn.example/kermaria/data/v1") }, null, null,
            (path, _) => { profileCalls++; return Task.FromResult(path); }, (_, _, _) => throw new Exception(), CancellationToken.None); throw new Exception("Repli accepté"); }
        catch (InvalidDataException) { Check(profileCalls == 0); }
        // Real loopback socket through the profile selector; no TLS or admission claim.
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        {
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var loopbackProfile = production with { TransportRemoteIp = "127.0.0.1", TransportRemotePort = checked((ushort)port) };
            var accept = listener.AcceptTcpClientAsync(timeout.Token).AsTask();
            using var client = await WssDataTransport.SelectAsync(loopbackProfile, null, null, async (path, cancellation) =>
            {
                var socket = new TcpClient();
                try { await socket.ConnectAsync(path.Target, cancellation); return socket; }
                catch { socket.Dispose(); throw; }
            }, (_, _, _) => throw new Exception("WSS non demandé"), timeout.Token);
            using var peer = await accept;
            await client.GetStream().WriteAsync(new byte[] { 0x94, 0x43 }, timeout.Token);
            byte[] received = new byte[2];
            await peer.GetStream().ReadExactlyAsync(received, timeout.Token);
            Check(received.SequenceEqual(new byte[] { 0x94, 0x43 }) && ((IPEndPoint)peer.Client.LocalEndPoint!).Port == port);
        }
        int calls = 0;
        var chosen = await ActiveTlsSelection.ConnectAsync(configured, (endpoint, _) =>
        {
            calls++;
            return calls == 1 ? Task.FromException<ActiveTlsEndpoint>(new ActiveConnectivityException("unreachable", new Exception())) : Task.FromResult(endpoint);
        }, CancellationToken.None);
        Check(calls == 2 && chosen == configured[1]);
        calls = 0;
        try
        {
            await ActiveTlsSelection.ConnectAsync(configured, (endpoint, _) =>
            {
                calls++;
                return Task.FromException<ActiveTlsEndpoint>(new AuthenticationException("refused"));
            }, CancellationToken.None);
            throw new Exception("Échec d'authentification accepté");
        }
        catch (AuthenticationException) { Check(calls == 1); }
        var attempts = new List<int>();
        for (int connection = 0; connection < 2; connection++)
        {
            var path = await WssDataTransport.SelectAsync(serviceProfile, null, null, (candidate, _) =>
            {
                attempts.Add(candidate.Target.Port);
                if (connection == 0 && candidate.Target.Port == 443)
                    return Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("unreachable", new SocketException()));
                return Task.FromResult(candidate);
            }, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
            Check(path.Target.Port == (connection == 0 ? 9443 : 443));
        }
        Check(attempts.SequenceEqual(new[] { 443, 9443, 443 }));
        foreach (string failure in new[] { "TLS", "révocation", "admission" })
        {
            attempts.Clear();
            var refused = new AuthenticationException(failure);
            try
            {
                await WssDataTransport.SelectAsync<ActiveTlsPath>(serviceProfile, null, null, (candidate, _) =>
                {
                    attempts.Add(candidate.Target.Port);
                    return Task.FromException<ActiveTlsPath>(refused);
                }, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
                throw new Exception("Refus de sécurité ignoré");
            }
            catch (AuthenticationException e) when (ReferenceEquals(e, refused)) { Check(attempts.SequenceEqual(new[] { 443 })); }
        }
        // Exercise the same path selection used by the session, without altering OS routes.
        var proxy = ActiveHttpProxy.ForProfile(new ActiveHttpProxy("10.88.0.99", 8080), IPAddress.Parse("10.9.0.2"), IPAddress.Parse("10.9.0.1"))!;
        for (int reconnect = 0; reconnect < 2; reconnect++)
        {
            var seen = new List<ActiveTlsPath>();
            var selected = await ActiveTlsSelection.ConnectViaAsync(configured, proxy, (path, _) =>
            {
                seen.Add(path);
                return seen.Count == 1 ? Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("offline", new Exception())) : Task.FromResult(path);
            }, CancellationToken.None);
            Check(seen.Count == 2 && seen.All(path => path.Proxy == proxy && path.Physical.Equals(proxy.Endpoint)));
            Check(selected.Target.Address.Equals(IPAddress.Parse("192.0.2.6")) && selected.RouteExclusion.Equals(proxy.Endpoint.Address));
            Check(!selected.RouteExclusion.Equals(IPAddress.Parse("192.0.2.4")));
        }
        foreach (var failure in new Exception[] { new AuthenticationException("403"), new AuthenticationException("407"), new TimeoutException("CONNECT") })
        {
            calls = 0;
            try
            {
                await ActiveTlsSelection.ConnectViaAsync<ActiveTlsPath>(configured, proxy, (path, _) =>
                {
                    calls++; Check(path.Proxy == proxy && path.Physical.Equals(proxy.Endpoint));
                    return Task.FromException<ActiveTlsPath>(failure);
                }, CancellationToken.None);
                throw new Exception("Refus CONNECT ignoré");
            }
            catch (Exception e) when (ReferenceEquals(e, failure)) { Check(calls == 1); }
        }
        var direct = await ActiveTlsSelection.ConnectViaAsync(configured, null, (path, _) => Task.FromResult(path), CancellationToken.None);
        Check(direct.Proxy is null && direct.Physical.Equals(direct.Target) && direct.RouteExclusion.Equals(direct.Target.Address));
        static IPEndPoint Ep(string address, int port) => new(IPAddress.Parse(address), port);
        var lab = new QuicTransportOptionsLab(Ep("198.18.0.1", 0), Ep("198.18.0.2", 7777), "lab.invalid", null!, null!, null!);
        Check(QuicTransportLab.TlsEndpointsV3(lab).Single().Equals(Ep("198.18.0.2", 443)));
        IPEndPoint[] labEndpoints = [Ep("198.18.0.3", 8443), Ep("198.18.0.4", 443)];
        Check(QuicTransportLab.TlsEndpointsV3(lab with { TlsEndpoints = labEndpoints }).SequenceEqual(labEndpoints));
        Reject(() => QuicTransportLab.TlsEndpointsV3(lab with { TlsEndpoints = [Ep("10.0.0.1", 443)] }));
        Reject(() => QuicTransportLab.TlsEndpointsV3(lab with { TlsEndpoints = [labEndpoints[0], labEndpoints[0]] }));
        calls = 0;
        var labChosen = await QuicTransportLab.ConnectTlsEndpointsV3Async(labEndpoints, (endpoint, _) =>
        {
            calls++;
            return calls == 1 ? Task.FromException<IPEndPoint>(new ActiveConnectivityException("unreachable", new Exception())) : Task.FromResult(endpoint);
        }, CancellationToken.None);
        Check(calls == 2 && labChosen.Equals(labEndpoints[1]));
        calls = 0;
        try
        {
            await QuicTransportLab.ConnectTlsEndpointsV3Async(labEndpoints, (endpoint, _) =>
            {
                calls++;
                return Task.FromException<IPEndPoint>(new AuthenticationException("refused"));
            }, CancellationToken.None);
            throw new Exception("Échec d'authentification LAB_ONLY accepté");
        }
        catch (AuthenticationException) { Check(calls == 1); }
        using (var canceled = new CancellationTokenSource())
        {
            canceled.Cancel(); calls = 0;
            try
            {
                await QuicTransportLab.ConnectTlsEndpointsV3Async(labEndpoints, (endpoint, _) =>
                {
                    calls++;
                    return Task.FromException<IPEndPoint>(new ActiveConnectivityException("unreachable", new Exception()));
                }, canceled.Token);
                throw new Exception("Annulation ignorée");
            }
            catch (ActiveConnectivityException) { Check(calls == 1); }
        }
        Console.WriteLine("PASS : ordre TCP 443/9443, nouvelle tentative sur le primaire, refus de sécurité sans repli, socket TCP en boucle locale et sélection LAB historique (sans négociation TLS ni admission).");
    }
}
