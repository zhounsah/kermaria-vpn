using System.Security.Authentication;
using System.Net;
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
        Console.WriteLine("PASS : TLS TCP 443 par défaut, endpoints explicites, reprise connectivité seule, refus authentification sans repli (tests locaux).");
    }
}
