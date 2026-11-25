using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class DirectEthernetContractTests
{
    internal static async Task Run()
    {
        string challenge = new('A', 64);
        string fingerprint = new('B', 64);
        var endpoint = new DirectEthernetConnection("vpn.example.test", 18443, "hub-test", Guid.NewGuid(),
            TransportInterface: Guid.NewGuid());
        string review = ActiveProtocol.Request("ReviewDirectEthernetServer", challenge, null, direct: endpoint);
        var parsed = L3ActiveControlPipe.Parse(review, challenge);
        if (parsed.Direct != endpoint || parsed.Credentials is not null)
            throw new Exception("La revue ne doit transmettre aucun identifiant.");
        var connection = endpoint with { CertificateSha256 = fingerprint };
        string connect = ActiveProtocol.Request("ConnectDirectEthernet", challenge, null, username: "fixture", protectedPassword: [42], direct: connection);
        parsed = L3ActiveControlPipe.Parse(connect, challenge);
        if (parsed.Direct != connection || parsed.Credentials?.Username != "fixture")
            throw new Exception("La demande directe a perdu sa cible ou son empreinte.");
        string otherChallenge = new('D', 64);
        if (L3ActiveControlPipe.Parse(JsonSerializer.Serialize(parsed with { Challenge = otherChallenge }), otherChallenge).Direct != connection)
            throw new Exception("La retransmission a perdu la cible choisie.");
        var automatic = connection with { Adapter = null, TransportInterface = null };
        var automaticRequest = ActiveProtocol.Request("ConnectDirectEthernet", challenge, null, username: "fixture",
            protectedPassword: [42], direct: automatic);
        if (L3ActiveControlPipe.Parse(automaticRequest, challenge).Direct != automatic)
            throw new Exception("Le mode automatique a perdu son association vide.");
        if (automaticRequest.Contains("TransportInterface", StringComparison.OrdinalIgnoreCase))
            throw new Exception("Une connexion automatique doit conserver son format compatible.");
        if (automaticRequest.Contains("Fallback", StringComparison.Ordinal))
            throw new Exception("Une connexion historique à cible unique doit conserver son format.");

        string fallbackPin = new('C', 64);
        var fallback = new DirectEthernetEndpoint("backup.example.test", 19443);
        var dualReview = endpoint with { Fallback = fallback };
        var dualConnect = connection with { Fallback = fallback with { CertificateSha256 = fallbackPin } };
        string dualReviewJson = ActiveProtocol.Request("ReviewDirectEthernetServer", challenge, null, direct: dualReview);
        var dualReviewParsed = L3ActiveControlPipe.Parse(dualReviewJson, challenge);
        if (dualReviewParsed.Direct != dualReview || dualReviewParsed.Credentials is not null)
            throw new Exception("La revue des deux cibles doit conserver leurs adresses sans identifiants.");
        string dualConnectJson = ActiveProtocol.Request("ConnectDirectEthernet", challenge, null,
            username: "fixture", protectedPassword: [42], direct: dualConnect);
        if (L3ActiveControlPipe.Parse(dualConnectJson, challenge).Direct != dualConnect)
            throw new Exception("Le service doit recevoir la paire exacte des cibles et empreintes.");
        Reject(() => (dualConnect with { Fallback = fallback }).Validate(true));
        Reject(() => (dualReview with { Fallback = fallback with { CertificateSha256 = fallbackPin } }).Validate(false));
        Reject(() => (dualReview with { Fallback = new("VPN.EXAMPLE.TEST.", endpoint.Port) }).Validate(false));

        Reject(() => L3ActiveControlPipe.Parse(review, otherChallenge));
        Reject(() => L3ActiveControlPipe.Parse(connect.Replace("ConnectDirectEthernet", "ReviewDirectEthernetServer"), challenge));
        Reject(() => L3ActiveControlPipe.Parse(connect.Replace("ConnectDirectEthernet", "Connect"), challenge));
        Reject(() => (endpoint with { Server = "https://vpn.example.test/path" }).Validate(false));
        Reject(() => (endpoint with { Port = 0 }).Validate(false));
        Reject(() => (endpoint with { Hub = "autre/hub" }).Validate(false));
        Reject(() => (endpoint with { Adapter = Guid.Empty }).Validate(false));
        Reject(() => (endpoint with { TransportInterface = Guid.Empty }).Validate(false));
        Reject(() => (endpoint with { TransportInterface = endpoint.Adapter }).Validate(false));
        Reject(() => endpoint.Validate(true));
        Reject(() => connection.Validate(false));
        Reject(() => (connection with { CertificateSha256 = "bad" }).Validate(true));
        using var accepted = JsonDocument.Parse(JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null,
            DirectServer: new(endpoint.Server, endpoint.Port, "Fixture", fingerprint))));
        if (ActiveProtocol.Parse(accepted.RootElement.GetRawText(), "ReviewDirectEthernetServer").DirectServer?.CertificateSha256 != fingerprint ||
            DirectEthernetSession.AcceptCertificate(null, null, SslPolicyErrors.None, fingerprint))
            throw new Exception("Contrat de vérification du certificat invalide.");
        Reject(() => ActiveProtocol.Parse(accepted.RootElement.GetRawText(), "ConnectDirectEthernet"));
        var identity = new DirectServerIdentity(endpoint.Server, endpoint.Port, "Fixture", fingerprint,
            new(fallback.Server, fallback.Port, "Fixture de secours", fallbackPin));
        string ReviewResponse(DirectServerIdentity value) => JsonSerializer.Serialize(new Response(1,
            "ACTIVE_CANDIDATE", "Idle", "accepted", null, DirectServer: value));
        if (ActiveProtocol.Parse(ReviewResponse(identity), "ReviewDirectEthernetServer").DirectServer != identity)
            throw new Exception("La réponse de revue doit conserver les deux identités.");
        Reject(() => ActiveProtocol.Parse(ReviewResponse(identity with
            { Fallback = identity.Fallback! with { CertificateSha256 = "invalide" } }), "ReviewDirectEthernetServer"));
        var wrong = new TapWindows6NativeDevice.Adapter(new(Guid.NewGuid(), "fixture-a", "020000000001"), 8);
        var right = new TapWindows6NativeDevice.Adapter(new(Guid.NewGuid(), "fixture-b", "020000000002"), 9);
        byte[] mac = Convert.FromHexString(right.Binding.MacHex);
        if (DirectEthernetSession.SelectTap([wrong, right], null, mac) != right.Binding ||
            DirectEthernetSession.SelectTap([wrong, right], right.InterfaceGuid, mac) != right.Binding)
            throw new Exception("La carte correspondant au droit Ethernet doit être sélectionnée.");
        Reject(() => DirectEthernetSession.SelectTap([right], wrong.InterfaceGuid, mac));
        try
        {
            DirectEthernetSession.SelectTap([wrong, right], wrong.InterfaceGuid, mac);
            throw new Exception("Une association manuelle incompatible a été acceptée.");
        }
        catch (AuthenticationException) { }
        var duplicate = right with { Binding = right.Binding with { InterfaceId = Guid.NewGuid() } };
        Reject(() => DirectEthernetSession.SelectTap([right, duplicate], null, mac));
        await CheckFallback(dualConnect);
        Console.WriteLine("PASS TAP automatique : résolution par la MAC admise et refus d’une association absente, incompatible ou ambiguë.");
        Console.WriteLine("PASS contrat Ethernet direct : validation de la cible, revue sans identifiants, empreinte liée à Connect, retransmission IPC et refus sans certificat.");
    }

    private static async Task CheckFallback(DirectEthernetConnection request)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var closedPort = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        { ExclusiveAddressUse = true };
        closedPort.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var primaryPort = (IPEndPoint)closedPort.LocalEndPoint!;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var backupPort = (IPEndPoint)listener.LocalEndpoint;
        var attempted = new List<DirectEthernetEndpoint>();
        var result = await DirectEthernetSession.OpenPreferredAsync(request, async (target, token) =>
        {
            attempted.Add(target);
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await DirectEthernetSession.ConnectTcpAsync(socket,
                attempted.Count == 1 ? primaryPort : backupPort, token, token);
            return target;
        }, deadline.Token);
        if (!attempted.SequenceEqual([new(request.Server, request.Port, request.CertificateSha256), request.Fallback!]) ||
            result != request.Fallback)
            throw new Exception("Le refus TCP doit mener uniquement à la cible de secours et à son empreinte.");

        foreach (var failure in new Exception[]
        {
            new AuthenticationException("Fixture TLS"),
            new InvalidDataException("Fixture ALPN"),
            new IOException("Fixture après connexion"),
            new OperationCanceledException("Fixture annulation")
        })
        {
            attempted.Clear();
            try
            {
                await DirectEthernetSession.OpenPreferredAsync(request, (target, _) =>
                {
                    attempted.Add(target);
                    return Task.FromException<DirectEthernetEndpoint>(failure);
                }, deadline.Token);
                throw new Exception("Un échec non admissible a été accepté.");
            }
            catch (Exception observed) when (ReferenceEquals(observed, failure) && attempted.Count == 1) { }
        }

        attempted.Clear();
        var preferred = await DirectEthernetSession.OpenPreferredAsync(request, (target, _) =>
        {
            attempted.Add(target);
            return Task.FromResult(target);
        }, deadline.Token);
        if (attempted.Count != 1 || preferred.Server != request.Server || preferred.CertificateSha256 != request.CertificateSha256)
            throw new Exception("Une nouvelle ouverture doit reprendre par le principal sans essayer le secours.");
        Console.WriteLine("PASS Ethernet direct : refus TCP réel en boucle locale, secours avec empreinte distincte, aucun repli sur échec TLS ou annulation.");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Un refus du contrat Ethernet direct était attendu.");
    }
}
