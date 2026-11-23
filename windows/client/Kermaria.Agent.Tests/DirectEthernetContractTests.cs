using System.Net.Security;
using System.Security.Authentication;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class DirectEthernetContractTests
{
    internal static void Run()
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
        Console.WriteLine("PASS TAP automatique : résolution par la MAC admise et refus d’une association absente, incompatible ou ambiguë.");
        Console.WriteLine("PASS contrat Ethernet direct : validation de la cible, revue sans identifiants, empreinte liée à Connect, retransmission IPC et refus sans certificat.");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Un refus du contrat Ethernet direct était attendu.");
    }
}
