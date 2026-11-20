using System.Net.Security;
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
        var endpoint = new DirectEthernetConnection("vpn.example.test", 18443, "hub-test", Guid.NewGuid());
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

        Reject(() => L3ActiveControlPipe.Parse(review, otherChallenge));
        Reject(() => L3ActiveControlPipe.Parse(connect.Replace("ConnectDirectEthernet", "ReviewDirectEthernetServer"), challenge));
        Reject(() => L3ActiveControlPipe.Parse(connect.Replace("ConnectDirectEthernet", "Connect"), challenge));
        Reject(() => (endpoint with { Server = "https://vpn.example.test/path" }).Validate(false));
        Reject(() => (endpoint with { Port = 0 }).Validate(false));
        Reject(() => (endpoint with { Hub = "autre/hub" }).Validate(false));
        Reject(() => (endpoint with { Adapter = Guid.Empty }).Validate(false));
        Reject(() => endpoint.Validate(true));
        Reject(() => connection.Validate(false));
        Reject(() => (connection with { CertificateSha256 = "bad" }).Validate(true));
        using var accepted = JsonDocument.Parse(JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null,
            DirectServer: new(endpoint.Server, endpoint.Port, "Fixture", fingerprint))));
        if (ActiveProtocol.Parse(accepted.RootElement.GetRawText(), "ReviewDirectEthernetServer").DirectServer?.CertificateSha256 != fingerprint ||
            DirectEthernetSession.AcceptCertificate(null, null, SslPolicyErrors.None, fingerprint))
            throw new Exception("Contrat de vérification du certificat invalide.");
        Reject(() => ActiveProtocol.Parse(accepted.RootElement.GetRawText(), "ConnectDirectEthernet"));
        Console.WriteLine("PASS contrat Ethernet direct : validation de la cible, revue sans identifiants, empreinte liée à Connect, retransmission IPC et refus sans certificat.");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Un refus du contrat Ethernet direct était attendu.");
    }
}
