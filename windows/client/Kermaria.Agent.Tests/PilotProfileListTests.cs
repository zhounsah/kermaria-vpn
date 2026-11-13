using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.Client;

internal static class PilotProfileListTests
{
    internal static void Run()
    {
        const string sid = "S-1-5-21-1-2-3-1001";
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=LAB_ONLY", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var hash = Convert.ToHexString(SHA256.HashData(certificate.RawData));
        var encoded = Convert.ToBase64String(certificate.RawData);
        var org = new string('o', 64);
        var host = string.Join('.', new[] { new string('a', 63), new string('a', 63), new string('a', 63), new string('a', 61) });
        var entries = Enumerable.Range(1, 8).Select(n => new PilotProfileEntry(
            new string('p', 63) + n, new string('é', 80), [sid], new Dictionary<string, string> {
                ["LOCAL_IP"] = "198.18.10.2", ["REMOTE_IP"] = "198.18.10.1", ["REMOTE_PORT"] = "4433",
                ["LUID"] = n.ToString(), ["INSTANCE_ID"] = n.ToString("X32"), ["MAC"] = $"0200000000{n:X2}",
                ["ORGANIZATION"] = org, ["HUB"] = new string('h', 64), ["PORT"] = n.ToString(),
                ["VLAN"] = "10", ["SERVER_NAME"] = host, ["ROOT_SHA256"] = hash, ["CLIENT_SHA256"] = hash
            }, encoded, encoded)).ToArray();
        var manifest = new PilotProfileFile(2, entries, 1, org);
        var parsed = PilotProfilesLab.Parse(new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(manifest)));
        var controller = new PilotControllerLab(parsed.Profiles, _ => { }, readiness: _ => "unavailable");
        var command = new PilotRequest(1, new string('A', 64), Guid.NewGuid(), "list", null, null, null);
        string json = JsonSerializer.Serialize(controller.Handle(sid, command));
        if (Encoding.UTF8.GetByteCount(json) <= 8192) throw new Exception("La fixture doit reproduire la réponse trop longue");
        using var wire = new MemoryStream();
        PilotPipeLab.WriteLine(wire, json, CancellationToken.None).GetAwaiter().GetResult();
        wire.Position = 0;
        string received = PilotControlClient.ReadLineAsync(wire, CancellationToken.None).GetAwaiter().GetResult();
        var response = PilotControlClient.ParseResponse(received, command.requestId, true);
        if (response.Profiles.Length != 8 || response.State != "Disconnected" || response.SessionId is not null ||
            response.Profiles.Any(p => p.Readiness != "unavailable"))
            throw new Exception("Liste du manifeste v2 altérée");
        using var boundary = new MemoryStream();
        PilotPipeLab.WriteLine(boundary, new string('x', 32767), CancellationToken.None).GetAwaiter().GetResult();
        boundary.Position = 0;
        if (PilotControlClient.ReadLineAsync(boundary, CancellationToken.None).GetAwaiter().GetResult().Length != 32767)
            throw new Exception("Limite IPC valide incohérente");
        try { PilotPipeLab.WriteLine(new MemoryStream(), new string('x', 32768), CancellationToken.None).GetAwaiter().GetResult();
            throw new Exception("Réponse IPC hors limite acceptée"); }
        catch (InvalidDataException) { }
        try { PilotControlClient.ParseResponse(new string('x', 32768), command.requestId, true);
            throw new Exception("Réponse IPC hors limite acceptée par le client"); }
        catch (InvalidDataException) { }
        using var tooLong = new MemoryStream(Encoding.UTF8.GetBytes(new string('x', 32768) + "\n"));
        try { PilotControlClient.ReadLineAsync(tooLong, CancellationToken.None).GetAwaiter().GetResult();
            throw new Exception("Lecture IPC hors limite acceptée"); }
        catch (InvalidDataException) { }
        Console.WriteLine("OK: huit profils v2 et réponse IPC supérieure à 8192 octets (doubles, sans connexion)");
    }
}
