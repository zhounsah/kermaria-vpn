using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Update;

using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var now = DateTimeOffset.UtcNow;
var origin = new Uri("https://updates.example/");
var payload = new JsonObject
{
    ["schema"] = "kermaria-update-deployment-v1", ["clientId"] = "client-1",
    ["deploymentId"] = Guid.NewGuid().ToString("D"), ["sequence"] = 7, ["version"] = "1.2.3",
    ["notBefore"] = now.AddMinutes(-1).ToString("O"), ["expiresAt"] = now.AddMinutes(10).ToString("O"),
    ["revoked"] = false,
    ["package"] = new JsonObject { ["url"] = "https://updates.example/package.msi", ["size"] = 42, ["sha256"] = new string('a', 64), ["signature"] = Convert.ToBase64String(new byte[64]) }
};
byte[] Sign(string body, ECDsa signer)
{
    var bytes = Encoding.UTF8.GetBytes(body);
    return JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(bytes), signature = Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
}
byte[] Signed(JsonObject obj) => Sign(obj.ToJsonString(), key);
void Verify(byte[] input, long sequence = 6) => UpdateMetadata.Verify(input, key, "client-1", sequence, now, origin);
void Reject(string label, Action action)
{
    try { action(); throw new Exception("Accepté à tort : " + label); }
    catch (Exception ex) when (ex is InvalidDataException or JsonException or CryptographicException) { }
}
void Mutation(string label, Action<JsonObject> edit)
{
    var copy = (JsonObject)payload.DeepClone(); edit(copy); Reject(label, () => Verify(Signed(copy)));
}
Verify(Signed(payload));
Reject("autre signataire", () => Verify(Sign(payload.ToJsonString(), otherKey)));
Reject("rejeu", () => Verify(Signed(payload), 7));
Reject("JSON dupliqué signé", () => Verify(Sign(payload.ToJsonString().Replace("\"sequence\":7", "\"sequence\":7,\"sequence\":8"), key)));
Reject("enveloppe dupliquée", () => Verify(Encoding.UTF8.GetBytes("{\"payload\":\"AA==\",\"payload\":\"AA==\",\"signature\":\"AA==\"}")));
Mutation("destinataire", x => x["clientId"] = "client-2");
Mutation("révocation", x => x["revoked"] = true);
Mutation("expiration", x => x["expiresAt"] = now.AddSeconds(-1).ToString("O"));
Mutation("planification", x => x["notBefore"] = now.AddMinutes(1).ToString("O"));
Mutation("origine", x => x["package"]!["url"] = "https://evil.example/package.msi");
Mutation("HTTP", x => x["package"]!["url"] = "http://updates.example/package.msi");
Mutation("empreinte", x => x["package"]!["sha256"] = new string('z', 64));
Mutation("taille", x => x["package"]!["size"] = 0);
Mutation("champ inconnu", x => x["command"] = "arbitrary");
Mutation("champ obligatoire", x => x.Remove("revoked"));
using var client = new HttpClient(new FakeHandler(new byte[UpdateMetadata.MaxEnvelopeBytes + 1]));
try { await UpdateTransport.GetEnvelopeAsync(client, new Uri("https://updates.example/poll"), CancellationToken.None); throw new Exception("Réponse excessive acceptée"); }
catch (InvalidDataException) { }
var content = Encoding.UTF8.GetBytes("paquet de test");
var hash = SHA256.HashData(content);
var descriptor = new Package("https://updates.example/package.msi", content.Length, Convert.ToHexString(hash), Convert.ToBase64String(key.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
await PackageDigest.VerifyAsync(new MemoryStream(content), descriptor, key, CancellationToken.None);
try { await PackageDigest.VerifyAsync(new MemoryStream(content), descriptor, otherKey, CancellationToken.None); throw new Exception("Mauvais signataire accepté"); }
catch (InvalidDataException) { }
foreach (var bad in new[] { content[..^1], content.Concat(new byte[] { 1 }).ToArray(), Enumerable.Repeat((byte)42, content.Length).ToArray() })
{
    try { await PackageDigest.VerifyAsync(new MemoryStream(bad), descriptor, key, CancellationToken.None); throw new Exception("Paquet altéré accepté"); }
    catch (InvalidDataException) { }
}
Console.WriteLine("Vérifications locales des métadonnées et limite HTTP : OK");

sealed class FakeHandler(byte[] bytes) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
}
