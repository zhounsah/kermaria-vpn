using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Agent;

if (args.Length == 1 && args[0] == "--test-mtu-convergence")
{
    await MtuConvergenceTests.RunAsync();
    return;
}

if (args.Length == 2 && args[0] == "--diagnose-transport")
{
    string stage = "load_profile";
    var knownMessages = new HashSet<string>(StringComparer.Ordinal) {
        "Autorisation LAB_ONLY expirée ou prématurée", "Autorisation absente", "Nom d'autorisation invalide",
        "Périmètre machine LAB_ONLY absent", "Certificat contrôleur absent ou ambigu", "Chaîne ou révocation du contrôleur invalide",
        "Signature LAB_ONLY invalide", "Pin du contrôleur différent", "Signature LAB_ONLY refusée", "Périmètre LAB_ONLY refusé",
        "Certificat LAB_ONLY ambigu ou sans clé privée", "Certificat LAB_ONLY introuvable", "Certificat invalide ou révocation non vérifiable",
        "Certificat serveur QUIC refusé", "Négociation QUIC non fiable ou non compatible", "Connectivité QUIC indisponible",
        "TLS, certificat ou ALPN invalide", "Admission KVP3 refusée ou indéterminée", "Fermeture QUIC non confirmée",
        "Admission KVP3 invalide", "Périmètre KVP3 incohérent", "Liaison KVP3 invalide ou expirée", "Horloge monotone KVP3 indisponible",
        "Longueur KVP3 invalide", "Liaison physique du transport non vérifiée", "Paramètres de transport actif invalides"
    };
    void Report(Exception error, int depth = 0)
    {
        if (depth >= 8) return;
        Console.WriteLine($"exception[{depth}]={error.GetType().FullName} hresult=0x{error.HResult:X8}");
        if (knownMessages.Contains(error.Message)) Console.WriteLine($"message={error.Message}");
        if (error is System.Net.Quic.QuicException quic) Console.WriteLine($"quic_error={quic.QuicError}");
        if (error is System.Net.Sockets.SocketException socket) Console.WriteLine($"socket_error={socket.SocketErrorCode}");
        if (error is JsonException jsonError && jsonError.Path is string path)
            Console.WriteLine($"json_path={new string(path.Take(512).Where(c => !char.IsControl(c)).ToArray())}");
        foreach (var frame in (new System.Diagnostics.StackTrace(error, true).GetFrames() ?? []).Take(24))
        {
            var method = frame.GetMethod();
            if (method is not null) Console.WriteLine($"at {method.DeclaringType?.FullName}.{method.Name} line={frame.GetFileLineNumber()}");
        }
        if (error is AggregateException aggregate)
            foreach (var inner in aggregate.InnerExceptions.Take(4)) Report(inner, depth + 1);
        else if (error.InnerException is not null) Report(error.InnerException, depth + 1);
    }
    try
    {
        var p = L3ActiveProfiles.Load().Single(p => p.Id == args[1]);
        stage = "signed_authorization";
        var authorization = SignedLabL3Authorization.Validate(p);
        stage = "candidate_revocation";
        // Fresh candidate CRL verification persists anti-rollback state. Never skip it;
        // this read-only diagnostic must refuse that profile rather than mutate it.
        if (CandidateVpnRevocation.Load(p) is not null)
        {
            Console.WriteLine("stage=candidate_revocation result=unsupported_read_only_checkpoint_required");
            Environment.ExitCode = 1;
            return;
        }
        stage = "certificates";
        using var root = LabServiceCertificates.Find(StoreName.Root, Convert.FromHexString(p.RootSha256), false);
        using var client = LabServiceCertificates.Find(StoreName.My, Convert.FromHexString(p.ClientSha256), true);
        stage = "endpoint";
        var transportRemote = IPAddress.Parse(p.TransportRemoteIp);
        var transportLocal = p.AutomaticTransportBinding ? ActiveTransportBinding.Resolve(p, transportRemote) : IPAddress.Parse(p.TransportLocalIp);
        authorization.CheckTime(DateTimeOffset.UtcNow);
        stage = "quic_connect_and_admit";
        Console.WriteLine($"stage={stage}");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var transport = await QuicTransportActive.ConnectAsync(new IPEndPoint(transportLocal, 0), new IPEndPoint(transportRemote, p.TransportRemotePort),
            p.ServerName, root, client, p.Organization, p.Hub, timeout.Token, allowBenchmarkTransport: true);
        authorization.CheckTime(DateTimeOffset.UtcNow);
        var admission = transport.Admission;
        Console.WriteLine($"result=admitted vlan={admission.Vlan} port={admission.Port} revision={admission.Revision} expires_unix={admission.ExpiresAtUnixSeconds}");
        stage = "dispose";
    }
    catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException)
    {
        Console.WriteLine($"stage={stage} result=failed");
        Report(error);
        Environment.ExitCode = 1;
    }
    return;
}

if (args.Length == 2 && args[0] == "--diagnose-installed")
{
    string profileId = args[1];
    bool failed = false;
    L3ActiveProfile? installed = null;
    void Failure(Exception error)
    {
        for (Exception? current = error; current is not null; current = current.InnerException)
        {
            Console.WriteLine($"  exception={current.GetType().FullName}");
            if (current is JsonException jsonError && jsonError.Path is string path)
                Console.WriteLine($"  json_path={new string(path.Take(512).Where(c => !char.IsControl(c)).ToArray())}");
            foreach (var frame in new System.Diagnostics.StackTrace(current, true).GetFrames() ?? [])
            {
                var method = frame.GetMethod();
                if (method is null) continue;
                Console.WriteLine($"  at {method.DeclaringType?.FullName}.{method.Name} line={frame.GetFileLineNumber()}");
            }
        }
        failed = true;
    }
    void Step(string name, Action action)
    {
        Console.WriteLine($"{name}:");
        try { action(); Console.WriteLine("  OK"); }
        catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException) { Failure(error); }
    }
    Step("L3ActiveProfiles.Load", () => installed = L3ActiveProfiles.Load().Single(p => p.Id == profileId));
    Step("ManagedNativeTemplates.Load", () => _ = ManagedNativeTemplates.Load());
    Step("NativeClientProfiles.Load", () => _ = NativeClientProfiles.Load());
    Step("SignedLabL3Authorization.Validate", () => {
        if (installed is null) throw new InvalidOperationException("Profil L3 indisponible");
        _ = SignedLabL3Authorization.Validate(installed);
    });
    Step("InstalledPolicy.Validate", () => {
        var decision = InstalledPolicy.Validate(profileId);
        Console.WriteLine($"  allowed={decision.Allowed} reason={decision.Reason}");
        if (!decision.Allowed) failed = true;
    });
    Environment.ExitCode = failed ? 1 : 0;
    return;
}

if (args.Length == 3 && args[0] == "--profile-hash")
{
    using var input = File.OpenRead(args[1]);
    using var json = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 5 });
    PilotProfilesLab.ValidateUnique(json.RootElement);
    var doc = json.Deserialize<L3ActiveProfileDocument>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }) ?? throw new InvalidDataException();
    var profile = doc.Profiles.Single(p => p.Id == args[2]);
    Console.WriteLine(InstalledPolicy.Hash(profile));
    return;
}
if (args.Length != 0) throw new ArgumentException("Usage: --profile-hash profiles.json profile-id | --diagnose-installed profile-id | --diagnose-transport profile-id");

var profileFixture = new L3ActiveProfile("speed8-l3", "Speed8", "020000000001", "020000000002", "10.254.88.2", "10.254.88.1", 1, 1, 1,
    "Speed8", "198.18.1.2", "198.18.1.1", 443, "vpn.example.test", "org", "hub", new string('A',64), new string('B',64), LabAuthorization: "speed8.json");
using RSA rsa = RSA.Create(2048);
var request = new CertificateRequest("CN=fixture", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
string pin = cert.GetCertHashString(HashAlgorithmName.SHA256);
Guid guest = Guid.NewGuid(); var now = DateTimeOffset.UtcNow;
var claims = new LabL3Claims("LAB_ONLY", InstalledPolicy.Hash(profileFixture), "org", "hub", guest, now.AddMinutes(-1), now.AddHours(1), pin);
byte[] Envelope(LabL3Claims c) { byte[] data = JsonSerializer.SerializeToUtf8Bytes(c); return JsonSerializer.SerializeToUtf8Bytes(new LabL3Envelope(Convert.ToBase64String(data), Convert.ToBase64String(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)))); }
void Reject(Action action, string label) { try { action(); } catch (Exception e) when (e is not OutOfMemoryException) { return; } throw new Exception("Refus attendu: " + label); }
byte[] channel = System.Text.Encoding.UTF8.GetBytes("{\"schema\":\"kermaria-managed-adapters-v1\",\"scope\":{\"organization_id\":\"org\"}}");
foreach (var fixture in new[] { channel, new byte[] { 0xef, 0xbb, 0xbf }.Concat(channel).ToArray() })
{
    using var channelJson = SignedLabL3Authorization.ParseManagedChannel(fixture);
    if (channelJson.RootElement.GetProperty("scope").GetProperty("organization_id").GetString() != "org") throw new Exception("Canal lu incorrectement");
}
Reject(() => { using var _ = SignedLabL3Authorization.ParseManagedChannel(new byte[] { 0xef, 0xbb }.Concat(channel).ToArray()); }, "BOM incomplet");
Reject(() => { using var _ = SignedLabL3Authorization.ParseManagedChannel(System.Text.Encoding.UTF8.GetBytes("{\"scope\":{},\"scope\":{}}")); }, "propriété dupliquée");
void Verify(LabL3Claims c, L3ActiveProfile p, Guid machine, DateTimeOffset time) => SignedLabL3Authorization.ValidateSigned(Envelope(c), p, pin, machine, cert, time);
Verify(claims, profileFixture, guest, now);
Reject(() => Verify(claims, profileFixture with { TransportRemotePort = 444 }, guest, now), "profil modifié");
Reject(() => Verify(claims with { Hub = "autre" }, profileFixture, guest, now), "hub");
Reject(() => Verify(claims, profileFixture, Guid.NewGuid(), now), "machine");
Reject(() => Verify(claims, profileFixture, guest, claims.ExpiresAt), "expiration");
Reject(() => Verify(claims, profileFixture, guest, claims.NotBefore.AddTicks(-1)), "prématurée");
Reject(() => Verify(claims with { ExpiresAt = now.AddDays(2) }, profileFixture, guest, now), "durée");
Reject(() => Verify(claims with { Mode = "ACTIVE_CANDIDATE" }, profileFixture, guest, now), "mode");
Reject(() => SignedLabL3Authorization.ValidateSigned(Envelope(claims), profileFixture, new string('0', 64), guest, cert, now), "pin");
var signed = JsonSerializer.Deserialize<LabL3Envelope>(Envelope(claims))!;
byte[] badSignature = Convert.FromBase64String(signed.Signature); badSignature[0] ^= 1;
var altered = JsonSerializer.SerializeToUtf8Bytes(signed with { Signature = Convert.ToBase64String(badSignature) });
Reject(() => SignedLabL3Authorization.ValidateSigned(altered, profileFixture, pin, guest, cert, now), "signature altérée");
using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var ecRequest = new CertificateRequest("CN=fixture-ec", ecdsa, HashAlgorithmName.SHA256);
using var ecCert = ecRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
string ecPin = ecCert.GetCertHashString(HashAlgorithmName.SHA256);
byte[] ecPayload = JsonSerializer.SerializeToUtf8Bytes(claims with { ControllerSha256 = ecPin });
byte[] ecEnvelope = JsonSerializer.SerializeToUtf8Bytes(new LabL3Envelope(Convert.ToBase64String(ecPayload), Convert.ToBase64String(ecdsa.SignData(ecPayload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))));
_ = SignedLabL3Authorization.ValidateSigned(ecEnvelope, profileFixture, ecPin, guest, ecCert, now);
var local = new IPEndPoint(IPAddress.Parse("198.18.1.2"), 0); var remote = new IPEndPoint(IPAddress.Parse("198.18.1.1"), 443);
Reject(() => QuicTransportActive.ValidateEndpoint(local, remote, "vpn.example.test"), "benchmark par défaut");
QuicTransportActive.ValidateEndpoint(local, remote, "vpn.example.test", allowBenchmarkTransport: true);
Reject(() => QuicTransportActive.ValidateEndpoint(new IPEndPoint(IPAddress.Loopback, 0), remote, "vpn.example.test", allowBenchmarkTransport: true), "loopback");
int mtuValue = 65535; var mtuWrites = new List<int>();
Task<int> ReadMtu(CancellationToken _) => Task.FromResult(mtuValue);
Task WriteMtu(int value, CancellationToken _) { mtuWrites.Add(value); mtuValue = value; return Task.CompletedTask; }
var mtuLease = await WintunMtuLease.AcquireAsync(ReadMtu, WriteMtu, CancellationToken.None);
if (mtuValue != 1500 || !mtuWrites.SequenceEqual(new[] { 1500 })) throw new Exception("Application MTU");
await mtuLease.RestoreAsync(); await mtuLease.RestoreAsync();
if (mtuValue != 65535 || !mtuWrites.SequenceEqual(new[] { 1500, 65535 })) throw new Exception("Restauration MTU");
mtuValue = 1500; mtuWrites.Clear();
var unchangedMtu = await WintunMtuLease.AcquireAsync(ReadMtu, WriteMtu, CancellationToken.None);
await unchangedMtu.RestoreAsync();
if (mtuWrites.Count != 0) throw new Exception("MTU déjà réglé modifié");
mtuValue = 65535; mtuWrites.Clear();
Task FailAfterMtuWrite(int value, CancellationToken _) { mtuWrites.Add(value); mtuValue = value; if (value == 1500) throw new IOException("fixture"); return Task.CompletedTask; }
bool failedMtu = false;
try { _ = await WintunMtuLease.AcquireAsync(ReadMtu, FailAfterMtuWrite, CancellationToken.None); }
catch (IOException) { failedMtu = true; }
if (!failedMtu || mtuValue != 65535 || !mtuWrites.SequenceEqual(new[] { 1500, 65535 })) throw new Exception("Restauration après échec MTU");
mtuValue = 65535; mtuWrites.Clear();
var changedMtu = await WintunMtuLease.AcquireAsync(ReadMtu, WriteMtu, CancellationToken.None);
mtuValue = 1400; failedMtu = false;
try { await changedMtu.RestoreAsync(); } catch (InvalidDataException) { failedMtu = true; }
if (!failedMtu || mtuValue != 1400 || !mtuWrites.SequenceEqual(new[] { 1500 })) throw new Exception("Modification MTU externe écrasée");
mtuValue = 65535; mtuWrites.Clear(); bool identityValid = true;
Task<int> ReadOwnedMtu(CancellationToken _) => identityValid ? Task.FromResult(mtuValue) : throw new InvalidDataException("fixture: identité modifiée");
var identityLease = await WintunMtuLease.AcquireAsync(ReadOwnedMtu, WriteMtu, CancellationToken.None);
identityValid = false; failedMtu = false;
try { await identityLease.RestoreAsync(); } catch (InvalidDataException) { failedMtu = true; }
if (!failedMtu || !mtuWrites.SequenceEqual(new[] { 1500 })) throw new Exception("Restauration sur interface différente");
Console.WriteLine("Tests LAB_ONLY : PASS (fixtures cryptographiques, sans validation native)");
