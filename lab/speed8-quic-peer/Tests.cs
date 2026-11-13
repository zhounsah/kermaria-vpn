using System.Security.Authentication;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;

internal static class Tests
{
    internal static async Task Run()
    {
        var p = new Policy("LAB_ONLY", "28A326A2-2BB1-4480-899E-71825C2B9405", "org-lab", "speed8-l3", 1,
            "028800000002", "028800000001", 801, 88, "10.254.88.1", "10.254.88.2", Policy.ClientHash, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 300);
        p.Validate(); Deny(() => (p with { Port = 802 }).Validate()); Deny(() => (p with { ExpiresAtUnixSeconds = 1 }).Validate());
        byte[] nonce = Enumerable.Repeat((byte)0x23, 16).ToArray();
        // Request is the actual linked Agent method, not a handwritten reproduction.
        byte[] request = QuicAdmissionV3Lab.Request(p.Organization, p.Hub, nonce);
        var stages = new List<string>();
        var duplex = new Duplex(request); await Admission.Serve(duplex, p, CancellationToken.None, stages.Add);
        var response = duplex.Output.ToArray();
        if (response.Length != 102 + p.Organization.Length + p.Hub.Length || !response.AsSpan(0, 4).SequenceEqual("KVA3"u8) || !response.AsSpan(8, 16).SequenceEqual(nonce) ||
            !response.AsSpan(68, 32).SequenceEqual(Convert.FromHexString(Policy.ClientHash)) || response[35] != 33 || response[31] != 88) throw new Exception("Encodage KVP3 incorrect");
        if (!stages.SequenceEqual(new[] { "admission_header", "admission_names", "admission_policy", "admission_response" })) throw new Exception("Étapes admission incorrectes");
        // The real public client DER is not present in the self-test: replace only
        // its digest in a copy to exercise the real Agent parser with fixture bytes.
        byte[] fixtureDer = [1, 2, 3]; byte[] fixtureResponse = response.ToArray(); SHA256.HashData(fixtureDer).CopyTo(fixtureResponse, 68);
        var parsed = QuicAdmissionV3Lab.Parse(fixtureResponse.AsSpan(0, 102), fixtureResponse.AsSpan(102), nonce, fixtureDer, p.Organization, p.Hub, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if (parsed.Port != p.Port || parsed.Vlan != p.Vlan || parsed.Revision != p.Revision || !parsed.Mac.Span.SequenceEqual(Convert.FromHexString(p.ClientMac))) throw new Exception("Analyse Agent KVP3 incorrecte");
        byte[] badNonce = nonce.ToArray(); badNonce[0] ^= 1;
        Deny(() => QuicAdmissionV3Lab.Parse(fixtureResponse.AsSpan(0, 102), fixtureResponse.AsSpan(102), badNonce, fixtureDer, p.Organization, p.Hub, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        Deny(() => QuicAdmissionV3Lab.Parse(fixtureResponse.AsSpan(0, 102), fixtureResponse.AsSpan(102), nonce, [4, 5, 6], p.Organization, p.Hub, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        Array.Clear(request, 8, 16); await DenyAsync(() => Admission.Serve(new Duplex(request), p, CancellationToken.None), "kvp3_zero_nonce");
        request = QuicAdmissionV3Lab.Request(p.Organization, p.Hub, nonce); request[24] ^= 1; await DenyAsync(() => Admission.Serve(new Duplex(request), p, CancellationToken.None), "organization_mismatch");
        request = QuicAdmissionV3Lab.Request(p.Organization, p.Hub, nonce); request[24 + p.Organization.Length] ^= 1; await DenyAsync(() => Admission.Serve(new Duplex(request), p, CancellationToken.None), "hub_mismatch");
        using var rsa = RSA.Create(2048); var certRequest = new CertificateRequest("CN=fixture-non-ca", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        using var sanKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Certificate2 Fixture(string sanName)
        {
            var requestCert = new CertificateRequest("CN=fixture-non-ca", sanKey, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder(); san.AddDnsName(sanName); requestCert.CertificateExtensions.Add(san.Build());
            return requestCert.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        }
        using var expectedClient = Fixture(ClientCertificateDecision.ExpectedClientDns);
        using var wrongClient = Fixture("other.lab.home.bzh");
        using var wildcardClient = Fixture("*.lab.home.bzh");
        var mismatch = SslPolicyErrors.RemoteCertificateNameMismatch;
        ClientCertificateDecision Decide(X509Certificate2 c, SslPolicyErrors errors, bool chain = true) =>
            ClientCertificateDecision.Evaluate(c, errors, SHA256.HashData(c.RawData), _ => chain);
        if (!Decide(expectedClient, mismatch).Accepted || !Decide(expectedClient, SslPolicyErrors.None).Accepted ||
            Decide(wrongClient, mismatch).Accepted || Decide(wildcardClient, mismatch).Accepted ||
            Decide(expectedClient, mismatch | SslPolicyErrors.RemoteCertificateChainErrors).Accepted ||
            Decide(expectedClient, mismatch, false).Accepted ||
            ClientCertificateDecision.Evaluate(expectedClient, mismatch, new byte[32], _ => true).Accepted ||
            ClientCertificateDecision.Evaluate(null, SslPolicyErrors.RemoteCertificateNotAvailable, new byte[32], _ => true).Accepted)
            throw new Exception("Validation SAN/pin/chaîne incorrecte");
        string basePath = Path.Combine(Environment.CurrentDirectory, ".speed8-policy-test-" + Guid.NewGuid().ToString("N"));
        try {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(p); File.WriteAllBytes(basePath, bytes);
            File.WriteAllBytes(basePath + ".sig", rsa.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            _ = Policy.Load(basePath, basePath + ".sig", cert);
            bytes[10] ^= 1; File.WriteAllBytes(basePath, bytes); Deny(() => Policy.Load(basePath, basePath + ".sig", cert));
        } finally { File.Delete(basePath); File.Delete(basePath + ".sig"); }
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecCert = new CertificateRequest("CN=fixture-non-ca", ec, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        try {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(p); File.WriteAllBytes(basePath, bytes);
            Signer.Run("--sign", basePath, basePath + ".sig", ecCert); _ = Policy.Load(basePath, basePath + ".sig", ecCert);
            if (!ec.VerifyData(bytes, File.ReadAllBytes(basePath + ".sig"), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new Exception("Signature P1363 de politique incorrecte");
            File.Delete(basePath + ".sig");
            var now = DateTimeOffset.UtcNow; var claims = new ClientClaims("LAB_ONLY", new string('A', 64), "lab-org", "lab", Guid.NewGuid(), now.AddMinutes(-1), now.AddMinutes(5), Policy.ControllerHash);
            bytes = JsonSerializer.SerializeToUtf8Bytes(claims); File.WriteAllBytes(basePath, bytes); Signer.Run("--sign-envelope", basePath, basePath + ".sig", ecCert);
            using var envelope = JsonDocument.Parse(File.ReadAllBytes(basePath + ".sig"));
            var signature = Convert.FromBase64String(envelope.RootElement.GetProperty("Signature").GetString()!);
            if (!ec.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new Exception("Signature enveloppe incorrecte");
            Deny(() => Signer.ValidateClaims(JsonSerializer.SerializeToUtf8Bytes(claims with { Mode = "ACTIVE" })));
        } finally { File.Delete(basePath); File.Delete(basePath + ".sig"); }
        using var wire = new MemoryStream(); using var codec = new QuicFrameCodecLab(wire, false); byte[] frame = new byte[60];
        await codec.WriteAsync(frame, CancellationToken.None); wire.Position = 0; if (!(await codec.ReadAsync(CancellationToken.None)).SequenceEqual(frame)) throw new Exception("Codec incorrect");
        Console.WriteLine("PASS: SAN client exact et refus SAN/pin/chaîne, KVP3 Agent, signatures fixtures et cadrage; aucune connexion ni pilote");
    }
    static void Deny(Action f) { try { f(); } catch (AuthenticationException) { return; } throw new Exception("Refus attendu absent"); }
    static async Task DenyAsync(Func<Task> f, string code) { try { await f(); } catch (PeerFailure e) when (e.Code == code) { return; } throw new Exception("Code de refus attendu absent"); }
    sealed class Duplex(byte[] request) : Stream
    {
        readonly MemoryStream input = new(request); internal readonly MemoryStream Output = new();
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException(); public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] b, int o, int c) => input.Read(b, o, c);
        public override ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken t = default) => input.ReadAsync(b, t);
        public override void Write(byte[] b, int o, int c) => Output.Write(b, o, c);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> b, CancellationToken t = default) => Output.WriteAsync(b, t);
        public override void Flush() { } public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException(); public override void SetLength(long v) => throw new NotSupportedException();
    }
}
