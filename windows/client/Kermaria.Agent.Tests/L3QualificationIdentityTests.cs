using System.Buffers.Binary;
using System.Security.Authentication;
using System.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NetworkAccess;

internal static class L3QualificationIdentityTests
{
    private const int GrantExpiryMarginSeconds = 5;

    private sealed class GrantStream(ECDsa signer, string defect,
        Func<PasswordNetworkGrant, DateTimeOffset, SignedNetworkGrant>? issueGrant = null) : Stream
    {
        private MemoryStream? input;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default)
        {
            byte[] request = buffer.ToArray();
            if (request[6] != 0x83) throw new InvalidDataException("KVP4 grant flag absent");
            var nonce = request.AsSpan(13, 16).ToArray();
            var generation = new byte[16]; generation[0] = 1;
            var subject = new byte[32]; subject[0] = 1;
            byte[] names = "org1hub1"u8.ToArray();
            byte[] header = new byte[101 + names.Length];
            "KVA4"u8.CopyTo(header); BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), 4);
            header[6] = 3; header[7] = 4; header[8] = 4; nonce.CopyTo(header, 9); generation.CopyTo(header, 25);
            BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(41), 2);
            var now = DateTimeOffset.UtcNow;
            long expires = now.ToUnixTimeSeconds() + 120;
            BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(49), (ulong)expires);
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(57), 1); BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(61), 1);
            new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(header, 63); subject.CopyTo(header, 69); names.CopyTo(header, 101);
            var grantNonce = nonce.ToArray(); if (defect == "binding") grantNonce[0] ^= 1;
            var grant = new PasswordNetworkGrant(PasswordNetworkGrantVerifier.Schema, "org1", "hub1", subject, generation,
                grantNonce, 2, 1, 1, "10.253.0.1", "10.253.0.2", "020000000001", "020000000002",
                now.AddSeconds(-1), DateTimeOffset.FromUnixTimeSeconds(expires - GrantExpiryMarginSeconds), ["10.254.0.0/16"],
                [new("fixture.example", ["10.254.0.53"])]);
            using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var envelope = issueGrant is null
                ? PasswordNetworkGrantVerifier.Sign(grant, defect == "signature" ? wrong : signer, now)
                : issueGrant(grant, now);
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            if (defect == "json") json = "{"u8.ToArray();
            if (defect == "duplicate") json = "{\"payload\":\"a\",\"payload\":\"b\",\"signature\":\"a\"}"u8.ToArray();
            if (defect == "mixed-case") json = "{\"payload\":\"a\",\"Payload\":\"b\",\"signature\":\"a\"}"u8.ToArray();
            byte[] length = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(length,
                defect == "zero" ? 0u : defect == "oversize" ? 8193u : (uint)json.Length);
            input = new MemoryStream(defect == "eof" ? header : defect == "short" ? [.. header, .. length, .. json[..^1]] : [.. header, .. length, .. json]);
            Array.Clear(request);
            return ValueTask.CompletedTask;
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default)
        {
            if (defect == "timeout" && input!.Position >= 109) await Task.Delay(Timeout.Infinite, stop);
            return await (input ?? throw new InvalidOperationException()).ReadAsync(buffer, stop);
        }
        protected override void Dispose(bool disposing) { if (disposing) input?.Dispose(); base.Dispose(disposing); }
    }

    private static L3ActiveProfile GrantProfile(string spki) =>
        new("fixture", "Fixture", "020000000001", "020000000002", "10.253.0.1", "10.253.0.2",
            1, 1, 2, "Fixture Wintun", "192.168.10.2", "192.168.10.1", 443, "fixture.invalid", "org1", "hub1", "", "",
            DeploymentScope: "fixture", Authentication: "DirectoryPassword", PasswordNetworkGrantSigningSpki: spki);

    internal static async Task RunPasswordGrantAntiReplay()
    {
        using var previousKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var replacementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var previousProfile = GrantProfile(Convert.ToBase64String(previousKey.ExportSubjectPublicKeyInfo()));
        var replacementProfile = GrantProfile(Convert.ToBase64String(replacementKey.ExportSubjectPublicKeyInfo()));

        static async Task<QuicAdmissionV3Lab> Admit(L3ActiveProfile profile, ECDsa key,
            Func<PasswordNetworkGrant, DateTimeOffset, SignedNetworkGrant>? issue = null)
        {
            using var stream = new GrantStream(key, "none", issue);
            using var credential = new DirectoryCredential("fixture-user"u8.ToArray(), "fixture-password"u8.ToArray());
            return await TlsTransportActive.AdmitDataAsync(stream, profile.Organization, profile.Hub, 3,
                null, credential, false, CancellationToken.None, profile);
        }

        static async Task RequireRefusal(Task<QuicAdmissionV3Lab> pending, string test, Func<Exception?, bool> expected)
        {
            try { await pending; }
            catch (AuthenticationException error) when (expected(error.InnerException))
            {
                Console.WriteLine("PASS KVP4 grant refused: " + test);
                return;
            }
            throw new InvalidOperationException("KVP4 admission accepted: " + test);
        }

        SignedNetworkGrant? earlierEnvelope = null;
        var earlier = await Admit(previousProfile, previousKey,
            (grant, now) => earlierEnvelope = PasswordNetworkGrantVerifier.Sign(grant, previousKey, now));
        var current = await Admit(replacementProfile, replacementKey);
        if (earlier.PasswordGrant is null || current.PasswordGrant is null || earlierEnvelope is null)
            throw new InvalidOperationException("Both explicitly approved fixture keys must admit their matching grant");
        Console.WriteLine("PASS KVP4 matching grants accepted with each explicitly approved key");

        static bool BindingRefusal(Exception? error) =>
            error is InvalidDataException { Message: "Droit réseau Password lié à une autre admission" };

        var replay = earlierEnvelope;
        await RequireRefusal(Admit(previousProfile, previousKey, (_, _) => replay), "previous nonce", BindingRefusal);
        await RequireRefusal(Admit(replacementProfile, previousKey), "previous key after approval of the replacement",
            error => error is CryptographicException);

        (string Case, Func<PasswordNetworkGrant, PasswordNetworkGrant> Change)[] mismatches =
        [
            ("other generation", grant => grant with { Generation = [2, .. grant.Generation[1..]] }),
            ("older revision", grant => grant with { Revision = grant.Revision - 1 }),
            ("other subject", grant => grant with { SubjectHash = [2, .. grant.SubjectHash[1..]] }),
            ("expiry beyond KVA4", grant => grant with { ExpiresAt = grant.ExpiresAt.AddSeconds(GrantExpiryMarginSeconds + 1) })
        ];
        foreach (var (test, change) in mismatches)
            await RequireRefusal(Admit(replacementProfile, replacementKey,
                (grant, now) => PasswordNetworkGrantVerifier.Sign(change(grant), replacementKey, now)), test, BindingRefusal);

        await RequireRefusal(Admit(replacementProfile, replacementKey, (grant, now) =>
        {
            var expired = grant with { NotBefore = now.AddMinutes(-2), ExpiresAt = now.AddMinutes(-1) };
            return PasswordNetworkGrantVerifier.Sign(expired, replacementKey, expired.NotBefore);
        }), "expired grant", error => error is InvalidDataException { Message: "Droit réseau Password expiré ou durée incohérente" });
    }

    private static async Task CheckPasswordGrantWire()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var profile = GrantProfile(spki);
        if (InstalledPolicy.Hash(profile) == InstalledPolicy.Hash(profile with { PasswordNetworkGrantSigningSpki = null }))
            throw new InvalidOperationException("profile hash omitted grant anchor");
        foreach (string defect in new[] { "none", "binding", "signature", "json", "duplicate", "mixed-case", "zero", "oversize", "eof", "short", "timeout" })
        {
            using var stream = new GrantStream(key, defect);
            using var credentials = new DirectoryCredential("fixture-user"u8.ToArray(), "fixture-password"u8.ToArray());
            using var cancellation = new CancellationTokenSource();
            if (defect == "timeout") cancellation.CancelAfter(TimeSpan.FromMilliseconds(50));
            bool accepted = false;
            try
            {
                var admission = await TlsTransportActive.AdmitDataAsync(stream, "org1", "hub1", 3, null, credentials, false, cancellation.Token, profile);
                L3ActiveSession.RequirePasswordL3Admission(profile, Convert.FromHexString(profile.LocalMac), admission, admission);
                accepted = admission.PasswordGrant?.Routes.SequenceEqual(["10.254.0.0/16"]) == true &&
                    admission.PasswordGrant.Dns.Single().Servers.Single() == "10.254.0.53";
                if (accepted)
                {
                    var grant = admission.PasswordGrant!;
                    var dns = L3ActiveSession.PasswordDnsChangeSet(profile.Id, grant, Guid.NewGuid(), 19);
                    if (dns.Routes.Length != 0 || dns.Dns.Single().Suffix != "fixture.example" ||
                        dns.Dns.Single().Servers.Single() != "10.254.0.53" || dns.SessionGeneration != new Guid(grant.Generation))
                        throw new InvalidOperationException("DNS operation lost the verified session scope");
                    var shortGrant = grant with { ExpiresAt = DateTimeOffset.UtcNow.AddMilliseconds(120) };
                    Task idle = L3ActiveSession.WatchPasswordGrantLifetimeAsync(shortGrant, TimeProvider.System, CancellationToken.None);
                    try
                    {
                        await idle.WaitAsync(TimeSpan.FromSeconds(3));
                        throw new InvalidOperationException("Idle password grant survived expiration");
                    }
                    catch (InvalidDataException) { }
                }
            }
            catch (Exception error) when (defect != "none" && error is AuthenticationException or InvalidDataException or EndOfStreamException or CryptographicException or JsonException or OperationCanceledException) { }
            if (accepted != (defect == "none")) throw new InvalidOperationException("grant wire refusal failed: " + defect);
        }
        int attempts = 0;
        try
        {
            await ActiveTlsSelection.ConnectAsync([new("192.0.2.1", 443), new("192.0.2.2", 443)], async (_, stop) =>
            {
                attempts++;
                using var stream = new GrantStream(key, "signature");
                using var credentials = new DirectoryCredential("fixture-user"u8.ToArray(), "fixture-password"u8.ToArray());
                return await TlsTransportActive.AdmitDataAsync(stream, "org1", "hub1", 3, null, credentials, false, stop, profile);
            }, CancellationToken.None);
            throw new InvalidOperationException("invalid signature accepted");
        }
        catch (AuthenticationException) { }
        if (attempts != 1) throw new InvalidOperationException("signature refusal triggered endpoint downgrade");
        Console.WriteLine("PASS KVP4 grant framing, signed DNS scope, idle expiration, binding, signature, EOF, length and timeout refusals");
    }
    private sealed class AdmissionStream(string defect) : Stream
    {
        private MemoryStream? response;
        internal byte[] EchoedNonce { get; private set; } = [];
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default)
        {
            stop.ThrowIfCancellationRequested();
            byte[] request = buffer.ToArray();
            if (!request.AsSpan(0, 4).SequenceEqual("KVP4"u8) || request[6] != 3)
                throw new InvalidDataException("L3 request not sent");
            byte[] names = Encoding.UTF8.GetBytes("org1hub1");
            byte[] result = new byte[101 + names.Length];
            "KVA4"u8.CopyTo(result); BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(4), 4);
            result[6] = defect == "layer" ? (byte)2 : (byte)3;
            result[7] = 4; result[8] = 4;
            EchoedNonce = request.AsSpan(13, 16).ToArray();
            EchoedNonce.CopyTo(result, 9);
            if (defect == "nonce") result[9] ^= 1;
            if (defect != "session") result[25] = 1;
            BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(41), 2);
            BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(49), (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + (defect == "expired" ? 0UL : 120UL));
            BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(57), 1);
            BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(61), 1);
            new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(result, 63);
            if (defect != "subject") result[69] = 1;
            if (defect == "organization") names[0] = (byte)'x';
            if (defect == "hub") names[4] = (byte)'x';
            names.CopyTo(result, 101); response = new MemoryStream(result);
            Array.Clear(request);
            return ValueTask.CompletedTask;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default) =>
            (response ?? throw new InvalidOperationException("request missing")).ReadAsync(buffer, stop);
        protected override void Dispose(bool disposing) { if (disposing) response?.Dispose(); base.Dispose(disposing); }
    }

    internal static async Task Run()
    {
        await CheckPasswordGrantWire();
        await RunPasswordGrantAntiReplay();
        foreach (string defect in new[] { "none", "layer", "nonce", "organization", "hub", "subject", "session", "expired" })
        {
            using var stream = new AdmissionStream(defect);
            byte[] user = "fixture-user"u8.ToArray(), password = "fixture-password"u8.ToArray();
            using var credential = new DirectoryCredential(user, password);
            try
            {
                var admission = await DirectoryAdmissionV4.AdmitAsync(stream, "org1", "hub1", 3, credential, CancellationToken.None);
                if (defect != "none" || !admission.MatchesAccess("org1", "hub1", 1, 1, new byte[] { 2, 0, 0, 0, 0, 1 }))
                    throw new InvalidOperationException("L3 identity or refusal unexpected: " + defect);
                if (admission.DirectoryIdentity is not { Layer: 3 } identity ||
                    !identity.Nonce.AsSpan().SequenceEqual(stream.EchoedNonce) ||
                    identity.SubjectHash.Length != 32 || identity.SubjectHash[0] != 1 ||
                    identity.SubjectHash.Skip(1).Any(value => value != 0))
                    throw new InvalidOperationException("Authenticated KVA4 identity was lost");
                CheckInstalledAdmission(admission, identity);
            }
            catch (AuthenticationException) when (defect != "none") { }
            if (user.Any(b => b != 0) || password.Any(b => b != 0))
                throw new InvalidOperationException("attempt credentials were not erased");
        }
        Console.WriteLine("PASS KVP4 L3 wire identity and installed scope: subject, generation, nonce, revision, expiry and credential erasure");
    }

    private static void CheckInstalledAdmission(QuicAdmissionV3Lab admission, DirectoryAdmissionIdentity identity)
    {
        byte[] mac = [2, 0, 0, 0, 0, 1];
        var profile = new L3ActiveProfile("fixture", "Fixture", "020000000001", "020000000002",
            "10.253.0.1", "10.253.0.2", 1, 1, 2, "Fixture Wintun",
            "192.168.10.2", "192.168.10.1", 443, "fixture.invalid", "org1", "hub1", "", "",
            Authentication: "DirectoryPassword");
        L3ActiveSession.RequirePasswordL3Admission(profile, mac, admission, admission);

        QuicAdmissionV3Lab Copy(DirectoryAdmissionIdentity? next, ulong revision = 2,
            byte[]? generation = null, string organization = "org1") =>
            QuicAdmissionV3Lab.FromV4(mac, generation ?? admission.SessionId.ToArray(), 1, 1, revision,
                admission.ExpiresAtUnixSeconds, organization, "hub1", next);

        var otherGeneration = admission.SessionId.ToArray();
        otherGeneration[0] = 2;
        (string Case, QuicAdmissionV3Lab Value)[] cases =
        [
            ("other subject", Copy(identity with { SubjectHash = identity.SubjectHash.SetItem(0, 2) })),
            ("other session", Copy(identity, generation: otherGeneration)),
            ("other nonce", Copy(identity with { Nonce = identity.Nonce.SetItem(0, (byte)(identity.Nonce[0] ^ 1)) })),
            ("older revision", Copy(identity, revision: 1)),
            ("other organization", Copy(identity, organization: "org2")),
            ("L2 admission", Copy(identity with { Layer = 2 })),
            ("certificate admission", Copy(null)),
        ];
        foreach (var (test, value) in cases)
        {
            try
            {
                L3ActiveSession.RequirePasswordL3Admission(profile, mac, admission, value);
                throw new InvalidOperationException("Unexpected admission: " + test);
            }
            catch (AuthenticationException) { }
        }
    }
}
