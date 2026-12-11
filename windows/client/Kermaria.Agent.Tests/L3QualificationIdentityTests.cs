using System.Buffers.Binary;
using System.Security.Authentication;
using System.Text;
using Kermaria.Agent;

internal static class L3QualificationIdentityTests
{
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
