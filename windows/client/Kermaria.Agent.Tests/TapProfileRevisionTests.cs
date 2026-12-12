using System.Buffers.Binary;
using System.Security.Authentication;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal static class TapProfileRevisionTests
{
    // In-memory KVP4 peer: parses the real request and echoes its nonce, but
    // deliberately provides no TLS, LDAP or native TAP evidence.
    private sealed class AdmissionStream(string defect = "none", ulong revision = 5) : Stream
    {
        private MemoryStream? response;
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
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> request, CancellationToken stop = default)
        {
            if (!request.Span[..4].SequenceEqual("KVP4"u8) || request.Span[6] != 2)
                throw new InvalidOperationException("L2 request missing");
            byte[] data = new byte[109];
            "KVA4"u8.CopyTo(data); BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(4), 4);
            data[6] = defect == "layer" ? (byte)3 : (byte)2; data[7] = 4; data[8] = 4;
            request.Span.Slice(13, 16).CopyTo(data.AsSpan(9));
            if (defect == "nonce") data[9] ^= 1;
            data[25] = 1;
            BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(41), revision);
            BinaryPrimitives.WriteUInt64BigEndian(data.AsSpan(49), (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 120);
            BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(57), 1);
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(61), 1);
            new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(data, 63);
            if (defect != "subject") data[69] = 1;
            "org1hub1"u8.CopyTo(data.AsSpan(101));
            if (defect == "organization") data[101] = (byte)'x';
            if (defect == "hub") data[105] = (byte)'x';
            response = new MemoryStream(data);
            return ValueTask.CompletedTask;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default) =>
            (response ?? throw new InvalidOperationException()).ReadAsync(buffer, stop);
        protected override void Dispose(bool disposing) { if (disposing) response?.Dispose(); base.Dispose(disposing); }
    }

    internal static async Task Run()
    {
        byte[] mac = [2, 0, 0, 0, 0, 1];
        var profile = new L3ActiveProfile("fixture", "Fixture", "020000000001", "", "", "", 1, 1, 2,
            "fixture", "192.0.2.1", "192.0.2.2", 443, "fixture.invalid", "org1", "hub1", "", "",
            Authentication: "DirectoryPassword", EthernetDhcp: true);
        async Task<QuicAdmissionV3Lab> Admit(string defect = "none", ulong revision = 5)
        {
            using var stream = new AdmissionStream(defect, revision);
            byte[] user = "fixture-account"u8.ToArray(), password = "fixture-secret"u8.ToArray();
            using var credentials = new DirectoryCredential(user, password);
            try { return await TlsTransportActive.AdmitDataAsync(stream, "org1", "hub1", 2, null, credentials, false, CancellationToken.None); }
            finally
            {
                if (user.Any(x => x != 0) || password.Any(x => x != 0))
                    throw new InvalidOperationException("credentials not erased");
            }
        }
        var admission = await Admit();
        Exception? Check(QuicAdmissionV3Lab value, L3ActiveProfile? selected, string org = "org1", string hub = "hub1", byte[]? address = null)
        {
            try { ActiveEthernetSession.RequireTapAdmission(value, selected, org, hub, address ?? mac); return null; }
            catch (AuthenticationException error) { return error; }
        }
        string? Status(Exception? error)
        {
            var status = new ActiveSessionStatus("fixture", VpnProtocols.Kermaria, "org1", "hub1", null);
            status.End(error, false);
            var snapshot = status.Read("Faulted");
            string json = JsonSerializer.Serialize(snapshot);
            if (snapshot.Observation is not null || json.Contains("fixture-secret") || json.Contains("fixture-account"))
                throw new InvalidOperationException("status exposed authentication data or false observation");
            return snapshot.DisconnectReason;
        }
        foreach (var defect in new[] { "layer", "nonce", "subject", "organization", "hub" })
        {
            try { await Admit(defect); throw new InvalidOperationException("invalid KVP4 accepted: " + defect); }
            catch (AuthenticationException error) when (Status(error) == "authentication_or_security_failure") { }
        }
        if (Status(new AuthenticationException("fixture-secret")) != "authentication_or_security_failure" ||
            Status(new InvalidOperationException("fixture-secret")) == "profile_outdated")
            throw new InvalidOperationException("unknown or authentication failure misclassified");
        if (Status(Check(admission, profile)) != "profile_outdated") throw new InvalidOperationException("stale r2/r5 not diagnosed");
        if (Check(admission, profile with { Revision = 5 }) is not null) throw new InvalidOperationException("equal revision denied");
        if (Check(admission, null) is not null) throw new InvalidOperationException("direct connection changed");
        foreach (var failure in new[] {
            Check(admission, profile with { Revision = 6 }), Check(admission, profile, org: "other"),
            Check(admission, profile, hub: "other"), Check(admission, profile with { Port = 2 }),
            Check(admission, profile with { Vlan = 2 }), Check(admission, profile, address: [2, 0, 0, 0, 0, 2]),
            Check(admission, profile with { Authentication = "unknown" }) })
            if (failure is not AuthenticationException || Status(failure) != "authentication_or_security_failure")
                throw new InvalidOperationException("non-stale security failure was disclosed or accepted");
        var soonExpired = QuicAdmissionV3Lab.FromV4(mac, admission.SessionId.ToArray(), 1, 1, 5,
            (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 1, "org1", "hub1", admission.DirectoryIdentity);
        if (Status(Check(soonExpired, profile)) != "authentication_or_security_failure")
            throw new InvalidOperationException("expired admission was diagnosed as stale profile");
        var noIdentity = QuicAdmissionV3Lab.FromV4(mac, admission.SessionId.ToArray(), 1, 1, 5,
            admission.ExpiresAtUnixSeconds, "org1", "hub1");
        var wrongLayer = QuicAdmissionV3Lab.FromV4(mac, admission.SessionId.ToArray(), 1, 1, 5,
            admission.ExpiresAtUnixSeconds, "org1", "hub1", admission.DirectoryIdentity! with { Layer = 3 });
        if (Status(Check(noIdentity, profile)) != "authentication_or_security_failure" ||
            Status(Check(wrongLayer, profile)) != "authentication_or_security_failure")
            throw new InvalidOperationException("missing or wrong-layer identity was diagnosed as stale profile");
        Exception stale = Check(admission, profile)!;
        if (ActiveConnectionPolicy.Retryable(stale) || PasswordReconnectIntent.IsTransient(stale))
            throw new InvalidOperationException("stale profile retried automatically");
        bool transportClosed = false, deviceClosed = false;
        try
        {
            await PasswordReconnectEthernetLifetime.RunAsync(() => Task.FromException(stale),
                () => { transportClosed = true; return ValueTask.CompletedTask; },
                () => { deviceClosed = true; return ValueTask.CompletedTask; }, () => false, CancellationToken.None);
            throw new InvalidOperationException("stale failure disappeared during cleanup");
        }
        catch (AuthenticationException error) when (Status(error) == "profile_outdated") { }
        if (!transportClosed || !deviceClosed) throw new InvalidOperationException("stale session resources not closed");
        try
        {
            await PasswordReconnectEthernetLifetime.RunAsync(() => Task.FromException(stale),
                () => ValueTask.FromException(new IOException("fixture-secret")),
                () => ValueTask.CompletedTask, () => false, CancellationToken.None);
            throw new InvalidOperationException("cleanup failure ignored");
        }
        catch (AggregateException error) when (Status(error) == "cleanup_unconfirmed") { }
        Console.WriteLine("PASS KVP4 L2 fixture: stale profile only after matching admission; generic refusals, expiry and cleanup precedence");
    }
}
