using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

internal static class SessionLeaseProtocolLabTests
{
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static void Reject<T>(Action action) where T : Exception
    { try { action(); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static byte[] Response(ulong deadline)
    {
        var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
        BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), deadline); return response;
    }
    internal static Task RunAsync()
    {
        var id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        byte[] mac = [2, 0, 0, 0, 0, 1];
        var profile = new AuthorizedSessionProfileLab(42, id, mac, "org-a", "hub");
        var identity = new DriverIdentityLab(42, 0x12345678, id, mac);
        using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity);
        Reject<InvalidOperationException>(() => lease.BeginRenew(SessionLeaseProtocolLab.MinimumTtl));
        Reject<ArgumentOutOfRangeException>(() => lease.BeginActivate(SessionLeaseProtocolLab.MinimumTtl - 1));
        Reject<ArgumentOutOfRangeException>(() => lease.BeginActivate(SessionLeaseProtocolLab.MaximumTtl + 1));
        var activate = lease.BeginActivate(SessionLeaseProtocolLab.MinimumTtl);
        Check(activate.Length == 88 && activate.AsSpan(0, 8).SequenceEqual("KVA1\u0001\0\0\0"u8), "activation header");
        Check(BinaryPrimitives.ReadUInt64LittleEndian(activate.AsSpan(8)) == 42 &&
              BinaryPrimitives.ReadUInt64LittleEndian(activate.AsSpan(16)) == 0x12345678 &&
              activate.AsSpan(24, 16).SequenceEqual(id) && activate.AsSpan(40, 6).SequenceEqual(mac) &&
              activate[46] == 0 && activate[47] == 0 &&
              activate.AsSpan(48, 16).SequenceEqual(OrganizationTagLab.ForId("org-a")) &&
              activate.AsSpan(64, 16).ToArray().Any(b => b != 0) &&
              BinaryPrimitives.ReadUInt64LittleEndian(activate.AsSpan(80)) == SessionLeaseProtocolLab.MinimumTtl, "activation fields");
        Reject<InvalidOperationException>(() => lease.BeginActivate(SessionLeaseProtocolLab.MinimumTtl));
        lease.AcceptResponse(Response(500));
        var renew = lease.BeginRenew(SessionLeaseProtocolLab.MaximumTtl);
        Check(renew.Length == 40 && renew.AsSpan(0, 8).SequenceEqual("KVR1\u0001\0\0\0"u8) &&
              renew.AsSpan(8, 16).SequenceEqual(activate.AsSpan(64, 16)) &&
              BinaryPrimitives.ReadUInt64LittleEndian(renew.AsSpan(24)) == 500 &&
              BinaryPrimitives.ReadUInt64LittleEndian(renew.AsSpan(32)) == SessionLeaseProtocolLab.MaximumTtl, "renewal fields");
        Reject<InvalidOperationException>(() => lease.BeginRenew(SessionLeaseProtocolLab.MinimumTtl));
        lease.AcceptResponse(Response(501));
        var revoke = lease.Revoke();
        Check(revoke.Length == 24 && revoke.AsSpan(0, 8).SequenceEqual("KVX1\u0001\0\0\0"u8) &&
              revoke.AsSpan(8, 16).SequenceEqual(activate.AsSpan(64, 16)) && revoke.SequenceEqual(lease.Revoke()), "idempotent revoke");
        Reject<InvalidOperationException>(() => lease.BeginRenew(SessionLeaseProtocolLab.MinimumTtl));
        Reject<InvalidOperationException>(() => lease.AcceptResponse(Response(600)));
        lease.Dispose();
        Reject<ObjectDisposedException>(() => lease.Revoke());

        using (var invalid = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity))
        {
            invalid.BeginActivate(SessionLeaseProtocolLab.MinimumTtl);
            var response = Response(123); response[7] = 1;
            Reject<InvalidDataException>(() => invalid.AcceptResponse(response));
            Reject<InvalidOperationException>(() => invalid.BeginActivate(SessionLeaseProtocolLab.MinimumTtl));
        }
        using (var stale = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity))
        {
            stale.BeginActivate(SessionLeaseProtocolLab.MinimumTtl); stale.AcceptResponse(Response(100));
            stale.BeginRenew(SessionLeaseProtocolLab.MinimumTtl);
            Reject<InvalidDataException>(() => stale.AcceptResponse(Response(100)));
            Reject<InvalidOperationException>(() => stale.BeginRenew(SessionLeaseProtocolLab.MinimumTtl));
        }
        using (var simultaneous = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity))
        {
            simultaneous.BeginActivate(SessionLeaseProtocolLab.MinimumTtl); simultaneous.AcceptResponse(Response(100));
            int granted = 0, denied = 0;
            Parallel.For(0, 2, _ => {
                try { simultaneous.BeginRenew(SessionLeaseProtocolLab.MinimumTtl); Interlocked.Increment(ref granted); }
                catch (InvalidOperationException) { Interlocked.Increment(ref denied); }
            });
            Check(granted == 1 && denied == 1, "concurrent renew replay");
        }
        using (var other = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity))
            Check(!other.BeginActivate(SessionLeaseProtocolLab.MinimumTtl).AsSpan(64, 16).SequenceEqual(activate.AsSpan(64, 16)), "nonce reused");
        Reject<InvalidDataException>(() => SessionLeaseProtocolLab.PrepareAfterAdmission(profile, new DriverIdentityLab(42, 1, id, [2,0,0,0,0,2])));
        Console.WriteLine("OK: KVA1/KVR0/KVR1/KVX1 LAB_ONLY codec, sequencing, concurrent renewal and terminal revocation (no device)");
        return Task.CompletedTask;
    }
}
