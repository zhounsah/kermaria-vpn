using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

internal static class QuicAdmissionV3LabTests
{
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static void Reject(Action action)
    {
        try { action(); } catch (AuthenticationException) { return; }
        throw new Exception("Invalid KVP3 response accepted");
    }
    internal static void Run()
    {
        var nonce = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var certificate = Enumerable.Range(1, 70).Select(i => (byte)i).ToArray();
        var request = QuicAdmissionV3Lab.Request("org-a", "hub", nonce);
        Check(request.Length == 32 && request.AsSpan(0, 8).SequenceEqual("KVP3\0\u0003\u0005\u0003"u8) &&
              request.AsSpan(8, 16).SequenceEqual(nonce) &&
              request.AsSpan(24).SequenceEqual("org-ahub"u8), "KVP3 request wire");
        var response = new byte[102];
        "KVA3"u8.CopyTo(response); response[4] = 3; response[5] = 1;
        nonce.CopyTo(response, 8);
        new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(response, 24);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(30), 10);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(32), 7);
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(36), 9);
        var future = checked((ulong)DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds());
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(44), future);
        Enumerable.Range(1, 16).Select(i => (byte)(i + 20)).ToArray().CopyTo(response, 52);
        SHA256.HashData(certificate).CopyTo(response, 68);
        response[100] = 5; response[101] = 3;
        var names = Encoding.ASCII.GetBytes("org-ahub");
        var accepted = QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-a", "hub",
            DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Check(accepted.Port == 7 && accepted.Vlan == 10 && accepted.Revision == 9 &&
              accepted.Mac.Span.SequenceEqual(new byte[] { 2, 0, 0, 0, 0, 1 }) &&
              accepted.SessionId.Length == 16, "KVA3 binding decoded");
        var id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var identity = new DriverIdentityLab(42, 5, id, [2, 0, 0, 0, 0, 1]);
        AuthorizedSessionProfileLab Profile(string org = "org-a", string hub = "hub", uint port = 7, ushort vlan = 10,
            byte[]? mac = null) => new(42, id, mac ?? [2, 0, 0, 0, 0, 1], org, hub, port, vlan);
        Check(accepted.Matches(Profile(), identity), "exact MAC/port/VLAN binding refused");
        foreach (var wrong in new[] { Profile(port: 8), Profile(vlan: 11), Profile(org: "org-b"), Profile(hub: "hub-b"),
            Profile(mac: [2, 0, 0, 0, 0, 2]), Profile(port: 0, vlan: 0) })
            Check(!accepted.Matches(wrong, identity), "foreign or unspecified KVP3 binding accepted");
        var fiveSecondsBefore = DateTimeOffset.FromUnixTimeSeconds(checked((long)future - 5));
        Check(accepted.LeaseTtlAt(fiveSecondsBefore.AddMinutes(-1), SessionLeaseProtocolLab.MaximumTtl) == SessionLeaseProtocolLab.MaximumTtl,
            "lease exceeds requested maximum");
        Check(accepted.LeaseTtlAt(fiveSecondsBefore, SessionLeaseProtocolLab.MaximumTtl) == 40_000_000,
            "lease exceeds policy lifetime less dispatch margin");
        Check(accepted.LeaseTtlAt(fiveSecondsBefore.AddMilliseconds(500), SessionLeaseProtocolLab.MaximumTtl) == 35_000_000,
            "fractional seconds must be accounted for");
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(checked((long)future - 1)), SessionLeaseProtocolLab.MaximumTtl));
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(checked((long)future)), SessionLeaseProtocolLab.MaximumTtl));
        Reject(() => accepted.LeaseTtlAt(DateTimeOffset.FromUnixTimeSeconds(-1), SessionLeaseProtocolLab.MaximumTtl));
        long anchor = 10 * Stopwatch.Frequency;
        long startSeconds = checked((long)future - 100);
        QuicAdmissionV3Lab ClockFixture() => QuicAdmissionV3Lab.Parse(response, names, nonce, certificate,
            "org-a", "hub", startSeconds, anchor);
        var backwards = ClockFixture();
        var wall = DateTimeOffset.FromUnixTimeSeconds(startSeconds);
        Check(backwards.LeaseTtlAt(wall.AddSeconds(80), SessionLeaseProtocolLab.MaximumTtl,
            anchor + 80 * Stopwatch.Frequency) == 180_000_000, "monotonic policy deadline");
        Reject(() => backwards.LeaseTtlAt(wall.AddSeconds(79), SessionLeaseProtocolLab.MaximumTtl,
            anchor + 81 * Stopwatch.Frequency));
        Reject(() => backwards.LeaseTtlAt(wall.AddSeconds(82), SessionLeaseProtocolLab.MaximumTtl,
            anchor + 82 * Stopwatch.Frequency));
        var frozen = ClockFixture();
        Reject(() => frozen.LeaseTtlAt(wall, SessionLeaseProtocolLab.MaximumTtl,
            anchor + 99 * Stopwatch.Frequency));
        var monotonicBackwards = ClockFixture();
        Reject(() => monotonicBackwards.LeaseTtlAt(wall.AddSeconds(1), SessionLeaseProtocolLab.MaximumTtl,
            anchor - 1));
        Reject(() => monotonicBackwards.LeaseTtlAt(wall.AddSeconds(2), SessionLeaseProtocolLab.MaximumTtl,
            anchor + 2 * Stopwatch.Frequency));
        // Counterexample for sampling before serialization: later samples
        // committed first make an earlier, still valid sample look like rollback.
        var unordered = ClockFixture();
        var earlierWall = wall.AddSeconds(1); var earlierTick = anchor + Stopwatch.Frequency;
        var laterWall = wall.AddSeconds(2); var laterTick = anchor + 2 * Stopwatch.Frequency;
        _ = unordered.LeaseTtlAt(laterWall, SessionLeaseProtocolLab.MaximumTtl, laterTick);
        Reject(() => unordered.LeaseTtlAt(earlierWall, SessionLeaseProtocolLab.MaximumTtl, earlierTick));

        // Model a preempted watcher and concurrent renewal. The second
        // caller must not sample a later clock value before the first commits.
        var concurrent = ClockFixture();
        using var firstSampleEntered = new ManualResetEventSlim();
        using var releaseFirstSample = new ManualResetEventSlim();
        using var secondStarted = new ManualResetEventSlim();
        using var secondSampleEntered = new ManualResetEventSlim();
        var firstCall = Task.Factory.StartNew(() => concurrent.LeaseTtlFromClock(
            SessionLeaseProtocolLab.MaximumTtl, () => wall.AddSeconds(1), () =>
            {
                firstSampleEntered.Set();
                if (!releaseFirstSample.Wait(TimeSpan.FromSeconds(3))) throw new TimeoutException();
                return anchor + Stopwatch.Frequency;
            }), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Check(firstSampleEntered.Wait(TimeSpan.FromSeconds(3)), "first clock sample not reached");
        var secondCall = Task.Factory.StartNew(() =>
        {
            secondStarted.Set();
            return concurrent.LeaseTtlFromClock(SessionLeaseProtocolLab.MaximumTtl,
                () => wall.AddSeconds(2), () => { secondSampleEntered.Set(); return anchor + 2 * Stopwatch.Frequency; });
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            Check(secondStarted.Wait(TimeSpan.FromSeconds(3)), "second caller not started");
            Check(!secondSampleEntered.Wait(TimeSpan.FromMilliseconds(100)), "clock samples escaped serialization");
        }
        finally { releaseFirstSample.Set(); }
        Check(Task.WaitAll([firstCall, secondCall], TimeSpan.FromSeconds(3)), "clock calls did not complete");
        Check(firstCall.Result == SessionLeaseProtocolLab.MaximumTtl && secondCall.Result == SessionLeaseProtocolLab.MaximumTtl,
            "preempted concurrent clock check rejected a valid admission");
        foreach (var offset in new[] { 0, 4, 5, 6, 8, 24, 68, 100 })
        {
            var tampered = (byte[])response.Clone(); tampered[offset] ^= 0x01;
            Reject(() => QuicAdmissionV3Lab.Parse(tampered, names, nonce, certificate, "org-a", "hub",
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        }
        foreach (var (offset, length) in new[] { (30, 2), (32, 4), (36, 8), (52, 16) })
        {
            var zeroed = (byte[])response.Clone();
            zeroed.AsSpan(offset, length).Clear();
            Reject(() => QuicAdmissionV3Lab.Parse(zeroed, names, nonce, certificate, "org-a", "hub", 0));
        }
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-b", "hub", 0));
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, certificate, "org-a", "hub",
            checked((long)future)));
        Reject(() => QuicAdmissionV3Lab.Parse(response, names, nonce, new byte[] { 3 }, "org-a", "hub", 0));
        Console.WriteLine("OK: KVP3 request and authenticated-server binding vectors, tamper and expiry refusals (no handshake)");
    }
}
