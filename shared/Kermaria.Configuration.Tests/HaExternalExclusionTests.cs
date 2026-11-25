using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal static class HaExternalExclusionTests
{
    private const HaExclusiveRole Config = HaExclusiveRole.Configuration;
    private const HaExclusiveRole Vip = HaExclusiveRole.IngressVip;
    private static readonly string Resource = new('a', 64);
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web);

    internal static async Task RunAsync(string root)
    {
        string fixture = Path.Combine(Path.GetFullPath(root), "ha-external-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(Path.GetFullPath(root));
        StorageSecurity.EnsurePrivateDirectory(fixture);
        var topology = new HaRoleTopology("fixture-cluster", 7, "node-b", "node-a", "node-a", "node-a");
        var authority = new HaRoleAuthority(fixture, topology, machineOwned: false);
        authority.Initialize(Config);
        authority.Initialize(Vip);
        var initial = authority.Read(Config);
        var vip = authority.Read(Vip);
        string journal = Path.Combine(fixture, "ha-v1-configuration.journal");
        byte[] initialBytes = File.ReadAllBytes(journal);
        var clock = new FixtureClock();
        using var signer = RSA.Create(3072);
        using var wrongSigner = RSA.Create(3072);
        byte[] publicKey = signer.ExportSubjectPublicKeyInfo();
        HaExternalExclusionEnvelope Sign(HaExternalExclusionChallenge challenge, RSA key)
        {
            var receipt = new HaExternalExclusionReceipt("kermaria-ha-external-exclusion-v1", challenge,
                Guid.NewGuid(), "fenced-until-reconciled", clock.GetUtcNow(), clock.GetUtcNow().AddSeconds(30));
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(receipt, Wire);
            return new(Convert.ToBase64String(payload), Convert.ToBase64String(key.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)));
        }
        async Task Reject(Func<HaExternalExclusionChallenge, HaExternalExclusionEnvelope> create, Action<HaExternalExclusionReceipt>? audit = null)
        {
            bool rejected = false;
            try
            {
                using var lease = await authority.AcquireAfterExternalExclusionAsync(initial, Resource, publicKey,
                    (challenge, _) => Task.FromResult<HaExternalExclusionEnvelope?>(create(challenge)),
                    audit ?? (_ => throw new Exception("Unexpected audit for invalid proof")), CancellationToken.None, clock);
            }
            catch (Exception e) when (e is InvalidDataException or InvalidOperationException or CryptographicException) { rejected = true; }
            Check(rejected, "invalid proof must be rejected");
            Check(authority.Read(Config) == initial && File.ReadAllBytes(journal).SequenceEqual(initialBytes), "refusal leaves journal untouched");
        }

        await Reject(c => Sign(c, wrongSigner));
        foreach (Func<HaExternalExclusionChallenge, HaExternalExclusionChallenge> alter in new Func<HaExternalExclusionChallenge, HaExternalExclusionChallenge>[]
        {
            c => c with { ClusterId = "other-cluster" }, c => c with { Generation = c.Generation + 1 },
            c => c with { Role = Vip }, c => c with { Candidate = "other-node" },
            c => c with { PreviousHolder = "other-node" }, c => c with { ExcludedNode = "other-node" },
            c => c with { PreviousEpoch = c.PreviousEpoch + 1 }, c => c with { PreviousTransfer = Guid.NewGuid() },
            c => c with { Epoch = c.Epoch + 1 }, c => c with { Nonce = new string('F', 64) },
            c => c with { ResourceSha256 = new string('b', 64) }
        }) await Reject(c => Sign(alter(c), signer));

        await Reject(c => Sign(c, signer), _ => throw new InvalidOperationException("fixture audit failure"));
        await Reject(c => Sign(c, signer), _ => clock.Advance(TimeSpan.FromSeconds(30)));
        Check(authority.Read(Vip) == vip, "failed configuration acquisition leaves VIP state untouched");

        HaExternalExclusionEnvelope? firstEnvelope = null;
        HaExternalExclusionChallenge? firstChallenge = null;
        HaExternalExclusionReceipt? recorded = null;
        using (var lease = await authority.AcquireAfterExternalExclusionAsync(initial, Resource, publicKey, (c, _) =>
        {
            firstChallenge = c;
            firstEnvelope = Sign(c, signer);
            return Task.FromResult<HaExternalExclusionEnvelope?>(firstEnvelope);
        }, receipt =>
        {
            Check(authority.Read(Config) == initial && File.ReadAllBytes(journal).SequenceEqual(initialBytes), "audit precedes journal mutation");
            recorded = receipt;
        }, CancellationToken.None, clock))
        {
            Check(recorded is not null && firstChallenge is not null && recorded.Challenge == firstChallenge, "verified receipt recorded");
            Check(firstChallenge!.ExcludedNode == "node-a" && firstChallenge.PreviousHolder == "node-a" && firstChallenge.Candidate == "node-b", "correct exclusion scope");
            Check(lease.IsLive && lease.State.Epoch == initial.Epoch + 1 && lease.State.Holder == "node-b" &&
                lease.State.Transfer == recorded!.OperationId && authority.Read(Config) == lease.State, "follower acquired durable new epoch and live permit");
            Check(lease.Execute(() => 42) == 42 && !File.ReadAllBytes(journal).SequenceEqual(initialBytes), "live permit executes after journal append");
            Check(authority.Read(Vip) == vip, "VIP role remains independent");
        }

        var held = authority.Read(Config);
        byte[] heldBytes = File.ReadAllBytes(journal);
        bool replayRejected = false;
        try
        {
            using var ignored = await authority.AcquireAfterExternalExclusionAsync(held, Resource, publicKey,
                (_, _) => Task.FromResult(firstEnvelope), _ => throw new Exception("replay audited"), CancellationToken.None, clock);
        }
        catch (InvalidDataException) { replayRejected = true; }
        Check(replayRejected && authority.Read(Config) == held && File.ReadAllBytes(journal).SequenceEqual(heldBytes), "replayed receipt rejected without mutation");
        HaExternalExclusionChallenge? secondChallenge = null;
        using (var renewed = await authority.AcquireAfterExternalExclusionAsync(held, Resource, publicKey, (c, _) =>
        {
            secondChallenge = c;
            return Task.FromResult<HaExternalExclusionEnvelope?>(Sign(c, signer));
        }, _ => Check(File.ReadAllBytes(journal).SequenceEqual(heldBytes), "reauthorization audited before mutation"), CancellationToken.None, clock))
        {
            Check(secondChallenge!.Nonce != firstChallenge!.Nonce && secondChallenge.ExcludedNode == "node-a", "reauthorization uses fresh challenge and excludes peer");
            Check(renewed.IsLive && renewed.State.Epoch == held.Epoch && renewed.State.Transfer == held.Transfer && renewed.Execute(() => true), "reauthorization preserves epoch and transfer with live permit");
        }

        string formerDirectory = Path.Combine(fixture, "former-node");
        StorageSecurity.EnsurePrivateDirectory(formerDirectory);
        var former = new HaRoleAuthority(formerDirectory,
            topology with { LocalNode = "node-a", PeerNode = "node-b" }, machineOwned: false);
        former.Initialize(Config);
        var formerState = former.Read(Config);
        try
        {
            using var unexpected = await former.AcquireAsync(Config,
                (challenge, _) => Task.FromResult<HaRoleExclusion?>(authority.ProveExclusion(challenge, () => true)), CancellationToken.None);
            throw new Exception("Former owner obtained a cooperative permit against an advanced peer.");
        }
        catch (InvalidOperationException) { Check(former.Read(Config) == formerState, "advanced peer refuses cooperative acquisition at the former epoch"); }

        using (var vipLease = await authority.AcquireAfterExternalExclusionAsync(vip, Resource, publicKey,
            (challenge, _) => Task.FromResult<HaExternalExclusionEnvelope?>(Sign(challenge, signer)), _ => { },
            CancellationToken.None, clock))
        {
            Check(vipLease.IsLive && vipLease.State.Role == Vip && vipLease.State.Epoch == vip.Epoch + 1 &&
                authority.Read(Config) == held, "VIP takeover advances only its own durable role");
        }
        Console.WriteLine("PASS external exclusion: RSA-PSS, scoped proof, replay, audit ordering, expiry, journal, live permit, reauthorization and independent VIP");
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    private sealed class FixtureClock : TimeProvider
    {
        private DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan duration) => now += duration;
    }
}
