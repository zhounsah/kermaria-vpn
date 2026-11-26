using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal static class LocalPasswordTests
{
    internal static void Run()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { RespectRequiredConstructorParameters = true };
        var salt = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        const string password = "legacy-password-123";
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
        var id = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        // Independent historical shape, without an algorithm field.
        var legacyObject = new { schemaVersion = 1, revision = 7UL, hubs = new[] { new {
            organization = "customer", hubId = "branch", groups = Array.Empty<LocalHubGroup>(), accounts = new[] { new {
                username = "alice", enabled = true, groupIds = Array.Empty<string>(), allowModes = new[] { "l3" },
                denyModes = Array.Empty<string>(), id, salt, passwordHash = hash } } } } };
        byte[] oldBytes = JsonSerializer.SerializeToUtf8Bytes(legacyObject, options);
        var snapshot = JsonSerializer.Deserialize<LocalHubAccounts.Snapshot>(oldBytes, options)!;
        Assert(oldBytes.SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(snapshot, options)), "legacy representation");
        Assert(LocalHubAccounts.SnapshotSha256(snapshot) == Convert.ToHexStringLower(SHA256.HashData(oldBytes)), "legacy digest");
        Assert(LocalHubAccounts.VerifySnapshot(snapshot, "customer", "branch", "alice", password, "l3") is not null, "legacy login");
        Assert(LocalHubAccounts.VerifySnapshot(snapshot, "customer", "branch", "alice", "wrong", "l3") is null, "legacy wrong password");
        Assert(snapshot.Revision == 7 && oldBytes.SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(snapshot, options)), "login is read-only");
        var product = ProductConfiguration.Empty with { Organizations = [new("customer", "Customer")], Hubs = [new("branch", "customer", "L3")] };
        var accounts = new LocalHubAccounts(Path.GetFullPath(Path.GetTempPath()));
        var retained = accounts.BuildChange(snapshot, "customer", "branch", new([], [new("alice", true, [], ["l3"], [])]), 7, product);
        Assert(retained.Hubs[0].Accounts[0].PasswordAlgorithm is null && retained.Hubs[0].Accounts[0].PasswordHash.SequenceEqual(hash), "legacy preserved on unrelated change");
        var changed = accounts.BuildChange(snapshot, "customer", "branch", new([], [
            new("alice", true, [], ["l3"], [], "new-password-123"),
            new("bob", true, [], ["l3"], [], "new-password-123")]), 7, product);
        var alice = changed.Hubs[0].Accounts[0];
        var bob = changed.Hubs[0].Accounts[1];
        Assert(alice.Id == id && alice.PasswordAlgorithm == LocalPasswordHash.Algorithm && bob.PasswordAlgorithm == LocalPasswordHash.Algorithm, "new and replacement format");
        Assert(!alice.Salt.SequenceEqual(bob.Salt) && !alice.PasswordHash.SequenceEqual(bob.PasswordHash), "unique salts");
        Assert(LocalHubAccounts.VerifySnapshot(changed, "customer", "branch", "alice", "new-password-123", "l3") is not null, "argon login");
        Assert(LocalHubAccounts.VerifySnapshot(changed, "customer", "branch", "alice", password, "l3") is null, "old password revoked");
        Assert(LocalHubAccounts.VerifySnapshot(changed, "customer", "branch", "missing", password, "l3") is null, "missing user");
        var roundTrip = JsonSerializer.Deserialize<LocalHubAccounts.Snapshot>(JsonSerializer.SerializeToUtf8Bytes(changed, options), options)!;
        Assert(LocalHubAccounts.SnapshotSha256(roundTrip) == LocalHubAccounts.SnapshotSha256(changed), "replication digest roundtrip");
        var invalid = changed with { Hubs = [changed.Hubs[0] with { Accounts = [alice with { PasswordAlgorithm = "argon2id-m999999999" }] }] };
        try { LocalHubAccounts.ValidateSnapshot(invalid, product); throw new Exception("unknown KDF accepted"); }
        catch (InvalidDataException) { }
        try { accounts.BuildChange(snapshot, "customer", "branch", new([], []), 6, product); throw new Exception("stale revision accepted"); }
        catch (InvalidOperationException) { }
        Console.WriteLine("PASS local password compatibility, Argon2id, revision and digest checks");
    }

    static void Assert(bool condition, string message) { if (!condition) throw new Exception(message); }
}
