using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

internal static class PasswordNetworkGrantFixture
{
    internal static async Task VerifyRustWire(string parent)
    {
        BrokerScopeIntegration.RequireFixtureParent(parent);
        string root = Path.Combine(parent, "rust-grant-wire-" + Guid.NewGuid().ToString("N"));
        var product = new ConfigurationStore(root);
        const string organization = "fixture-org", hub = "fixture-hub";
        product.Commit(ProductConfiguration.Empty with
        {
            Organizations = [new(organization, "Fixture")], Hubs = [new(hub, organization)]
        }, 0, "fixture", "verify serialized KVP4 grant request");
        byte[] fixtureToken = Encoding.ASCII.GetBytes(new string('A', 64));
        try { using var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")); file.Write(fixtureToken); file.Flush(true); }
        finally { CryptographicOperations.ZeroMemory(fixtureToken); }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var input = Console.OpenStandardInput();
        byte[] body = new byte[PasswordNetworkGrantPipe.MaximumLength + 1];
        int length = 0, count;
        try
        {
            while (length < body.Length && (count = await input.ReadAsync(body.AsMemory(length), deadline.Token)) != 0)
                length += count;
            byte[] answer = PasswordNetworkGrantPipe.Issue(body.AsSpan(0, length), product, root,
                (grant, now) => PasswordNetworkGrantVerifier.Sign(grant, key, now), TimeProvider.System, out string decision);
            if (decision != "issued") throw new InvalidDataException("Rust fixture refused at stage " + decision);
            var envelope = ManagedNativeContract.Read<SignedNetworkGrant>(answer);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var binding = new PasswordNetworkGrantBinding(organization, hub, Enumerable.Repeat((byte)1, 32).ToArray(),
                Enumerable.Repeat((byte)2, 16).ToArray(), Enumerable.Repeat((byte)3, 16).ToArray(), 10, 11, 12,
                "10.80.0.2", "10.80.0.1", "020001000002", "020001000001", now.AddMinutes(2));
            var checkedGrant = PasswordNetworkGrantVerifier.Verify(envelope,
                Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()), binding, now);
            if (checkedGrant.Routes is not ["10.80.1.2/32"] ||
                checkedGrant.Dns is not [{ Suffix: "fixture.example", Servers: ["10.80.1.2"] }])
                throw new InvalidDataException("Rust fixture routes or DNS were lost by .NET.");
            Console.WriteLine("PASS Rust grant body: exact broker decoding, ECDSA signature and binding, route and DNS preserved.");
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    internal static void Run(string parent)
    {
        if (PasswordNetworkGrantSigner.SelectSource("commercial_native", true, true) != "commercial_native" ||
            PasswordNetworkGrantSigner.SelectSource("dedicated_ssl", false, false) != "dedicated_ssl" ||
            PasswordNetworkGrantSigner.SelectSource("disabled", true, true) != "disabled")
            throw new InvalidOperationException("Explicit signer selection changed");
        foreach (var (source, configured, available) in new[]
        {
            ("dedicated_ssl", true, true), ("dedicated_ssl", true, false), ("commercial_native", false, false),
            ("commercial_native", true, false), ("automatic", false, false)
        })
            try
            {
                PasswordNetworkGrantSigner.SelectSource(source, configured, available);
                throw new InvalidOperationException("Implicit signer fallback was allowed");
            }
            catch (InvalidDataException) { }
        BrokerScopeIntegration.RequireFixtureParent(parent);
        string root = Path.Combine(parent, "password-grant-" + Guid.NewGuid().ToString("N"));
        var product = new ConfigurationStore(root);
        const string organization = "fixture-org", hub = "fixture-hub";
        product.Commit(ProductConfiguration.Empty with
        {
            Organizations = [new(organization, "Fixture")], Hubs = [new(hub, organization)]
        }, 0, "fixture", "network grant test");

        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        byte[] tokenBytes = Encoding.ASCII.GetBytes(token);
        try { using var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")); file.Write(tokenBytes); file.Flush(true); }
        finally { CryptographicOperations.ZeroMemory(tokenBytes); }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        byte[] subject = SHA256.HashData("fixture-subject"u8), nonce = RandomNumberGenerator.GetBytes(16),
            generation = RandomNumberGenerator.GetBytes(16);
        long expiry = DateTimeOffset.UtcNow.AddMinutes(2).ToUnixTimeSeconds();
        const string localIp = "10.80.0.2", gatewayIp = "10.80.0.1",
            localMac = "020001000002", gatewayMac = "020001000001";

        byte[] Issue(string presentedToken, string requestedHub, long requestedExpiry, string[] routes, bool configured)
        {
            byte[] request = JsonSerializer.SerializeToUtf8Bytes(new
            {
                token = presentedToken, organization, hub = requestedHub, subjectHash = subject, generation, nonce,
                revision = 2, port = 5, vlan = 10, localIp, gatewayIp, localMac, gatewayMac,
                expiresAtUnixSeconds = requestedExpiry, routes,
                dns = new[] { new PasswordNetworkDns("fixture.example", ["10.80.1.2"]) }
            });
            try
            {
                return PasswordNetworkGrantPipe.Issue(request, product, root,
                    configured ? (grant, now) => PasswordNetworkGrantVerifier.Sign(grant, key, now) : null,
                    TimeProvider.System, out _);
            }
            finally { CryptographicOperations.ZeroMemory(request); }
        }

        string[] allowed = ["10.80.1.2/32"];
        var binding = new PasswordNetworkGrantBinding(organization, hub, subject, generation, nonce, 2, 5, 10,
            localIp, gatewayIp, localMac, gatewayMac, DateTimeOffset.FromUnixTimeSeconds(expiry));
        var envelope = ManagedNativeContract.Read<SignedNetworkGrant>(Issue(token, hub, expiry, allowed, true));
        var observed = PasswordNetworkGrantVerifier.Verify(envelope, spki, binding, DateTimeOffset.UtcNow);
        if (!observed.Routes.SequenceEqual(allowed) || observed.Dns.Single().Servers.Single() != "10.80.1.2" ||
            Issue(token, hub, expiry, allowed, false).Length != 0 ||
            Issue(new string('F', 64), hub, expiry, allowed, true).Length != 0 ||
            Issue(token, "other-hub", expiry, allowed, true).Length != 0 ||
            Issue(token, hub, expiry + 3600, allowed, true).Length != 0 ||
            Issue(token, hub, expiry, ["0.0.0.0/0"], true).Length != 0)
            throw new InvalidOperationException("Password grant broker scope changed");

        using var replacementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string firstPin = new string('A', 64), replacementPin = new string('B', 64);
        var selection = new PasswordNetworkGrantSigner(root, null, false, (pin, _) =>
        {
            var chosen = pin == firstPin ? key : pin == replacementPin ? replacementKey :
                throw new InvalidDataException("Unknown fixture key");
            ECParameters parameters = chosen.ExportParameters(true);
            try
            {
                var signing = ECDsa.Create(parameters);
                return new(signing, signing);
            }
            finally { if (parameters.D is not null) CryptographicOperations.ZeroMemory(parameters.D); }
        });
        var first = selection.Configure(organization, 0, "dedicated_ssl", firstPin, "fixture", "approve first key");
        var oldAnchor = selection.ReadAnchor(first, DateTimeOffset.UtcNow);
        _ = PasswordNetworkGrantVerifier.Verify(selection.Sign(observed, DateTimeOffset.UtcNow), oldAnchor.SubjectPublicKeyInfo,
            binding, DateTimeOffset.UtcNow);
        var second = selection.Configure(organization, 1, "dedicated_ssl", replacementPin, "fixture", "approve replacement key");
        var newAnchor = selection.ReadAnchor(second, DateTimeOffset.UtcNow);
        var rotated = selection.Sign(observed, DateTimeOffset.UtcNow);
        if (oldAnchor.PublicKeySha256 == newAnchor.PublicKeySha256)
            throw new InvalidOperationException("Signer fingerprint did not change");
        try
        {
            PasswordNetworkGrantVerifier.Verify(rotated, oldAnchor.SubjectPublicKeyInfo, binding, DateTimeOffset.UtcNow);
            throw new InvalidOperationException("The previous key still signed after replacement");
        }
        catch (CryptographicException) { }
        _ = PasswordNetworkGrantVerifier.Verify(rotated, newAnchor.SubjectPublicKeyInfo, binding, DateTimeOffset.UtcNow);
        Console.WriteLine("PASS Password grant broker fixture: exact scope, signed routes/DNS, no fallback and previous key refused after replacement.");
    }
}
