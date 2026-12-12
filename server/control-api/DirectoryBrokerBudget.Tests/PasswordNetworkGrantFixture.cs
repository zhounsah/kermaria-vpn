using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

internal static class PasswordNetworkGrantFixture
{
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
                    TimeProvider.System);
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
        Console.WriteLine("PASS Password grant broker fixture: signer priority without fallback, exact KVP4 coordinates and signed private routes/DNS.");
    }
}
