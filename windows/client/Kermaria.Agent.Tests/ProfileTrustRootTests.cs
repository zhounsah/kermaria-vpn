using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;

internal static class ProfileTrustRootTests
{
    internal static void Run()
    {
        static void Check(bool ok) { if (!ok) throw new Exception("Contrôle de racine du profil échoué"); }
        static void Reject(Action action)
        {
            try { action(); }
            catch (Exception e) when (e is InvalidDataException or CryptographicException or FormatException) { return; }
            throw new Exception("Racine incorrecte acceptée");
        }
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Fixture root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        byte[] der = root.Export(X509ContentType.Cert);
        string hash = Convert.ToHexString(SHA256.HashData(der));
        string b64 = Convert.ToBase64String(der);
        var profile = new L3ActiveProfile("p", "P", "020000000001", "020000000002", "10.9.0.2", "10.9.0.1", 1, 10, 1,
            "adapter", "10.0.0.1", "10.0.0.2", 9443, "vpn.example", "org", "hub", hash, new string('B', 64));
        byte[] oldBytes = JsonSerializer.SerializeToUtf8Bytes(profile);
        var previousShape = new { profile.Id, profile.DisplayName, profile.LocalMac, profile.PeerMac, profile.LocalIp, profile.PeerIp,
            profile.Port, profile.Vlan, profile.Revision, profile.AdapterName, profile.TransportLocalIp, profile.TransportRemoteIp,
            profile.TransportRemotePort, profile.ServerName, profile.Organization, profile.Hub, profile.RootSha256, profile.ClientSha256,
            profile.DeploymentScope, profile.NetworkAccessEndpoint, profile.DnsServers, profile.WindowsAuthenticationEndpoint,
            profile.AutomaticTransportBinding, profile.Protocol, profile.LabAuthorization };
        Check(oldBytes.SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(previousShape)));
        using (var json = JsonDocument.Parse(oldBytes)) Check(!json.RootElement.TryGetProperty("TrustedRootDerBase64", out _));
        Check(InstalledPolicy.Hash(profile) == Convert.ToHexString(SHA256.HashData(oldBytes)));
        Check(JsonSerializer.SerializeToUtf8Bytes(profile with { TrustedRootDerBase64 = null }).SequenceEqual(oldBytes));
        var portable = profile with { TrustedRootDerBase64 = b64 };
        using (var loaded = ProfileTrustRoot.Load(portable)) Check(!loaded.HasPrivateKey && loaded.RawData.SequenceEqual(der));
        Check(InstalledPolicy.Hash(portable) != InstalledPolicy.Hash(profile));
        Reject(() => ProfileTrustRoot.Load(portable with { RootSha256 = new string('0', 64) }).Dispose());
        Reject(() => ProfileTrustRoot.Load(portable with { TrustedRootDerBase64 = b64 + "\n" }).Dispose());
        Reject(() => ProfileTrustRoot.Load(portable with { TrustedRootDerBase64 = new string('A', 16388) }).Dispose());
        Reject(() => ProfileTrustRoot.Load(portable with { TrustedRootDerBase64 = "!!" }).Dispose());
        byte[] pfx = root.Export(X509ContentType.Pfx);
        Reject(() => ProfileTrustRoot.Load(portable with { TrustedRootDerBase64 = Convert.ToBase64String(pfx), RootSha256 = Convert.ToHexString(SHA256.HashData(pfx)) }).Dispose());
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=Not a CA", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var leaf = leafRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        byte[] leafDer = leaf.Export(X509ContentType.Cert);
        Reject(() => ProfileTrustRoot.Load(portable with { TrustedRootDerBase64 = Convert.ToBase64String(leafDer), RootSha256 = Convert.ToHexString(SHA256.HashData(leafDer)) }).Dispose());
        Console.WriteLine("ProfileTrustRootTests: PASS (fixture locale, aucun magasin système modifié)");
    }
}
