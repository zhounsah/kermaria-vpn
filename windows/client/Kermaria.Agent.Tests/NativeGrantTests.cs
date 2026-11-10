using System.Security.Cryptography;
using Kermaria.Agent;
using Kermaria.NativeVpn;

internal static class NativeGrantTests
{
    internal static void Run()
    {
        int count = 0;
        void Check(bool value) { if (!value) throw new Exception("Invariant d’autorisation native violé"); count++; }
        void Deny(Action action)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or UnauthorizedAccessException or CryptographicException or ArgumentException) { count++; return; }
            throw new Exception("Autorisation native inattendue");
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var machine = Guid.NewGuid();
        var profile = new NativeClientProfile("native-lab", "LAB_ONLY", "wireguard", "org-lab", "hub-lab", "198.18.90.1", 51820,
            "vpn.lab.invalid", "10.254.84.2", "10.254.84.1", ["10.254.84.1/32"],
            WireGuard: new NativeWireGuardProfile("C:\\LAB_ONLY\\wireguard.dll", new string('A', 64), "C:\\LAB_ONLY\\key.dpapi", Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray())));
        NativeClientProfiles.Validate(profile);
        string hash = NativeClientProfiles.Hash(profile), sid = "S-1-5-21-1-2-3-1001", spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var grant = new NativeGrant("kermaria-native-grant-v1", "LAB_ONLY", machine, sid, profile.Id, profile.Protocol,
            profile.Organization, profile.Hub, hash, 1, 1, now.AddSeconds(-1), now.AddMinutes(5), profile.AllowedPrefixes);
        SignedNativeGrant signed = NativeGrantVerifier.Sign(grant, key, now);
        NativeGrant Verify(SignedNativeGrant value, string? signer = null, Guid? target = null, string? subject = null,
            string? protocol = null, string? digest = null, DateTimeOffset? when = null) => NativeGrantVerifier.Verify(value,
                signer ?? spki, target ?? machine, subject ?? sid, profile.Id, protocol ?? profile.Protocol, digest ?? hash, when ?? now);
        Check(Verify(signed).MachineId == machine);
        Deny(() => Verify(signed, signer: Convert.ToBase64String(other.ExportSubjectPublicKeyInfo())));
        Deny(() => Verify(signed, target: Guid.NewGuid()));
        Deny(() => Verify(signed, subject: "S-1-5-21-1-2-3-1002"));
        Deny(() => Verify(signed, protocol: "ikev2"));
        Deny(() => Verify(signed, digest: new string('B', 64)));
        Deny(() => Verify(signed, when: now.AddMinutes(6)));
        Deny(() => Verify(signed, when: now.AddMinutes(-1)));
        var payload = Convert.FromBase64String(signed.Payload); payload[^2] ^= 1;
        Deny(() => Verify(signed with { Payload = Convert.ToBase64String(payload) }));
        foreach (string prefix in new[] { "0.0.0.0/0", "8.8.8.0/24", "10.2.3.4/24", "172.0.0.0/8", "192.168.1.0/15" })
            Deny(() => NativeGrantVerifier.Sign(grant with { AllowedPrefixes = [prefix] }, key, now));
        Deny(() => NativeGrantVerifier.Sign(grant with { Mode = "PRODUCTION" }, key, now));
        Deny(() => NativeGrantVerifier.Sign(grant with { ExpiresAt = now.AddHours(1) }, key, now));
        Deny(() => NativeGrantVerifier.Sign(grant with { SubjectSid = "S-1-5-11" }, key, now));
        Deny(() => NativeGrantVerifier.Sign(grant with { Sequence = 0 }, key, now));
        Deny(() => NativeGrantVerifier.Sign(grant with { AllowedPrefixes = ["10.1.0.0/16", "10.1.2.0/24"] }, key, now));
        Deny(() => NativeClientProfiles.Validate(profile with { Endpoint = "192.168.1.1" }));
        Deny(() => NativeClientProfiles.Validate(profile with { AllowedPrefixes = ["10.254.84.0/24"] }));
        Check(NativeClientProfiles.Hash(profile with { Protocol = "ikev2" }) != hash);
        Console.WriteLine($"PASS {count} contrôles : signature, machine, SID, profil/protocole, échéance, réseaux et confinement LAB_ONLY (sans mutation OS).");
    }
}
