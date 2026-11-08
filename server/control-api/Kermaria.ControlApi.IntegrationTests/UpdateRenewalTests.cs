using System.Security.Cryptography;

internal static class UpdateRenewalTests
{
    internal static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action) { try { action(); } catch (Exception e) when (e is InvalidDataException or MachineAuthorizationDeniedException) { return; } throw new Exception("Renouvellement accepté à tort"); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-renewal-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var package = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var admin = new Principal("admin", "admin", "org-lab");
        string thumb = new('a', 64), reason = new('A', 64), challenge = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var mandate = new UpdateRenewalMandate(Guid.NewGuid(), "org-lab", now.AddDays(2), [new("c1", thumb)], [new("g1", ["c1"])]);
        var enrollment = new UpdateEnrollmentEntry("org-lab", "c1", Guid.NewGuid(), "approved", new string('b', 64), thumb, now.AddDays(3), now);
        var mandateKey = Guid.NewGuid(); var request = Guid.NewGuid();
        try {
            using (var store = new UpdateStore(dir, key, package, true)) {
                Reject(() => store.ApproveRenewalMandate(admin with { Role = "auditor" }, mandateKey, mandate, now, reason));
                Reject(() => store.ApproveRenewalMandate(admin, mandateKey, mandate with { ExpiresAt = now.AddDays(31) }, now, reason));
                Check(store.ApproveRenewalMandate(admin, mandateKey, mandate, now, reason), "Mandat absent");
                Check(!store.ApproveRenewalMandate(admin, mandateKey, mandate, now, reason), "Idempotence mandat");
                Reject(() => store.Renew("org-lab", "c1", thumb, request, challenge, [enrollment with { State = "revoked" }], now, key));
                using (var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                    Reject(() => store.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], now, wrongKey));
                Reject(() => store.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], mandate.ExpiresAt, key));
                var reply = store.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], now, key);
                Check(reply.ExpiresAt > now && reply.ExpiresAt <= now.AddMinutes(15), "Durée de grant");
                Check(store.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], now.AddSeconds(2), key) == reply, "Rejeu non identique");
                Reject(() => store.Renew("org-lab", "c1", thumb, Guid.NewGuid(), challenge, [enrollment], now, key));
                Reject(() => store.Renew("org-lab", "c1", thumb, request, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), [enrollment], now, key));
                Check(store.MachineAuthorized("org-lab", "c1", thumb, now), "Politique non installée");
            }
            using (var reopened = new UpdateStore(dir, key, package)) {
                Check(reopened.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], now.AddSeconds(3), key).RequestId == request, "Reprise perdue");
                Check(reopened.RevokeRenewalMandate(admin, Guid.NewGuid(), mandate.MandateId, now.AddSeconds(4), reason), "Révocation absente");
                Reject(() => reopened.MachineAuthorized("org-lab", "c1", thumb, now.AddSeconds(5)));
                Reject(() => reopened.Renew("org-lab", "c1", thumb, request, challenge, [enrollment], now.AddSeconds(5), key));
            }
            using (var reopened = new UpdateStore(dir, key, package)) Reject(() => reopened.MachineAuthorized("org-lab", "c1", thumb, now.AddSeconds(6)));
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Renouvellement : mandat, signatures, idempotence, révocation et reprise sur fixtures.");
    }
}
