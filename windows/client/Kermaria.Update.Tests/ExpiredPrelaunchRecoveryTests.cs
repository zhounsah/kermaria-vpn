using Kermaria.Update;
using System.Security.Cryptography;
using System.Text.Json;
internal static class ExpiredPrelaunchRecoveryTests
{
    internal static void Run()
    {
        var now = DateTimeOffset.UtcNow;
        var expired = new Deployment("kermaria-update-deployment-v2", "c", Guid.NewGuid().ToString("D"), 6, 6, "0.2.1", now.AddHours(-1), now.AddSeconds(-1), false, new Package("https://example.test/a", 1, new string('A',64), "x"));
        if (!ExpiredPrelaunchRecovery.Expired(expired, now) || ExpiredPrelaunchRecovery.Expired(expired with { ExpiresAt = now.AddSeconds(1) }, now)) throw new Exception("Expiration incorrecte");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(expired, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        byte[] envelope = JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(payload), signature = Convert.ToBase64String(key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
        var history = UpdateMetadata.VerifyHistorical(envelope, key, "c", 6, new Uri("https://example.test/"));
        if (!ExpiredPrelaunchRecovery.Expired(history, now)) throw new Exception("Historique non expiré");
        try { UpdateMetadata.Verify(envelope, key, "c", 5, now, new Uri("https://example.test/")); throw new Exception("Ordre expiré autorisé"); } catch (InvalidDataException) { }
        try { UpdateMetadata.VerifyHistorical(envelope, key, "c", 7, new Uri("https://example.test/")); throw new Exception("Séquence différente acceptée"); } catch (InvalidDataException) { }

        string root = Path.Combine(Path.GetTempPath(), "kvp-quarantine-test-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try
        {
            string from = Path.Combine(root, "order"), to = Path.Combine(root, "archived"); File.WriteAllText(from, "old signed evidence");
            void Check(string path) { if (!File.Exists(path)) throw new InvalidDataException(); }
            ExpiredPrelaunchRecovery.MoveOnce(from,to,Check);
            ExpiredPrelaunchRecovery.MoveOnce(from,to,Check); // interrupted cleanup can resume
            if (File.Exists(from) || File.ReadAllText(to) != "old signed evidence") throw new Exception("Preuve non conservée");
            File.WriteAllText(from,"duplicate");
            try { ExpiredPrelaunchRecovery.MoveOnce(from,to,Check); throw new Exception("Doublon accepté"); } catch (InvalidDataException) { }
            File.Delete(from); File.Delete(to);
            try { ExpiredPrelaunchRecovery.MoveOnce(from,to,Check); throw new Exception("Absence acceptée"); } catch (InvalidDataException) { }
        }
        finally { Directory.Delete(root, true); }
        Console.WriteLine("PASS : expiration et quarantaine reprenable sur doubles");
    }
}
