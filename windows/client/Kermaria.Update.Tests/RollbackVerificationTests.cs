using Kermaria.Update;

internal static class RollbackVerificationTests
{
    internal static void Run()
    {
        string dir = Path.Combine(Path.GetTempPath(), "kvp-recovery-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string hash = new('A', 64), other = new('B', 64);
            var record = new ApplyRecord(Guid.NewGuid().ToString("D"), "0.1.8", hash, "installer_failed", 1603);
            var baseline = new RecoveryBaseline(record.DeploymentId, record.Version, hash,
                "{11111111-1111-1111-1111-111111111111}", "0.1.7", hash, other, hash);
            void Check(RecoveryBaseline b, ApplyRecord r, string code, Version version, bool owns, string a, string u, bool health, bool expected)
            {
                if (RollbackVerification.Matches(b, r, code, version, owns, a, u, hash, health) != expected) throw new Exception("Vérification de restauration incorrecte");
            }
            void Test(RecoveryBaseline b, ApplyRecord r, string code, Version version, bool owns, string a, string u, bool health, bool expected) => Check(b, r, code, version, owns, a, u, health, expected);
            var v = new Version(0, 1, 7);
            Test(baseline, record, baseline.ProductCode, v, true, hash, other, true, true);
            Test(baseline, record with { Phase = "launching", ExitCode = null }, baseline.ProductCode, v, true, hash, other, true, false);
            Test(baseline, record with { ExitCode = 3010 }, baseline.ProductCode, v, true, hash, other, true, false);
            Test(baseline, record with { Phase = "installer_returned", ExitCode = 0 }, baseline.ProductCode, v, true, hash, other, true, false);
            Test(baseline, record with { DeploymentId = Guid.NewGuid().ToString("D") }, baseline.ProductCode, v, true, hash, other, true, false);
            Test(baseline, record, Guid.NewGuid().ToString("B"), v, true, hash, other, true, false);
            Test(baseline, record, baseline.ProductCode, new Version(0, 1, 8), true, hash, other, true, false);
            Test(baseline, record, baseline.ProductCode, v, false, hash, other, true, false);
            Test(baseline, record, baseline.ProductCode, v, true, other, other, true, false);
            Test(baseline, record, baseline.ProductCode, v, true, hash, hash, true, false);
            Test(baseline, record, baseline.ProductCode, v, true, hash, other, false, false);
            if (RollbackVerification.Matches(baseline, record, baseline.ProductCode, v, true, hash, other, other, true))
                throw new Exception("Arbre MSI modifié accepté");
            RollbackVerification.Write(dir, baseline, _ => { }, _ => { });
            RollbackVerification.Write(dir, baseline, _ => { }, _ => { });
            if (RollbackVerification.Read(dir, _ => { }, _ => { }) != baseline) throw new Exception("Référence perdue");
            try { RollbackVerification.Write(dir, baseline with { AgentSha256 = other }, _ => { }, _ => { }); throw new Exception("Référence modifiée acceptée"); }
            catch (InvalidDataException) { }
            File.WriteAllText(Path.Combine(dir, RollbackVerification.FileName), "{}");
            try { _ = RollbackVerification.Read(dir, _ => { }, _ => { }); throw new Exception("Référence corrompue acceptée"); }
            catch (System.Text.Json.JsonException) { }
        }
        finally { Directory.Delete(dir, true); }
    }
}
