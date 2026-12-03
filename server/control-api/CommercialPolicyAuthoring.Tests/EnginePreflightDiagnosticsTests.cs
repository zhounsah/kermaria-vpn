using System.Text;

internal static class EnginePreflightDiagnosticsTests
{
    internal static void Run()
    {
        string Classify(string value, bool truncated = false) =>
            EngineProvisionApi.ClassifyEngineCheckDiagnostic(Encoding.UTF8.GetBytes(value), truncated);
        const string prefix = "Kermaria VPN startup refused: ";
        void Check(string input, string expected, bool truncated = false)
        {
            var actual = Classify(input, truncated);
            if (actual != expected || actual.Contains("fixture-secret", StringComparison.Ordinal))
                throw new InvalidOperationException("Engine diagnostic classification mismatch.");
        }
        Check(prefix + "fichier fixture-secret (os error 32)\r\n", "engine_check_sharing_violation");
        Check(prefix + "verrou (os error 33)\n", "engine_check_sharing_violation");
        Check(prefix + "fixture-secret (os error 5)\n", "engine_check_access_denied");
        Check(prefix + "expired or future document; ordinary renewal requires a current base\n", "engine_check_policy_time_invalid");
        Check(prefix + "checkpoint, revision or chain replay/equivocation\n", "engine_check_policy_chain_invalid");
        Check(prefix + "production signature invalid\n", "engine_check_policy_signature_invalid");
        Check(prefix + "fixture-secret", "engine_config_rejected");
        Check(prefix + "hidden\nsecond line (os error 32)", "engine_config_rejected");
        Check(prefix + "file (os error 32)", "engine_config_rejected", truncated: true);
        using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(prefix + new string('x', 8192) + " (os error 32)")))
            if (EngineProvisionApi.CaptureEngineCheckDiagnostic(stream).GetAwaiter().GetResult() != "engine_config_rejected")
                throw new InvalidOperationException("Oversized diagnostic was trusted.");

        bool Eligible(string json) => EngineProvisionApi.SupportsLiveLocalTransitionPreflight(Encoding.UTF8.GetBytes(json));
        if (!Eligible("{\"mode\":\"COMMERCIAL\",\"production_authority\":{}}") ||
            !Eligible("{\"mode\":\"COMMERCIAL\",\"production_authority\":{\"publication_directory\":null},\"startup_checkpoint_custodian\":null}") ||
            Eligible("{\"mode\":\"COMMERCIAL\",\"production_authority\":{\"publication_directory\":\"C:\\\\fixture\"}}") ||
            Eligible("{\"mode\":\"COMMERCIAL\",\"production_authority\":{},\"startup_checkpoint_custodian\":{}}") ||
            Eligible("{\"mode\":\"LAB_ONLY\",\"production_authority\":{}}") ||
            Eligible("{\"mode\":42,\"production_authority\":{}}"))
            throw new InvalidOperationException("Live local preflight eligibility is too broad.");
        try { _ = Eligible("{\"mode\":\"COMMERCIAL\",\"mode\":\"COMMERCIAL\",\"production_authority\":{}}"); throw new InvalidOperationException("duplicate field accepted"); }
        catch (InvalidDataException) { }

        if (OperatingSystem.IsWindows())
        {
            string path = Path.Combine(Path.GetTempPath(), "kvp-preflight-lock-" + Guid.NewGuid().ToString("N") + ".fixture");
            try
            {
                File.WriteAllBytes(path, [1, 2, 3]);
                using (var owner = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    try
                    {
                        using var observer = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                        throw new InvalidOperationException("Exclusive fixture did not block the preflight reader.");
                    }
                    catch (IOException error) when ((error.HResult & 0xFFFF) == 32)
                    {
                        Check(prefix + error.Message + " (os error 32)\n", "engine_check_sharing_violation");
                    }
                }
                using var after = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (after.Length != 3 || after.ReadByte() != 1 || after.ReadByte() != 2 || after.ReadByte() != 3)
                    throw new InvalidOperationException("Exclusive fixture was altered.");
            }
            finally { File.Delete(path); }
        }
        SiteToSiteAuthorizationDiagnosticsTests.Run();
        Console.WriteLine("Engine preflight diagnostic fixtures passed; no real policy or journal accessed.");
    }
}
