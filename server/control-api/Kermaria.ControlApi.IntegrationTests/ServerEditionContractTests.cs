internal static class ServerEditionContractTests
{
    internal static void Run()
    {
        AdminHttpsSettingsTests.Run();
        var value = new ControlApiServiceConfig("kermaria-control-service-v1", "LAB_ONLY", "org-lab", 5088,
            Convert.ToBase64String(Enumerable.Range(0,32).Select(n=>(byte)n).ToArray()), Convert.ToBase64String(Enumerable.Range(32,32).Select(n=>(byte)n).ToArray()), "http://127.0.0.1:5088", null, "", "", false, null);
        // Inert configuration values only: no listener, token file or authority created.
        ControlApiServiceConfig.RequireServerLab(value);
        var https = new AdminHttpsSettings("198.18.10.1", 5081, new string('a', 64), "https://198.18.10.1:5081", "198.18.10.0/24");
        var parent = value.Settings(@"C:\fixture\audit.jsonl") with { AllowedWindowsAdminGroupSid = "S-1-5-21-111-222-333-512", AdminHttps = https, ServerEdition = true };
        parent.Validate();
        bool normalLabRejected = false;
        try { (parent with { ServerEdition = false }).Validate(); } catch (InvalidOperationException) { normalLabRejected = true; }
        if (!normalLabRejected) throw new Exception("Server privilege escaped its entry point");
        foreach (var invalid in new[] { value with { Mode = "PRODUCTION" }, value with { EnableUpdateStore = true },
            value with { Port = 443 }, value with { EnginePort = 443 }, value with { EngineMode = "ACTIVE_CANDIDATE" } })
        {
            bool rejected = false;
            try { ControlApiServiceConfig.RequireServerLab(invalid); } catch (InvalidDataException) { rejected = true; }
            if (!rejected) throw new Exception("Invalid server edition management contract accepted");
        }
        Console.WriteLine("PASS server LAB management scope, separate data port, no authority bootstrap (contract fixtures only)");
    }
}
