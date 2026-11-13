using Kermaria.Update;

internal static class UpdateHealthTests
{
    internal static void Run()
    {
        var valid = new HealthObservation(true, true, true, true, true, true, true, true, true, true);
        if (!UpdateHealth.Sufficient(valid)) throw new Exception("Santé complète refusée");
        HealthObservation[] missing = [valid with { MsiIdentity = false }, valid with { UpdaterRunning = false },
            valid with { UpdaterConfiguration = false }, valid with { AgentStopped = false }, valid with { AgentConfiguration = false },
            valid with { NoAgentProcess = false }, valid with { MiniportPresent = false }, valid with { MiniportStarted = false },
            valid with { MiniportVersion = false }, valid with { MiniportDisconnected = false }];
        if (missing.Any(UpdateHealth.Sufficient)) throw new Exception("Preuve de santé manquante acceptée");
        if (UpdateHealth.Observe(false)) throw new Exception("Identité MSI absente acceptée");
        string[] command = [@"C:\Program Files\Kermaria VPN LAB_ONLY\updater\Kermaria.Update.Service.exe", "--service"];
        bool Valid(uint status, uint type, string[] argv, bool exists) =>
            UpdateHealth.ServiceConfigurationValid(status, type, argv, command[0], "--service", exists);
        if (!Valid(0x10, 0x10, command, true) || Valid(0x20, 0x10, command, true) || Valid(0x10, 0x20, command, true) ||
            Valid(0x10, 0x10, [command[0], "--service", "extra"], true) || Valid(0x10, 0x10, [command[0], "--wrong"], true) ||
            Valid(0x10, 0x10, [@"C:\Other\agent.exe", "--service"], true) || Valid(0x10, 0x10, command, false))
            throw new Exception("Contrôle de la configuration SCM incorrect");
        if (!UpdateHealth.PnpStarted(0, 0, 8, 0) || UpdateHealth.PnpStarted(1, 0, 8, 0) ||
            UpdateHealth.PnpStarted(0, 1, 8, 0) || UpdateHealth.PnpStarted(0, 0, 0, 0) ||
            UpdateHealth.PnpStarted(0, 0, 8 | 0x400, 0) || UpdateHealth.PnpStarted(0, 0, 8, 1))
            throw new Exception("Contrôle PnP incorrect");
    }
}
