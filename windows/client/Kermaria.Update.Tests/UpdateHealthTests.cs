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
    }
}
