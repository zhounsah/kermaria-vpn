using Kermaria.Update;
internal static class ActiveMaintenanceControlTests
{
    internal static void Run()
    {
        string nonce = new('A', 64);
        string request = ActiveMaintenanceControl.BuildRequest(nonce, "MaintenanceEnter");
        if (!request.Contains("MaintenanceEnter") || !request.Contains(nonce)) throw new Exception("Requête absente");
        Refuse(() => ActiveMaintenanceControl.BuildRequest(nonce, "Connect"));
        Refuse(() => ActiveMaintenanceControl.BuildRequest("short", "MaintenanceEnter"));
        var response = ActiveMaintenanceControl.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Disconnecting","Result":"maintenance"}""", true);
        if (response.State != "Disconnecting") throw new Exception("État perdu");
        Refuse(() => ActiveMaintenanceControl.Parse("""{"Version":1,"Mode":"LAB_ONLY","State":"Idle","Result":"maintenance"}""", true));
        Refuse(() => ActiveMaintenanceControl.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted"}""", true));
        Refuse(() => ActiveMaintenanceControl.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"unexpected"}""", true));
        if (!HandoffRecovery.Eligible(true, false, false, false) ||
            HandoffRecovery.Eligible(false, false, false, false) || HandoffRecovery.Eligible(true, true, false, false) ||
            HandoffRecovery.Eligible(true, false, true, false) || HandoffRecovery.Eligible(true, false, false, true))
            throw new Exception("Garde de reprise de relais incorrecte");
        Console.WriteLine("PASS : contrat, refus de maintenance et garde de reprise");
    }
    private static void Refuse(Action action) { try { action(); } catch (InvalidDataException) { return; } throw new Exception("Refus attendu"); }
}
