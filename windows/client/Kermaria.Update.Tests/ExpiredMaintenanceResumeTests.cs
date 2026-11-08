using Kermaria.Update;
internal static class ExpiredMaintenanceResumeTests
{
    internal static async Task RunAsync()
    {
        const string blocked = """{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"maintenance"}""";
        const string cleared = """{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted"}""";
        int exits = 0, markers = 0;
        var status = blocked;
        Task<ActiveMaintenanceReply> Read() => Task.FromResult(ActiveMaintenanceControl.ParseResumableStatus(status));
        Task<ActiveMaintenanceReply> Exit() { exits++; status = cleared; return Read(); }
        try { await ExpiredPrelaunchRecovery.FinishAsync(Read, Exit, () => throw new IOException("coupure")); throw new Exception("Coupure non propagée"); } catch (IOException) { }
        await ExpiredPrelaunchRecovery.FinishAsync(Read, Exit, () => markers++);
        if (exits != 1 || markers != 1) throw new Exception("Reprise après sortie incorrecte");
        status = """{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted"}""";
        try { await ExpiredPrelaunchRecovery.FinishAsync(Read, Exit, () => markers++); throw new Exception("Session active acceptée"); } catch (InvalidDataException) { }
        try { await ExpiredPrelaunchRecovery.FinishAsync(() => throw new IOException("service absent"), Exit, () => markers++); throw new Exception("Service absent accepté"); } catch (IOException) { }
        if (markers != 1 || exits != 1) throw new Exception("Marqueur déplacé sans preuve");
        foreach (string json in new[] { """{"Version":1,"Mode":"LAB_ONLY","State":"Idle","Result":"accepted"}""", """{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"conflict"}""" })
        { try { _ = ActiveMaintenanceControl.ParseResumableStatus(json); throw new Exception("Réponse invalide acceptée"); } catch (InvalidDataException) { } }
        Console.WriteLine("PASS : reprise après sortie, refus session active et service absent");
    }
}
