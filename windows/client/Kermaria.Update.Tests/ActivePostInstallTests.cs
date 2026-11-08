using Kermaria.Update;
internal static class ActivePostInstallTests
{
    internal static async Task RunAsync()
    {
        int verify = 0, exit = 0;
        bool ok = await ActivePostInstall.VerifyAndReleaseAsync(() => { verify++; return Task.FromResult(true); }, () => { exit++; return Task.CompletedTask; });
        if (!ok || verify != 1 || exit != 1) throw new Exception("La maintenance doit être levée une fois");
        exit = 0;
        ok = await ActivePostInstall.VerifyAndReleaseAsync(() => Task.FromResult(false), () => { exit++; return Task.CompletedTask; });
        if (ok || exit != 0) throw new Exception("Maintenance levée malgré santé non confirmée");
        try { await ActivePostInstall.VerifyAndReleaseAsync(() => Task.FromResult(true), () => throw new IOException("refus")); throw new Exception("Échec masqué"); } catch (IOException) { }
        int restart = 0;
        if (ActivePostInstall.RunAndRestart(() => 7, () => restart++) != 7 || restart != 1) throw new Exception("Redémarrage absent");
        try { ActivePostInstall.RunAndRestart<int>(() => throw new IOException(), () => restart++); throw new Exception("Erreur masquée"); } catch (IOException) { }
        if (restart != 2) throw new Exception("Redémarrage absent après erreur");
        try { ActivePostInstall.RunAndRestart(() => 1, () => throw new IOException()); throw new Exception("Échec SCM masqué"); } catch (IOException) { }
        Console.WriteLine("PASS : sortie unique, santé et redémarrage updater");
    }
}
