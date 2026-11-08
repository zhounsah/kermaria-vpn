using Kermaria.Update;
internal static class ActiveProductProfileTests
{
    internal static void Run()
    {
        var active = UpdateProductProfile.ForMode("ACTIVE_CANDIDATE"); var lab = UpdateProductProfile.ForMode("LAB_ONLY");
        if (active.UpgradeCode == lab.UpgradeCode || active.AgentComponent == lab.AgentComponent || active.UpdaterComponent == lab.UpdaterComponent || active.InstallDirectory == lab.InstallDirectory) throw new Exception("Identités MSI mélangées");
        try { UpdateProductProfile.ForMode("unknown"); throw new Exception("Profil inconnu accepté"); } catch (InvalidDataException) { }
        var path = Environment.GetEnvironmentVariable("KVPN_TEST_ACTIVE_MSI");
        if (!string.IsNullOrEmpty(path))
        {
            var package = WindowsInstallerInventory.Package(path, active);
            if (package.Version != new Version(0,2,1)) throw new Exception("Version active inattendue");
            try { _ = WindowsInstallerInventory.Package(path, lab); throw new Exception("MSI actif accepté comme LAB"); } catch (InvalidDataException) { }
        }
        Console.WriteLine("PASS : identité produit active distincte du LAB");
    }
}
