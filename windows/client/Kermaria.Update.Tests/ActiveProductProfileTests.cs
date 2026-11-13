using Kermaria.Update;
internal static class ActiveProductProfileTests
{
    internal static void Run()
    {
        var active = UpdateProductProfile.ForMode("ACTIVE_CANDIDATE"); var lab = UpdateProductProfile.ForMode("LAB_ONLY");
        if (active.UpgradeCode == lab.UpgradeCode || active.AgentComponent == lab.AgentComponent || active.UpdaterComponent == lab.UpdaterComponent || active.InstallDirectory == lab.InstallDirectory) throw new Exception("Identités MSI mélangées");
        if (UpdateProductProfile.ActiveForVersion(new Version(0, 5, 0)) != UpdateProductProfile.ActiveLegacy ||
            UpdateProductProfile.ActiveForVersion(new Version(0, 6, 0)) != active ||
            active.AgentService != "KermariaVpnTunnel" || active.UpdaterService != "KermariaVpnUpdater" ||
            UpdateProductProfile.ActiveLegacy.UpdaterService != "KermariaVpnL3ActiveUpdate")
            throw new Exception("Selection de topologie MSI invalide");
        try { UpdateProductProfile.ForMode("unknown"); throw new Exception("Profil inconnu accepté"); } catch (InvalidDataException) { }
        var path = Environment.GetEnvironmentVariable("KVPN_TEST_ACTIVE_MSI");
        if (!string.IsNullOrEmpty(path))
        {
            var package = WindowsInstallerInventory.Package(path, active);
            if (package.Version != new Version(0,2,1)) throw new Exception("Version active inattendue");
            try { _ = WindowsInstallerInventory.Package(path, lab); throw new Exception("MSI actif accepté comme LAB"); } catch (InvalidDataException) { }
            using (var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
                writer.Flush(true);
            using var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.None);
            locked.Position = locked.Length;
            Authenticode.Verify(path, locked, "C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4");
        }
        Console.WriteLine("PASS : identité produit active distincte du LAB");
    }
}
