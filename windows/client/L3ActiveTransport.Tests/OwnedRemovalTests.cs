using System.Diagnostics;
using Kermaria.Agent;

internal static class OwnedRemovalTests
{
    internal static async Task Run()
    {
        Guid owned = Guid.NewGuid(), other = Guid.NewGuid();
        if (OperatingSystem.IsWindows())
        {
            if (WintunDevice.NativeInterfacePresent(Guid.NewGuid())) throw new Exception("GUID absent accepté");
            var active = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up && Guid.TryParse(n.Id, out _));
            if (active is not null && !WintunDevice.NativeInterfacePresent(Guid.Parse(active.Id)))
                throw new Exception("Interface native active introuvable par la lecture sans statistiques");
            if (WintunDevice.NativePnpDevicePresent(@"SWD\Wintun\" + Guid.NewGuid().ToString("B")))
                throw new Exception("Instance PnP absente acceptée");
            Console.WriteLine("PASS : lookup IP Helper natif en lecture seule, interface active et GUID absent ; aucun VPN");
            Console.WriteLine("PASS : absence d'instance PnP native en lecture seule ; aucune attribution Wintun ni aucun VPN exercé ici");
        }
        int observations = 0;
        bool PresentUntilRemoved(Guid id)
        {
            if (id != owned) throw new Exception("La recherche doit porter sur le GUID possédé");
            var snapshot = ++observations < 3 ? new[] { owned, other } : new[] { other };
            return snapshot.Contains(id);
        }
        await WintunDevice.WaitForOwnedRemovalAsync(owned, PresentUntilRemoved, TimeSpan.FromSeconds(3), CancellationToken.None);
        if (observations < 3) throw new Exception("L'attente a terminé avant la disparition de l'interface possédée");

        observations = 0;
        var timer = Stopwatch.StartNew();
        try
        {
            await WintunDevice.WaitForOwnedRemovalAsync(owned, id => { if (id != owned) throw new Exception("GUID incorrect"); observations++; return true; },
                TimeSpan.FromMilliseconds(250), CancellationToken.None);
            throw new Exception("Une interface toujours présente a été déclarée retirée");
        }
        catch (WintunCleanupUnconfirmedException) { }
        if (observations == 0 || timer.Elapsed < TimeSpan.FromMilliseconds(150) || timer.Elapsed > TimeSpan.FromSeconds(3))
            throw new Exception("Délai d'attente non respecté");

        using var cancel = new CancellationTokenSource();
        var pending = WintunDevice.WaitForOwnedRemovalAsync(owned, id => {
            if (id != owned) throw new Exception("GUID incorrect");
            return true;
        }, TimeSpan.FromSeconds(5), cancel.Token);
        cancel.Cancel();
        try { await pending.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("Annulation ignorée"); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        Console.WriteLine("PASS : retrait PnP du GUID possédé, autre interface préservée, expiration et annulation (snapshots simulés)");
    }
}
