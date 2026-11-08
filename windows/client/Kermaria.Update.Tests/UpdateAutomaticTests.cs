using Kermaria.Update;

internal static class UpdateAutomaticTests
{
    internal static async Task RunAsync()
    {
        using(var stop=new CancellationTokenSource()) {
            var steps=new List<string>();
            await UpdateWorker.RunAutomaticAsync<Sample>(()=>true,_=>{steps.Add("reconcile");stop.Cancel();return Task.FromResult("reboot_required_same_boot");},_=>throw new Exception("Poll inattendu"),_=>throw new Exception("Relais inattendu"),TimeSpan.Zero,_=>{},(_,_)=>Task.CompletedTask,stop.Token,renew:_=>{steps.Add("renew");return Task.CompletedTask;});
            if(!steps.SequenceEqual(new[]{"renew","reconcile"}))throw new Exception("Autorisation non renouvelée pendant un reboot en attente");
        }
        using (var stop = new CancellationTokenSource())
        {
            int polls = 0; var reports = new List<string>();
            bool handed = await UpdateWorker.RunAutomaticAsync<Sample>(() => true, _ => Task.FromResult("recovery_handoff_started"),
                _ => { polls++; return Task.FromResult(new Sample(() => { })); }, _ => throw new Exception("Relais initial inattendu"),
                TimeSpan.Zero, reports.Add, (_, _) => Task.CompletedTask, stop.Token);
            if (!handed || polls != 0 || !reports.SequenceEqual(new[] { "recovery_handoff_started" })) throw new Exception("Reprise non transmise au SCM");
        }
        using (var stop = new CancellationTokenSource())
        {
            bool maintenanceReady = false; int polls = 0, handoffs = 0, waits = 0; var events = new List<string>();
            bool handed = await UpdateWorker.RunAutomaticAsync(() => false, _ => throw new Exception("Réconciliation inattendue"),
                _ => { polls++; return Task.FromResult(new Sample(() => { })); }, _ => handoffs++, TimeSpan.Zero, events.Add,
                (_, _) => { if (++waits == 1) maintenanceReady = true; return Task.CompletedTask; }, stop.Token,
                () => { if (!maintenanceReady) throw new InvalidDataException("Maintenance indisponible"); });
            if (!handed || polls != 1 || handoffs != 1 || waits != 1 ||
                events.Count != 2 || !events[0].StartsWith("poll_or_handoff_unavailable:InvalidDataException:Maintenance indisponible", StringComparison.Ordinal) || events[1] != "handoff_started")
                throw new Exception("Ordre consulté ou relais créé avant le prévol maintenance");
        }
        using (var stop = new CancellationTokenSource())
        {
            int polls = 0, handoffs = 0, disposed = 0; var events = new List<string>();
            bool handed = await UpdateWorker.RunAutomaticAsync(() => false, _ => throw new Exception("Réconciliation inattendue"),
                _ => ++polls == 1 ? Task.FromException<Sample>(new HttpRequestException()) : Task.FromResult(new Sample(() => disposed++)),
                _ => handoffs++, TimeSpan.Zero, events.Add, (_, _) => Task.CompletedTask, stop.Token);
            if (!handed || polls != 2 || handoffs != 1 || disposed != 1 || events.Count != 2 || !events[0].StartsWith("poll_or_handoff_unavailable:HttpRequestException:", StringComparison.Ordinal) || events[1] != "handoff_started")
                throw new Exception("Reprise de polling ou relais incorrect");
        }
        using (var stop = new CancellationTokenSource())
        {
            int polls = 0, handoffs = 0; var events = new List<string>();
            bool handed = await UpdateWorker.RunAutomaticAsync(() => false, _ => throw new Exception("Réconciliation inattendue"),
                _ => ++polls == 1 ? Task.FromException<Sample>(new NoUpdateAvailableException()) : Task.FromResult(new Sample(() => { })),
                _ => handoffs++, TimeSpan.Zero, events.Add, (_, _) => Task.CompletedTask, stop.Token);
            if (!handed || polls != 2 || handoffs != 1 || !events.SequenceEqual(new[] { "no_update_available", "handoff_started" }))
                throw new Exception("Absence d'ordre confondue avec une panne ou un relais");
        }
        using (var stop = new CancellationTokenSource())
        {
            int polls = 0, reconciles = 0;
            bool handed = await UpdateWorker.RunAutomaticAsync(() => true, _ => { reconciles++; return Task.FromResult("handoff_pending_reconciliation"); },
                _ => { polls++; return Task.FromResult(new Sample(() => { })); }, _ => throw new Exception("Relais inattendu"), TimeSpan.Zero, _ => { },
                (_, _) => { stop.Cancel(); return Task.CompletedTask; }, stop.Token);
            if (handed || polls != 0 || reconciles != 1) throw new Exception("Transaction en attente ignorée");
        }
        using (var stop = new CancellationTokenSource())
        {
            bool pending = false; int handoffs = 0, reconciles = 0;
            bool handed = await UpdateWorker.RunAutomaticAsync(() => pending, _ => { reconciles++; return Task.FromResult("handoff_pending_reconciliation"); },
                _ => Task.FromResult(new Sample(() => { })), _ => { handoffs++; pending = true; throw new IOException("lancement incertain"); },
                TimeSpan.Zero, _ => { }, (_, _) => { if (reconciles > 0) stop.Cancel(); return Task.CompletedTask; }, stop.Token);
            if (handed || handoffs != 1 || reconciles != 1) throw new Exception("Relais incertain répété");
        }
        using (var stop = new CancellationTokenSource())
        {
            int inventories = 0, polls = 0; var events = new List<string>();
            bool handed = await UpdateWorker.RunAutomaticAsync(() => false, _ => throw new Exception("Réconciliation inattendue"),
                _ => { polls++; return Task.FromResult(new Sample(() => { })); }, _ => { }, TimeSpan.Zero, events.Add,
                (_, _) => { stop.Cancel(); return Task.CompletedTask; }, stop.Token,
                () => throw new InvalidDataException("Maintenance indisponible"),
                _ => { inventories++; return Task.FromResult("inventory_reported"); });
            if (handed || inventories != 1 || polls != 0 || events.Count != 2 || events[0] != "inventory_reported" || !events[1].StartsWith("poll_or_handoff_unavailable:InvalidDataException:Maintenance indisponible", StringComparison.Ordinal))
                throw new Exception("Inventaire bloqué par un prévol de maintenance");
        }
    }
    private sealed class Sample(Action dispose) : IDisposable { public void Dispose() => dispose(); }
}
