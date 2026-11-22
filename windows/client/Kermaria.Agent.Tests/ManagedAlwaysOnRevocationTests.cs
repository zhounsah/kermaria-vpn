using System.Reflection;
using Kermaria.Agent;
using Kermaria.ManagedAdapters;

internal static class ManagedAlwaysOnRevocationTests
{
    internal static async Task RunAsync()
    {
        var scope = new MachineScope("fixture-org", "fixture-machine", Guid.NewGuid());
        var bootAdapter = new ManagedAdapter(Guid.NewGuid(), 1, "Fixture Always On", AdapterKind.L3);
        var userAdapter = new ManagedAdapter(Guid.NewGuid(), 1, "Fixture manual", AdapterKind.L3);
        var bootProfile = new MachineProfile(Guid.NewGuid(), "Fixture machine", AdapterKind.L3, bootAdapter.Id, "fixture-access-machine",
            new(AddressMode.Assigned, ["10.20.0.2/30"], [], []), [TrafficMode.AllowedNetworks], TrafficMode.AllowedNetworks);
        var userProfile = bootProfile with { Id = Guid.NewGuid(), AdapterId = userAdapter.Id, AccessProfileId = "fixture-access-user" };
        var initial = new DesiredConfiguration(ManagedValidation.Version, scope, 1, [bootAdapter, userAdapter],
            [bootProfile, userProfile], bootProfile.Id, new(true, false, false, false, false), null);
        var bootLease = new ManagedSessionLease(Guid.NewGuid(), new(bootAdapter.Id, bootAdapter.Generation, bootProfile.Id), TrafficMode.AllowedNetworks);
        var userLease = new ManagedSessionLease(Guid.NewGuid(), new(userAdapter.Id, userAdapter.Generation, userProfile.Id), TrafficMode.AllowedNetworks);
        var replacement = initial with { Revision = 2, AlwaysOnProfileId = userProfile.Id };
        var removed = initial with { Revision = 2, AlwaysOnProfileId = null };
        var oldState = new MachineJournalState(ManagedValidation.Version, scope, initial, initial, [], []);

        using (var running = new ManagedAlwaysOnSession(new(bootLease.Target, bootLease.Id), bootProfile))
        {
            var renamed = initial with { Revision = 2, Profiles = [bootProfile with { Name = "New display name" }, userProfile],
                Permissions = initial.Permissions with { ManageAlwaysOn = true } };
            running.CheckAssignment(oldState with { Desired = renamed });
            Check(!running.Token.IsCancellationRequested, "a display-only update must preserve the machine session");
            Check(!running.Matches(bootLease.Target, Guid.NewGuid()), "a different session generation must never be adopted");
            running.CheckAssignment(oldState with { Desired = replacement });
            Check(running.Token.IsCancellationRequested, "replacing the machine assignment must cancel the old connection before apply");
            running.CheckAssignment(oldState with { Desired = initial with { Revision = 3 } });
            Check(running.Token.IsCancellationRequested, "a later assignment must not resurrect the cancelled generation");
        }
        using (var running = new ManagedAlwaysOnSession(new(bootLease.Target, bootLease.Id), bootProfile))
        {
            var changed = initial with { Revision = 2, Profiles = [bootProfile with { AccessProfileId = "fixture-other-access" }, userProfile] };
            running.CheckAssignment(oldState with { Desired = changed });
            Check(running.Token.IsCancellationRequested, "changing the access profile must cancel the old machine connection");
        }

        string path = Path.Combine(Path.GetFullPath(".codex"), "g4-alwayson-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try
        {
            using var journal = new ManagedMachineJournal(path, scope, _ => { }, _ => { }, initialize: true);
            _ = journal.AcceptConfiguration(initial);
            var operation = new ManagedOperation(ManagedValidation.Version, scope, Guid.NewGuid(), 1, OperationKind.ApplyConfiguration,
                null, null, false, DateTimeOffset.UtcNow.AddMinutes(1));
            var begin = journal.Begin(operation, DateTimeOffset.UtcNow);
            _ = journal.Complete(begin.Result with { Status = OperationStatus.Applied });
            var audit = new List<string>();
            using var executor = new ManagedWintunExecutor(journal, scope, Guid.NewGuid(), new ManagedEthernetLab(null), audit.Add);
            var flags = BindingFlags.Instance | BindingFlags.NonPublic;
            bool cleanupConfirmed = false;
            var sessions = new ManagedWintunSessions((_, _) => cleanupConfirmed);
            typeof(ManagedWintunExecutor).GetField("sessions", flags)!.SetValue(executor, sessions);
            var machine = new ManagedAlwaysOnSession(new(bootLease.Target, bootLease.Id), bootProfile);
            typeof(ManagedWintunExecutor).GetField("managedAlwaysOn", flags)!.SetValue(executor, machine);
            var manualRun = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var autoStop = ManagedShutdownTests.Track(sessions, Task.CompletedTask, bootLease);
            using var manualStop = ManagedShutdownTests.Track(sessions, manualRun.Task, userLease);
            var reconcile = typeof(ManagedWintunExecutor).GetMethod("ReconcileManagedAlwaysOnAsync", flags)!;
            Task Reconcile() => (Task)reconcile.Invoke(executor, [journal.Read(), CancellationToken.None])!;

            _ = journal.AcceptConfiguration(removed);
            executor.OnCentralConfigurationChanged();
            Check(machine.Token.IsCancellationRequested && !manualStop.IsCancellationRequested && journal.Read().Applied?.Revision == 1,
                "receipt of a new central assignment must signal only the owned session before apply");
            bool failed = false;
            try { await Reconcile(); }
            catch (InvalidOperationException) { failed = true; }
            Check(failed && autoStop.IsCancellationRequested && !manualStop.IsCancellationRequested && sessions.Reservations.Length == 2 &&
                audit.Contains("always_on_cleanup_unconfirmed"), "failed cleanup must retain the exact reservation");

            cleanupConfirmed = true;
            await Reconcile();
            Check(sessions.Reservations.Single().SessionId == userLease.Id && !manualStop.IsCancellationRequested &&
                audit.Contains("always_on_assignment_withdrawn"), "confirmed cleanup must release the machine session without disconnecting the manual session");
            manualRun.TrySetResult();
            sessions.Prune();
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(path)) File.Delete(file);
            Directory.Delete(path);
        }

        Console.WriteLine("PASS: central Always On withdrawal before apply, exact ownership, retained reservation and confirmed cleanup (doubles).");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
