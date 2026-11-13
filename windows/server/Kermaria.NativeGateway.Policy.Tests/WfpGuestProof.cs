using System.Text.Json;
using Kermaria.NativeGateway.Policy;

internal static class WfpGuestProof
{
    internal static async Task Run(string[] args)
    {
        if (args.Length != 3) throw new ArgumentException("Mode, config, répertoire de preuve requis.");
        var config = WfpGuestConfiguration.Load(args[1]);
        using var audit = new WfpGuestAuditListener();
        string directory = Path.GetFullPath(args[2]);
        if (!directory.StartsWith(@"C:\LAB_ONLY\wfp-policy-", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Répertoire LAB dédié requis.");
        Directory.CreateDirectory(directory);
        for (var current = new DirectoryInfo(directory); current is not null; current = current.Parent)
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException("Lien/reparse LAB refusé.");
        var privateAcl = new System.Security.AccessControl.DirectorySecurity();
        privateAcl.SetAccessRuleProtection(true, false);
        var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        privateAcl.SetOwner(system);
        foreach (var sid in new[] { system, new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null) })
            privateAcl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(sid, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit, System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
        System.IO.FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(directory), privateAcl);
        string PathFor(string name) => Path.Combine(directory, name);
        void Save(string name, object value) => File.WriteAllText(PathFor(name), JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }));
        Save("managed-abi.json", new { Architecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(), FilterSize = System.Runtime.InteropServices.Marshal.SizeOf<WfpNative.Filter>(), ConditionSize = System.Runtime.InteropServices.Marshal.SizeOf<WfpNative.FilterCondition>(), ContextOffset = System.Runtime.InteropServices.Marshal.OffsetOf<WfpNative.Filter>(nameof(WfpNative.Filter.Context)).ToInt64(), NativeCComparison = false });
        var binding = new NativePeerBinding(Ipv4Prefix.Parse(config.Client), config.InterfaceLuid, config.PrincipalCertificateSha256);
        var authorization = new WfpGuestFixtureAuthorization(binding);
        if (args[0] == "--wfp-guest")
        {
            if (File.Exists(PathFor("baseline.json"))) throw new InvalidOperationException("Campagne existante : ne pas écraser son reçu.");
            var plan = new NativePolicyPlan(config.Pools.Select(Ipv4Prefix.Parse), config.Legacy.Select(Ipv4Prefix.Parse), new[] { Ipv4Prefix.Parse(config.ControlAddress) });
            using var backend = WindowsWfpBackend.CreateBaseline(plan, Guid.NewGuid(), Guid.NewGuid(), authorization);
            Save("baseline.json", backend.Receipt);
            bool collisionRefused = false;
            try { using var collision = WindowsWfpBackend.CreateBaseline(plan, backend.Receipt.Provider, backend.Receipt.Sublayer, authorization); }
            catch (InvalidOperationException) { collisionRefused = true; }
            if (!collisionRefused || !backend.ReadStatus().BaselineIntact) throw new Exception("Collision native non refusée.");
            Save("collision-refused.json", new { CollisionRefused = collisionRefused });
            var abortedProvider = Guid.NewGuid(); var abortedSublayer = Guid.NewGuid();
            bool abortObserved = false;
            try { using var failure = WindowsWfpBackend.CreateBaseline(plan, abortedProvider, abortedSublayer, new WfpGuestFailingAuthorization()); }
            catch (UnauthorizedAccessException) { abortObserved = true; }
            var aborted = WindowsWfpBackend.Inspect(new WfpBaselineReceipt(abortedProvider, abortedSublayer, "absent", "absent", [new WfpFilterReceipt(Guid.NewGuid(), 1, "absent", "absent")]));
            if (!abortObserved || aborted.ProviderPresent || aborted.SublayerPresent) throw new Exception("Abort natif non confirmé.");
            Save("native-abort.json", aborted);
            var before = backend.ReadStatus(); if (!before.BaselineIntact) throw new Exception("Baseline non conforme.");
            Save("deny-ready.json", before);
            await Wait(PathFor("permit.signal"));
            using var permit = backend.Permit(binding, config.Allowed.Select(Ipv4Prefix.Parse), Ipv4Prefix.Parse(config.ControlAddress), config.ControlPort, authorization, TimeSpan.FromMinutes(3));
            Save("permit.json", permit.Filters);
            Save("permit-ready.json", WindowsWfpBackend.InspectFilters(permit.Filters));
            // Le contrôleur peut tuer ce processus à ce point : il ne doit jamais purger la baseline automatiquement.
            await Wait(PathFor("close.signal"));
            permit.Dispose();
            Save("closed.json", WindowsWfpBackend.InspectFilters(permit.Filters));
            Save("baseline-after-close.json", backend.ReadStatus());
        }
        else if (args[0] is "--wfp-inspect" or "--wfp-purge")
        {
            var receipt = JsonSerializer.Deserialize<WfpBaselineReceipt>(File.ReadAllText(PathFor("baseline.json"))) ?? throw new Exception("Reçu absent.");
            var status = WindowsWfpBackend.Inspect(receipt); Save("baseline-observed.json", status);
            if (File.Exists(PathFor("permit.json")))
            {
                var permits = JsonSerializer.Deserialize<WfpFilterReceipt[]>(File.ReadAllText(PathFor("permit.json"))) ?? throw new Exception("Reçu permis absent.");
                Save("permits-observed.json", WindowsWfpBackend.InspectFilters(permits));
            }
            if (args[0] == "--wfp-purge")
            {
                WindowsWfpBackend.PurgeBaseline(receipt, authorization);
                var after = WindowsWfpBackend.Inspect(receipt); Save("purge-observed.json", after);
                if (after.ProviderPresent || after.SublayerPresent || after.Filters.Any(f => f.Present)) throw new Exception("Purge incomplète.");
            }
        }
        else throw new ArgumentException("Mode WFP inconnu.");
    }
    private static async Task Wait(string marker)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        while (!File.Exists(marker)) await Task.Delay(100, timeout.Token);
    }
}
internal sealed class WfpGuestAuditListener : System.Diagnostics.Tracing.EventListener
{
    protected override void OnEventSourceCreated(System.Diagnostics.Tracing.EventSource eventSource)
    {
        if (eventSource.Name == "Kermaria-NativeGateway-Policy") EnableEvents(eventSource, System.Diagnostics.Tracing.EventLevel.Informational);
    }
    protected override void OnEventWritten(System.Diagnostics.Tracing.EventWrittenEventArgs eventData)
        => Console.WriteLine(JsonSerializer.Serialize(new { Utc = DateTimeOffset.UtcNow, eventData.EventId, eventData.EventName, Payload = eventData.Payload?.ToArray() }));
}
internal sealed class WfpGuestFailingAuthorization : IServerAuthorization
{
    private int checks;
    public void Check()
    {
        if (Environment.MachineName != "KVP-WIN-GW") throw new UnauthorizedAccessException();
        if (++checks == 4) throw new UnauthorizedAccessException("LAB_ONLY injection après premier filtre avant commit.");
    }
}


