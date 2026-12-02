// Commercial entry point compiles no historical tenant, lab update authority,
// fixture endpoints, machine enrollment or standby console into this executable.
if(args.Contains("--lab",StringComparer.Ordinal))throw new ArgumentException("Historical qualification uses its separate non-distributed host");
if (args.Contains("--checkpoint-custodian", StringComparer.Ordinal))
{
    if (args is not ["--checkpoint-custodian", var custodianConfiguration])
        throw new ArgumentException("A single explicit custodian configuration path is required");
    await CheckpointCustodianHost.Build(custodianConfiguration).RunAsync();
    return;
}
if (args is ["--refresh-engine-package", var maintenanceReason])
{
    await EngineProvisionApi.RefreshPackageOffline(maintenanceReason);
    return;
}
if (args is [("--review-local-authority-migration" or "--migrate-local-authority") and var migration, var expectedPredecessor])
{
    await EngineProvisionApi.MigrateLocalAuthority(expectedPredecessor, apply: migration == "--migrate-local-authority");
    return;
}
if (args is ["--refresh-msi-engine-package", var refreshTransaction, ("running" or "stopped") and var engineState])
{
    if (!Guid.TryParseExact(refreshTransaction, "N", out var id) || id == Guid.Empty)
        throw new ArgumentException("An MSI transaction identity is required.");
    Environment.ExitCode = await EngineProvisionApi.RunMsiPackageMaintenance(args[0], id, engineState == "running");
    return;
}
if (args is [("--commit-msi-engine-package" or "--restore-msi-engine-package") and var maintenance, var transaction])
{
    if (!Guid.TryParseExact(transaction, "N", out var id) || id == Guid.Empty)
        throw new ArgumentException("An MSI transaction identity is required.");
    Environment.ExitCode = await EngineProvisionApi.RunMsiPackageMaintenance(maintenance, id, restartPriorRunningEngine: false);
    return;
}
if (args is ["--adopt-local-ipsec", "--data-dir", var localIpsecData])
{
    await CommercialSiteToSiteApi.AdoptLocalTunnelFromStandardInput(localIpsecData, EngineProvisionApi.RunPolicyAuthority);
    return;
}
if(args.Contains("--configure-commercial-management",StringComparer.Ordinal))
{
    if(args.Length!=1)throw new ArgumentException("Management configuration accepts JSON on stdin only");
    CommercialControl.ConfigureManagementFromStandardInput();
    return;
}
if(args.Contains("--initialize-commercial-admin",StringComparer.Ordinal))
{
    if(args.Length!=5)throw new ArgumentException("Explicit data directory and administrator identity required");
    string Value(string key){int index=Array.IndexOf(args,key);return index>=0&&index+1<args.Length?args[index+1]:throw new ArgumentException("Missing "+key);}
    CommercialControl.InitializeAdministrator(Value("--data-dir"),Value("--administrator-id"));
    return;
}
await CommercialControl.Build(args).RunAsync();
