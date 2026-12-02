using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private const string MsiRightsBindingSchema = "kermaria-msi-local-rights-binding-v1";
    private const string MsiRightsBindingFile = "rights-rebind.json";
    private const string MsiOriginalReceiptFile = "rights-original.json";

    private sealed record MsiPendingRights(ConfirmedRightsApplication Application, byte[] Receipt,
        string TargetPublicationSha256, bool RestartPriorRunningEngine, bool AtTarget);

    private sealed record MsiRightsBinding(string Schema, string Operation, string ReceiptSha256, string PreviousScope,
        string EngineSha256, string MarkerSha256, string ManifestSha256, string TargetPublicationSha256,
        bool RestartPriorRunningEngine,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool AtTarget = false);

    private sealed record AuthenticatedMsiRightsBinding(MsiRightsBinding Binding, string Mac);

    // The MSI service-stop journal is written before stopping either service and
    // removed by commit or service rollback. In particular a boot during MSI
    // cannot let the background worker consume the receipt before commit.
    private static (Guid Operation, bool EngineProvisioned, bool EngineWasRunning)? ReadMsiServerMaintenance()
    {
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Kermaria VPN Installer");
        if (!Directory.Exists(directory)) return null;
        StorageSecurity.Verify(directory, false);
        string? installRoot = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory));
        var files = Directory.EnumerateFiles(directory, "*.json")
            .Where(file => Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out _)).Take(257).ToArray();
        if (files.Length > 256) throw new Refusal("msi_service_stop_journal_invalid");
        (Guid Operation, bool EngineProvisioned, bool EngineWasRunning)? result = null;
        foreach (string file in files)
        {
            using var journal = JsonDocument.Parse(Read(file, 4096, true));
            var record = journal.RootElement;
            ConfigurationStore.Unique(record);
            if (!string.Equals(record.GetProperty("Root").GetString(), installRoot, StringComparison.OrdinalIgnoreCase))
                continue;
            Guid operation = record.GetProperty("Operation").GetGuid();
            if (operation == Guid.Empty || result is not null) throw new Refusal("msi_service_stop_journal_invalid");
            result = (operation, record.GetProperty("EngineProvisioned").GetBoolean(),
                record.GetProperty("Running").EnumerateArray().Any(service =>
                    service.GetProperty("Name").GetString() == ServiceName && service.GetProperty("State").GetInt32() == 4));
        }
        return result;
    }

    private static bool MsiServerMaintenancePending() => ReadMsiServerMaintenance() is not null;

    private static void RequireMsiRightsMaintenance(Guid transaction, bool? restartPriorRunningEngine)
    {
        if (ReadMsiServerMaintenance() is not { EngineProvisioned: true } journal || journal.Operation != transaction ||
            restartPriorRunningEngine is { } restart && restart != journal.EngineWasRunning)
            throw new Refusal("msi_service_stop_journal_invalid");
    }

    private static async Task<MsiPendingRights?> PrepareMsiPendingRights(string root, Owned owner,
        ConfirmedRightsApplication? pending, bool restartPriorRunningEngine)
    {
        if (pending is not { Pending: true }) return null;
        // Only ordinary local publications at a fully verified predecessor
        // or target configuration can cross package maintenance.
        if (!pending.LocalCustody || pending.DirectoryRefresh is not null || pending.Renewal is not null ||
            LoadIndexedPolicyChange(root) is { Completed: false } ||
            AdministratorAccess.Load(root)?.AdministratorId != pending.Actor ||
            !HasStandaloneRenewalAuthority(root, new ConfigurationStore(root)))
            throw new Refusal("msi_pending_rights_unsupported");

        var source = ReadInstalledLocalRightsSource(root, pending.OrganizationId, pending.AuthorityId, pending.TrustSha256, owner)
            ?? throw new Refusal("msi_pending_rights_scope_changed");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var head = CommercialPolicyAuthoringApi.ReadConfirmedPublicationHead(root, pending.OrganizationId, pending.AuthorityId, pending.Revision);
        if (DecideRightsApplication(pending, head, checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())) != RightsApplicationWork.Apply)
            throw new Refusal("msi_pending_rights_publication_unavailable");
        bool atTarget = source.Floor == new IndexedCheckpoint(pending.Revision, head.PublicationSha256) &&
            source.PolicySha256 == pending.PolicySha256;
        if (!atTarget && (source.Floor != pending.Before || source.PolicySha256 != pending.PreviousPolicySha256))
            throw new Refusal("confirmed_rights_checkpoint_changed");

        MsiRightsBinding? previousBinding = null;
        LocalRightsTransitionReceipt? previousTransition = null;
        if (pending.Scope != AdmissionScope(owner.OperationId, owner.EngineConfigSha256, pending.OrganizationId))
        {
            byte[] host = Read(HostConfig(root), 16384, true);
            if (!Equal(Hash(host), owner.HostConfigSha256))
                throw new Refusal("msi_pending_rights_scope_changed");
            using var configuration = JsonDocument.Parse(host);
            var oldManifest = configuration.RootElement.GetProperty("manifestSha256").GetString()
                ?? throw new Refusal("msi_pending_rights_scope_changed");
            // The currently installed files are already those of the new MSI.
            // Verify the previous committed link against the immutable ownership
            // and manifest pin in the old host binding before extending it.
            previousBinding = ReadMsiRightsBinding(root, pending, owner, Read(EngineConfig(root), 65536, true),
                Read(Marker(root), 8192, true), oldManifest);
            if (previousBinding is null && atTarget)
                previousTransition = ReadInstalledLocalTransition(root, pending, owner, source, oldManifest);
            if (previousBinding is null && previousTransition is null || previousBinding is not null && previousBinding.AtTarget != atTarget)
                throw new Refusal("msi_pending_rights_scope_changed");
        }
        if (atTarget && previousBinding is null && previousTransition is null)
            throw new Refusal("msi_pending_rights_scope_changed");

        string receiptPath = RightsApplicationPath(root);
        byte[] receipt = Read(receiptPath, 262144, true);
        if (ReadRightsApplicationBytes(receipt) != pending)
            throw new Refusal("msi_pending_rights_receipt_changed");

        var target = await CommercialPolicyAuthoringApi.ResolveIndexedPublication(Path.Combine(root, "policy-authority"),
            pending.OrganizationId, pending.AuthorityId, pending.Revision, pending.PolicySha256,
            source.TrustPath, source.TrustSha256, source.ProfileSha256, source.CheckpointPath, source.CheckpointBytes,
            Dir(root), RunPolicyAuthority, deadline.Token);
        if (target.PolicySha256 != pending.PolicySha256 || target.PublicationSha256 != head.PublicationSha256 ||
            target.Revision != pending.Revision ||
            (previousBinding is not null && previousBinding.TargetPublicationSha256 != target.PublicationSha256))
            throw new Refusal("msi_pending_rights_publication_changed");
        // Verify the exact predecessor even when the pinned configuration
        // already points to the target and the journal may still be one behind.
        var pair = IndexedPolicyPair(target.History);
        using var history = JsonDocument.Parse(target.History);
        var last = history.RootElement[history.RootElement.GetArrayLength() - 1];
        using var body = JsonDocument.Parse(last.GetProperty("document").EnumerateArray().Select(value => value.GetByte()).ToArray());
        if (pair is null || pending.Before.Revision + 1 != target.Revision ||
            !Equal(Hash(pair.Value.Previous), pending.PreviousPolicySha256) ||
            body.RootElement.GetProperty("previous_sha256").GetString() != pending.Before.PublicationSha256)
            throw new Refusal("confirmed_rights_checkpoint_changed");
        return new(pending, receipt, target.PublicationSha256,
            restartPriorRunningEngine || previousBinding?.RestartPriorRunningEngine == true ||
            previousTransition?.RestartAuthorized == true, atTarget);
    }

    private static byte[] ReadMsiRightsMacKey(byte[] engine)
    {
        using var config = JsonDocument.Parse(engine);
        string keyPath = config.RootElement.GetProperty("policy_journal_key").GetString()
            ?? throw new Refusal("msi_pending_rights_binding_invalid");
        return Read(keyPath, 32, true);
    }

    private static string ComputeMsiRightsMac(MsiRightsBinding binding, byte[] key) =>
        key.Length == 32
            ? Convert.ToHexStringLower(HMACSHA256.HashData(key,
                JsonSerializer.SerializeToUtf8Bytes(binding, CommercialCheckpointClient.Json)))
            : throw new Refusal("msi_pending_rights_binding_invalid");

    private static bool ValidMsiRightsBinding(AuthenticatedMsiRightsBinding? record, byte[] key,
        string operation, string previousScope, string engineSha256, string markerSha256, string manifestSha256) =>
        record is { Binding: { } binding } && CommercialCheckpointClient.Digest(record.Mac) &&
        binding.Schema == MsiRightsBindingSchema && binding.Operation == operation &&
        binding.PreviousScope == previousScope && Equal(binding.EngineSha256, engineSha256) &&
        Equal(binding.MarkerSha256, markerSha256) && Equal(binding.ManifestSha256, manifestSha256) &&
        CommercialCheckpointClient.Digest(binding.TargetPublicationSha256) &&
        CryptographicOperations.FixedTimeEquals(Convert.FromHexString(record.Mac),
            Convert.FromHexString(ComputeMsiRightsMac(binding, key)));

    private static void WriteMsiRightsBinding(string root, string directory, string operation, Payload package,
        MsiPendingRights carry, byte[] nextEngine, byte[] nextMarker)
    {
        if (!CryptographicOperations.FixedTimeEquals(Read(RightsApplicationPath(root), 262144, true), carry.Receipt))
            throw new Refusal("msi_pending_rights_receipt_changed");
        var binding = new MsiRightsBinding(MsiRightsBindingSchema, operation, Hash(carry.Receipt), carry.Application.Scope,
            Hash(nextEngine), Hash(nextMarker), package.ManifestHash, carry.TargetPublicationSha256,
            carry.RestartPriorRunningEngine, carry.AtTarget);
        byte[] key = ReadMsiRightsMacKey(nextEngine);
        AuthenticatedMsiRightsBinding authenticated;
        try { authenticated = new(binding, ComputeMsiRightsMac(binding, key)); }
        finally { CryptographicOperations.ZeroMemory(key); }
        Write(Path.Combine(directory, MsiOriginalReceiptFile), carry.Receipt);
        Write(Path.Combine(directory, MsiRightsBindingFile),
            JsonSerializer.SerializeToUtf8Bytes(authenticated, CommercialCheckpointClient.Json));
    }

    private static MsiRightsBinding? ReadMsiRightsBinding(string root, ConfirmedRightsApplication application,
        Owned owner, byte[] engine, byte[] marker, string manifestSha256, bool requireCommitted = true)
    {
        if (!Guid.TryParseExact(owner.OperationId, "N", out _)) return null;
        string directory = Path.Combine(Dir(root), "transition-" + owner.OperationId);
        string path = Path.Combine(directory, MsiRightsBindingFile);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        VerifyAutomaticRenewalMachineStorage(directory, path);
        var record = JsonSerializer.Deserialize<AuthenticatedMsiRightsBinding>(Read(path, 8192, true), CommercialCheckpointClient.Json);
        byte[] key = ReadMsiRightsMacKey(engine);
        try
        {
            if (!application.LocalCustody ||
                !ValidMsiRightsBinding(record, key, owner.OperationId, application.Scope, Hash(engine), Hash(marker), manifestSha256))
                throw new Refusal("msi_pending_rights_binding_invalid");
        }
        finally { CryptographicOperations.ZeroMemory(key); }

        var binding = record!.Binding;
        byte[] original = Read(Path.Combine(directory, MsiOriginalReceiptFile), 262144, true);
        if (!Equal(binding.ReceiptSha256, Hash(original)) ||
            !CryptographicOperations.FixedTimeEquals(original, Read(RightsApplicationPath(root), 262144, true)))
            throw new Refusal("msi_pending_rights_receipt_changed");
        if (File.Exists(Path.Combine(directory, "msi-rollback.json")))
            throw new Refusal("msi_pending_rights_binding_rolled_back");
        if (requireCommitted)
        {
            string resolved = Path.Combine(directory, "resolved.json");
            if (!File.Exists(resolved)) throw new Refusal("msi_pending_rights_not_committed");
            using var completion = JsonDocument.Parse(Read(resolved, 8192, true));
            ConfigurationStore.Unique(completion.RootElement);
            if (completion.RootElement.GetProperty("phase").GetString() != "package-refreshed")
                throw new Refusal("msi_pending_rights_not_committed");
        }
        return binding;
    }

    internal static void CommitMsiPackageOffline(Guid transaction)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        RequireLocalSystemForPackageMaintenance();
        string root = OfflinePackageRoot();
        string operation = transaction.ToString("N");
        string directory = Path.Combine(Dir(root), "transition-" + operation);
        if (!File.Exists(Path.Combine(directory, MsiRightsBindingFile))) return;
        RequireMsiRightsMaintenance(transaction, restartPriorRunningEngine: null);
        RequireStoppedPackageServices();
        var owner = Owner(root);
        var pending = LoadRightsApplication(root);
        if (owner.OperationId != operation || pending is not { Pending: true } ||
            ReadMsiRightsBinding(root, pending, owner, Read(EngineConfig(root), 65536, true),
                Read(Marker(root), 8192, true), VerifyPayload().ManifestHash, requireCommitted: false) is null)
            throw new Refusal("msi_pending_rights_binding_invalid");
        string resolved = Path.Combine(directory, "resolved.json");
        if (!File.Exists(resolved))
            Write(resolved, JsonSerializer.SerializeToUtf8Bytes(new { phase = "package-refreshed" }));
    }

    internal static async Task<int> RunMsiPackageMaintenance(string operation, Guid transaction, bool restartPriorRunningEngine)
    {
        try
        {
            switch (operation)
            {
                case "--refresh-msi-engine-package":
                    await RefreshPackageOffline("Server MSI upgrade", transaction, restartPriorRunningEngine);
                    break;
                case "--commit-msi-engine-package":
                    CommitMsiPackageOffline(transaction);
                    break;
                case "--restore-msi-engine-package":
                    RestoreMsiPackageOffline(transaction);
                    break;
                default: throw new ArgumentException("Unknown MSI operation.");
            }
            return 0;
        }
        catch (Exception failure) when (Known(failure))
        {
            string code = failure is Refusal && failure.Message is
                ("indexed_policy_change_pending" or "policy_transition_recovery_required" or "manifest_chain_invalid" or
                "msi_pending_rights_unsupported" or "msi_pending_rights_scope_changed" or "msi_pending_rights_receipt_changed" or
                "msi_pending_rights_publication_unavailable" or "msi_pending_rights_publication_changed" or
                "msi_pending_rights_binding_invalid" or "msi_pending_rights_binding_rolled_back" or
                "msi_pending_rights_already_committed" or "package_refresh_journal_preflight_failed" or
                "package_refresh_preconditions_changed" or "confirmed_rights_checkpoint_changed" or
                "confirmed_rights_application_invalid" or "msi_service_stop_journal_invalid")
                ? failure.Message : "msi_engine_binding_failed";
            Console.Error.WriteLine("KERMARIA_MSI_DIAGNOSTIC=" + code);
            return 1;
        }
    }
}
