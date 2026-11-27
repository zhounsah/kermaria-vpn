using System.Text.Json;
using System.ServiceProcess;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record IndexedPolicyEngine(string Scope, int Port, string ControlTokenFile);

    private sealed record IndexedPolicyChange(
        string Schema, string OrganizationId, string AuthorityId, string TrustSha256, string CustodianServerPin,
        IndexedCheckpoint Before, IndexedCheckpoint Target, string PolicySha256, IndexedAdmissionSnapshot Baseline,
        Guid DrainKey, Guid ReopenKey, string Actor, string Reason, bool Quiesced = false, bool Completed = false)
    {
        internal bool Valid => Schema == "kermaria-indexed-policy-change-v1" &&
            ProductConfiguration.Id(OrganizationId) && ProductConfiguration.Id(AuthorityId) &&
            CommercialCheckpointClient.Digest(TrustSha256) && CommercialCheckpointClient.Digest(CustodianServerPin) &&
            Before is { Valid: true } && Target is { Valid: true } &&
            Before.Revision < ulong.MaxValue && Target.Revision == Before.Revision + 1 &&
            CommercialCheckpointClient.Digest(PolicySha256) &&
            Baseline is { Revision: <= ulong.MaxValue - 2, Mode: "open" or "draining" } &&
            (Baseline.Mode == "open" || Baseline.ActiveSessions == 0 && Baseline.PendingSessions == 0) &&
            ValidAdmissionScope(Baseline.Scope) && DrainKey != Guid.Empty && ReopenKey != Guid.Empty &&
            DrainKey != ReopenKey && ProductConfiguration.Id(Actor) &&
            !string.IsNullOrWhiteSpace(Reason) && Reason.Length <= 1024 && !Reason.Any(char.IsControl) &&
            (!Completed || Quiesced);
    }

    private enum IndexedAdmissionStep { Drain, Hold, ReopenWasAttempted, Conflict }

    private static string IndexedPolicyChangePath(string root) => Path.Combine(root, "indexed-policy-change.json");

    private static IndexedPolicyChange? LoadIndexedPolicyChange(string root)
    {
        string path = IndexedPolicyChangePath(root);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        VerifyAutomaticRenewalMachineStorage(root, path);
        var change = JsonSerializer.Deserialize<IndexedPolicyChange>(Read(path, 16384, true), CommercialCheckpointClient.Json);
        if (change is not { Valid: true }) throw new Refusal("indexed_policy_change_state_invalid");
        return change;
    }

    internal static bool HasPendingIndexedPolicyChange(string root) => LoadIndexedPolicyChange(root) is { Completed: false };

    private static void SaveIndexedPolicyChange(string root, IndexedPolicyChange change)
    {
        if (!change.Valid || !OperatingSystem.IsWindows()) throw new Refusal("indexed_policy_change_state_invalid");
        string path = IndexedPolicyChangePath(root);
        var previous = LoadIndexedPolicyChange(root);
        if (previous is { Completed: false } &&
            (previous != change with { Completed = false, Quiesced = previous.Quiesced } ||
             previous.Quiesced && !change.Quiesced || change.Completed && !previous.Quiesced))
            throw new Refusal("indexed_policy_change_pending");
        if (previous is not { Completed: false } && (change.Quiesced || change.Completed))
            throw new Refusal("indexed_policy_change_state_invalid");

        string temporary = Path.Combine(root, ".indexed-policy-change-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            Write(temporary, JsonSerializer.SerializeToUtf8Bytes(change, CommercialCheckpointClient.Json));
            VerifyAutomaticRenewalMachineStorage(root, temporary);
            if (!MoveIndexedFile(temporary, path, MoveReplaceExisting | MoveWriteThrough))
                throw new IOException("Indexed policy change state was not persisted");
            VerifyAutomaticRenewalMachineStorage(root, path);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static IndexedAdmissionStep IndexedAdmissionNextStep(IndexedAdmissionSnapshot baseline,
        IndexedAdmissionSnapshot observed, bool targetMirrored)
    {
        if (baseline.Scope != observed.Scope || baseline.Revision > ulong.MaxValue - 2)
            return IndexedAdmissionStep.Conflict;
        if (baseline.Mode == "draining")
            return observed.Mode == "draining" && observed.Revision == baseline.Revision &&
                observed.ActiveSessions == 0 && observed.PendingSessions == 0
                ? IndexedAdmissionStep.Hold : IndexedAdmissionStep.Conflict;
        if (baseline.Mode != "open") return IndexedAdmissionStep.Conflict;
        if (observed.Mode == "open" && observed.Revision == baseline.Revision)
            return targetMirrored ? IndexedAdmissionStep.Conflict : IndexedAdmissionStep.Drain;
        if (observed.Mode == "draining" && observed.Revision == baseline.Revision + 1)
            return IndexedAdmissionStep.Drain; // Repeat the exact command to prove ownership of this drain.
        return targetMirrored && observed.Mode == "open" && observed.Revision == baseline.Revision + 2
            ? IndexedAdmissionStep.ReopenWasAttempted : IndexedAdmissionStep.Conflict;
    }

    private static async Task<IndexedPolicyChange> QuiesceIndexedPolicyChange(string root, IndexedStageRequest input,
        IndexedCheckpoint current, IndexedCheckpoint target, string previousPolicySha256, string custodianPin,
        string actor, IndexedPolicyEngine engine, IndexedPolicyChange? pending, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (pending is not null && (pending.OrganizationId != input.OrganizationId || pending.AuthorityId != input.AuthorityId ||
            pending.TrustSha256 != input.TrustSha256 || pending.PolicySha256 != input.PolicySha256 ||
            pending.Target != target || pending.CustodianServerPin != custodianPin || pending.Actor != actor ||
            pending.Baseline.Scope != engine.Scope ||
            (current != pending.Before && current != pending.Target)))
            throw new Refusal("indexed_policy_change_pending");
        if (pending is { Quiesced: true })
        {
            // The startup freshness gate can keep the service stopped until its
            // mirror catches up. The persisted drain already closed the data path.
            var owner = Owner(root);
            if (AdmissionScope(owner.OperationId, owner.EngineConfigSha256, input.OrganizationId) != pending.Baseline.Scope)
                throw new Refusal("indexed_policy_change_scope_changed");
            using var service = new ServiceController(ServiceName);
            service.Refresh();
            if (service.Status == ServiceControllerStatus.Stopped) return pending;
        }

        var runtime = await GetIndexedAdmission(root, stop);
        if (runtime.Scope != engine.Scope) throw new Refusal("indexed_policy_change_scope_changed");
        if (pending is null)
        {
            if (current == target || current.Revision == ulong.MaxValue || target.Revision != current.Revision + 1)
                throw new Refusal("indexed_policy_change_requires_exact_successor");
            var observed = await CommercialSessionsApi.ReadBoundLocalPolicy(input.OrganizationId, engine.Port, engine.ControlTokenFile, stop);
            if (observed is null || observed.PolicyRevision != current.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) ||
                observed.PolicySha256 != previousPolicySha256)
                throw new Refusal("indexed_policy_change_requires_current_engine");
            if (IndexedAdmissionNextStep(runtime, runtime, targetMirrored: false) == IndexedAdmissionStep.Conflict)
                throw new Refusal("indexed_admission_unavailable_for_change");
            pending = new IndexedPolicyChange("kermaria-indexed-policy-change-v1", input.OrganizationId, input.AuthorityId,
                input.TrustSha256, custodianPin, current, target, input.PolicySha256, runtime,
                Guid.NewGuid(), Guid.NewGuid(), actor, input.Reason);
            SaveIndexedPolicyChange(root, pending);
        }
        switch (IndexedAdmissionNextStep(pending.Baseline, runtime, current == target))
        {
            case IndexedAdmissionStep.Drain:
                var drained = await SetIndexedAdmission(root, pending.Baseline, "draining", pending.DrainKey,
                    pending.Actor, pending.Reason, disconnectExisting: true, stop);
                if (drained.Mode != "draining" || drained.Revision != pending.Baseline.Revision + 1 ||
                    drained.Scope != pending.Baseline.Scope || drained.ActiveSessions != 0 || drained.PendingSessions != 0)
                    throw new Refusal("indexed_admissions_not_quiescent");
                break;
            case IndexedAdmissionStep.Hold:
            case IndexedAdmissionStep.ReopenWasAttempted when pending.Quiesced:
                break;
            default: throw new Refusal("indexed_policy_change_admission_conflict");
        }
        if (!pending.Quiesced)
        {
            pending = pending with { Quiesced = true };
            SaveIndexedPolicyChange(root, pending);
        }
        return pending;
    }

    private static async Task CompleteIndexedPolicyChange(string root, string checkpoint, byte[] expectedFloor,
        IndexedPolicyChange pending, IndexedPolicyEngine engine, CancellationToken stop)
    {
        if (!pending.Quiesced ||
            !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(expectedFloor, Read(checkpoint, 65536, false)))
            throw new Refusal("indexed_policy_change_checkpoint_changed");
        var current = await GetIndexedAdmission(root, stop);
        var step = IndexedAdmissionNextStep(pending.Baseline, current, targetMirrored: true);
        var observed = await CommercialSessionsApi.ReadBoundLocalPolicy(pending.OrganizationId, engine.Port, engine.ControlTokenFile, stop);
        if (observed is null || observed.PolicySha256 != pending.PolicySha256 ||
            observed.PolicyRevision != pending.Target.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture) ||
            !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(expectedFloor, Read(checkpoint, 65536, false)))
            throw new Refusal("indexed_policy_change_engine_unconfirmed");
        if (pending.Baseline.Mode == "open")
        {
            if (step is not (IndexedAdmissionStep.Drain or IndexedAdmissionStep.ReopenWasAttempted) ||
                current.Mode == "draining" && (current.ActiveSessions != 0 || current.PendingSessions != 0))
                throw new Refusal("indexed_policy_change_admission_conflict");
            var expected = pending.Baseline with { Revision = pending.Baseline.Revision + 1, Mode = "draining" };
            var opened = await SetIndexedAdmission(root, expected, "open", pending.ReopenKey,
                pending.Actor, pending.Reason, disconnectExisting: false, stop,
                expectedPolicy: new(pending.Target.Revision, pending.PolicySha256));
            if (opened.Mode != "open" || opened.Revision != pending.Baseline.Revision + 2 || opened.Scope != pending.Baseline.Scope)
                throw new Refusal("indexed_policy_change_reopen_unconfirmed");
        }
        else if (step != IndexedAdmissionStep.Hold) throw new Refusal("indexed_policy_change_admission_conflict");
        SaveIndexedPolicyChange(root, pending with { Completed = true });
    }

    internal static async Task<bool> ResumePendingIndexedPolicyChange(string root, ConfigurationStore store, string? administrator,
        CancellationToken stop)
    {
        if (!await Gate.WaitAsync(0, stop)) return true;
        try
        {
            if (LoadIndexedPolicyChange(root) is not { Completed: false } pending) return false;
            if (administrator != pending.Actor || !HasStandaloneRenewalAuthority(root, store))
                throw new Refusal("indexed_policy_change_scope_changed");
            var input = new IndexedStageRequest(pending.OrganizationId, pending.AuthorityId, pending.Target.Revision,
                pending.PolicySha256, pending.TrustSha256, pending.Reason, AcceptSessionInterruption: true);
            _ = await StageIndexedPolicyCore(input, store, root, pending.Actor, stop);
            return true;
        }
        finally { Gate.Release(); }
    }
}
