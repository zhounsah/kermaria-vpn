using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record MachineResult(string DeploymentId, long Sequence, string EventId, string State, string Version);
internal enum InstallationHealth { Verified, VersionUnconfirmed, HealthUnverified }
internal static class UpdateResults
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };
    internal static async Task<string> ReportAsync(string directory, ReplayState replay, string clientId, Uri origin,
        ECDsa metadataKey, HttpClient http, CancellationToken token)
        => await ReportAsync(directory, replay, clientId, origin, metadataKey, http, token, UpdateProductProfile.Lab);
    internal static async Task<string> ReportAsync(string directory, ReplayState replay, string clientId, Uri origin,
        ECDsa metadataKey, HttpClient http, CancellationToken token, UpdateProductProfile profile)
    {
        string staging = Path.Combine(directory, "ApplyLab");
        return await Task.Run(() => ApplyMutex.Run(() => ReportLockedAsync(staging, replay, clientId, origin, metadataKey, http,
            ProtectedDirectory.Check, ProtectedDirectory.CheckFile, order => InspectHealth(staging, order, profile), token, profile == UpdateProductProfile.Active ? _ => false : null, profile == UpdateProductProfile.Active,
            profile == UpdateProductProfile.Active ? order => ActiveRepairVerification.VerifyAndReleaseAsync(staging,order,token) : null,
            profile == UpdateProductProfile.Active ? (state, order) => RebootReconciliation.VerifyAsync(staging, state, order, token) : null)), token);
    }
    internal static async Task<string> ReportLockedAsync(string staging, ReplayState replay, string clientId, Uri origin,
        ECDsa metadataKey, HttpClient http, Action<string> checkDir, Action<string> checkFile, Func<Deployment, InstallationHealth> installed, CancellationToken token,
        Func<ApplyRecord, bool>? recovered = null, bool requireHealthyPhase = false, Func<Deployment,Task<bool>>? repaired = null,
        Func<ApplyRecord, Deployment, Task<string>>? reboot = null)
    {
        checkDir(staging);
        string maintenanceMarker = Path.Combine(staging, AgentMaintenanceLease.MarkerName);
        if (File.Exists(maintenanceMarker)) { checkFile(maintenanceMarker); return "maintenance_pending_manual_review"; }
        if (TryArchive(staging, replay, clientId, origin, metadataKey, checkDir, checkFile)) return "result_archived";
        var journal = new ApplyJournal(staging, checkDir, checkFile);
        var state = journal.Read();
        if (state is null || state.Phase == "launching") return "handoff_pending_reconciliation";
        if (state.ExitCode == 1604) return "installer_suspended_manual_review";
        string orderPath = Path.Combine(staging, "order.json"), markerPath = Path.Combine(staging, "handoff.v1.json");
        byte[] orderBytes = ReadBounded(orderPath, UpdateMetadata.MaxEnvelopeBytes, checkFile);
        byte[] markerBytes = ReadBounded(markerPath, 4096, checkFile);
        if (replay.Sequence <= 0 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(orderBytes), Convert.FromHexString(replay.EnvelopeSha256)))
            throw new InvalidDataException("Ordre et journal anti-rejeu différents");
        var order = UpdateMetadata.VerifyHistorical(orderBytes, metadataKey, clientId, replay.Sequence, origin);
        using var markerDoc = JsonDocument.Parse(markerBytes); UpdateMetadata.NoDuplicates(markerDoc.RootElement);
        var marker = markerDoc.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent");
        if (order.Sequence != replay.Sequence || order.DeploymentId != replay.DeploymentId || marker.DeploymentId != order.DeploymentId ||
            marker.Sequence != order.Sequence || marker.Version != order.Version || !string.Equals(marker.Sha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase) ||
            state.DeploymentId != order.DeploymentId || state.Version != order.Version || !string.Equals(state.PackageSha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Liaison résultat invalide");
        if (requireHealthyPhase && state.Phase == "installer_returned" && state.ExitCode == 0 && repaired is not null && await repaired(order)) {
            state = state with {Phase="healthy"}; journal.Write(state);
        }
        bool rebootVerified = false;
        if (state.ExitCode is 3010 or 1641)
        {
            if (reboot is null || state.Phase is not ("installer_returned" or "reboot_required" or "healthy")) return "handoff_pending_reconciliation";
            string outcome = await reboot(state, order);
            if (outcome != "reboot_verified") return outcome;
            rebootVerified = true;
            if (state.Phase != "healthy") { state = state with { Phase = "healthy" }; journal.Write(state); }
        }
        string resultState;
        bool failure = !rebootVerified && state.ExitCode != 0 && (state.Phase is "installer_failed" or "installer_returned");
        bool failureAcknowledged = failure && File.Exists(Path.Combine(staging, "result-acked.v1"));
        if (state.ExitCode is null) return "handoff_pending_reconciliation";
        if (failure)
        {
            if (failureAcknowledged)
            {
                var failedBody = ReadBounded(Path.Combine(staging, "result.v1.json"), 4096, checkFile);
                var failedAck = System.Text.Encoding.UTF8.GetString(ReadBounded(Path.Combine(staging, "result-acked.v1"), 128, checkFile));
                using var failedDoc = JsonDocument.Parse(failedBody); UpdateMetadata.NoDuplicates(failedDoc.RootElement);
                var failed = failedDoc.Deserialize<MachineResult>(Json) ?? throw new InvalidDataException("Échec absent");
                if (failedAck != Convert.ToHexString(SHA256.HashData(failedBody)) || failed.DeploymentId != order.DeploymentId ||
                    failed.Sequence != order.Sequence || failed.Version != order.Version || failed.State != "failed" ||
                    !Guid.TryParseExact(failed.EventId, "D", out var failedId) || failedId == Guid.Empty)
                    throw new InvalidDataException("Accusé d'échec incohérent");
            }
            if (failureAcknowledged && !(recovered ?? (s => RollbackVerification.Verify(staging, s)))(state)) return "rollback_unverified_pending";
            resultState = failureAcknowledged ? "rollback_succeeded" : "failed";
        }
        else
        {
            if ((!rebootVerified && state.ExitCode != 0) || state.Phase is not ("installer_returned" or "health_unverified" or "version_observed" or "healthy"))
                return "handoff_pending_reconciliation";
            if (requireHealthyPhase && state.Phase != "healthy") return "version_observed_health_unverified";
            var health = installed(order);
            if (health == InstallationHealth.VersionUnconfirmed) return "installed_version_unconfirmed";
            if (health != InstallationHealth.Verified) return "version_observed_health_unverified";
            resultState = "installed"; // Installation checks passed; no VPN connection or traffic is implied.
        }
        string resultPath = Path.Combine(staging, failureAcknowledged ? "result-rollback.v1.json" : "result.v1.json"),
            ackPath = Path.Combine(staging, failureAcknowledged ? "result-rollback-acked.v1" : "result-acked.v1");
        if (!File.Exists(resultPath))
        {
            var item = new MachineResult(order.DeploymentId, order.Sequence, Guid.NewGuid().ToString("D"), resultState, order.Version);
            using var output = new FileStream(resultPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            JsonSerializer.Serialize(output, item, Json); output.Flush(true);
        }
        byte[] body = ReadBounded(resultPath, 4096, checkFile);
        using var doc = JsonDocument.Parse(body); UpdateMetadata.NoDuplicates(doc.RootElement);
        var result = doc.Deserialize<MachineResult>(Json) ?? throw new InvalidDataException("Résultat absent");
        if (result.DeploymentId != order.DeploymentId || result.Sequence != order.Sequence || result.State != resultState || result.Version != order.Version ||
            !Guid.TryParseExact(result.EventId, "D", out var eventId) || eventId == Guid.Empty) throw new InvalidDataException("Résultat incohérent");
        string digest = Convert.ToHexString(SHA256.HashData(body));
        if (File.Exists(ackPath))
        {
            var ack = System.Text.Encoding.UTF8.GetString(ReadBounded(ackPath, 128, checkFile));
            if (ack != digest) throw new InvalidDataException("Accusé incohérent");
            return "result_acknowledged";
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/machine/v1/updates/results"));
        request.Headers.Add("Idempotency-Key", result.EventId);
        request.Content = new ByteArrayContent(body); request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        if (response.StatusCode != HttpStatusCode.OK) return "result_unavailable";
        using (var ack = new FileStream(ackPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { ack.Write(System.Text.Encoding.UTF8.GetBytes(digest)); ack.Flush(true); }
        checkFile(ackPath);
        return "result_acknowledged";
    }
    internal static InstallationHealth InspectHealth(string staging, Deployment order, UpdateProductProfile profile)
    {
        try
        {
            if (!InstalledPackageMatches(staging, order, profile)) return InstallationHealth.VersionUnconfirmed;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            System.Security.SecurityException or CryptographicException or System.ComponentModel.Win32Exception)
        { return InstallationHealth.VersionUnconfirmed; }
        var installed = WindowsInstallerInventory.Installed(profile);
        bool healthy = profile == UpdateProductProfile.Active ? UpdateHealth.ObserveActive(true, installed.ProductCode) : UpdateHealth.Observe(true);
        return healthy ? InstallationHealth.Verified : InstallationHealth.HealthUnverified;
    }
    private static bool InstalledPackageMatches(string staging, Deployment order, UpdateProductProfile profile)
    {
        string path = Path.Combine(staging, "package.msi"); ProtectedDirectory.CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length != order.Package.Size || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(order.Package.Sha256)))
            throw new InvalidDataException("Paquet et résultat différents");
        var expected = WindowsInstallerInventory.Package(path, profile); var installed = WindowsInstallerInventory.Installed(profile);
        return WindowsInstallerInventory.TryMsiVersion(order.Version, out var signed) && expected.Version == signed &&
            installed.Version == expected.Version && string.Equals(installed.ProductCode, expected.ProductCode, StringComparison.OrdinalIgnoreCase) &&
            WindowsInstallerInventory.OwnsServiceExecutables(installed.ProductCode, profile);
    }
    // Move the marker last. A crash leaves it in place and the move can be resumed.
    private static bool TryArchive(string staging, ReplayState replay, string clientId, Uri origin, ECDsa key,
        Action<string> checkDir, Action<string> checkFile)
    {
        string markerPath = Path.Combine(staging, "handoff.v1.json");
        if (!File.Exists(markerPath)) return false;
        using var markerDoc = JsonDocument.Parse(ReadBounded(markerPath, 4096, checkFile)); UpdateMetadata.NoDuplicates(markerDoc.RootElement);
        var marker = markerDoc.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent");
        if (!Guid.TryParseExact(marker.DeploymentId, "D", out var id) || id == Guid.Empty || marker.Sequence != replay.Sequence || marker.DeploymentId != replay.DeploymentId)
            throw new InvalidDataException("Relais et journal différents");
        string history = Path.Combine(Path.GetDirectoryName(staging)!, "History");
        if (!Directory.Exists(history)) return false; // operator must explicitly provision it
        checkDir(history);
        string destination = Path.Combine(history, id.ToString("D"));
        string ackSource = Path.Combine(staging, "result-acked.v1"), ackDest = Path.Combine(destination, "result-acked.v1");
        if (!File.Exists(ackSource) && !File.Exists(ackDest)) return false;
        Directory.CreateDirectory(destination); checkDir(destination);
        string Select(string name)
        {
            string source = Path.Combine(staging, name), target = Path.Combine(destination, name);
            bool a = File.Exists(source), b = File.Exists(target);
            if (a == b) throw new InvalidDataException("Archive incomplète ou ambiguë");
            return a ? source : target;
        }
        var orderBytes = ReadBounded(Select("order.json"), UpdateMetadata.MaxEnvelopeBytes, checkFile);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(orderBytes), Convert.FromHexString(replay.EnvelopeSha256)))
            throw new InvalidDataException("Ordre archivé incohérent");
        var order = UpdateMetadata.VerifyHistorical(orderBytes, key, clientId, replay.Sequence, origin);
        var body = ReadBounded(Select("result.v1.json"), 4096, checkFile);
        var ack = System.Text.Encoding.UTF8.GetString(ReadBounded(Select("result-acked.v1"), 128, checkFile));
        if (ack != Convert.ToHexString(SHA256.HashData(body))) throw new InvalidDataException("Accusé archivé incohérent");
        using var doc = JsonDocument.Parse(body); UpdateMetadata.NoDuplicates(doc.RootElement);
        var result = doc.Deserialize<MachineResult>(Json) ?? throw new InvalidDataException("Résultat absent");
        if (order.DeploymentId != marker.DeploymentId || order.Sequence != marker.Sequence || order.Version != marker.Version ||
            !string.Equals(order.Package.Sha256, marker.Sha256, StringComparison.OrdinalIgnoreCase) ||
            result.DeploymentId != order.DeploymentId || result.Sequence != order.Sequence || result.Version != order.Version ||
            result.State is not ("installed" or "failed" or "rollback_succeeded") || !Guid.TryParseExact(result.EventId, "D", out var eventId) || eventId == Guid.Empty)
            throw new InvalidDataException("Archive et ordre différents");
        bool hasRollback = result.State == "failed";
        if (hasRollback)
        {
            if (!File.Exists(Path.Combine(staging, "result-rollback-acked.v1")) && !File.Exists(Path.Combine(destination, "result-rollback-acked.v1"))) return false;
            var rollbackBody = ReadBounded(Select("result-rollback.v1.json"), 4096, checkFile);
            var rollbackAck = System.Text.Encoding.UTF8.GetString(ReadBounded(Select("result-rollback-acked.v1"), 128, checkFile));
            using var rollbackDoc = JsonDocument.Parse(rollbackBody); UpdateMetadata.NoDuplicates(rollbackDoc.RootElement);
            var rollback = rollbackDoc.Deserialize<MachineResult>(Json) ?? throw new InvalidDataException("Résultat de restauration absent");
            if (rollbackAck != Convert.ToHexString(SHA256.HashData(rollbackBody)) || rollback.DeploymentId != order.DeploymentId ||
                rollback.Sequence != order.Sequence || rollback.Version != order.Version || rollback.State != "rollback_succeeded" ||
                !Guid.TryParseExact(rollback.EventId, "D", out var rollbackId) || rollbackId == Guid.Empty || rollback.EventId == result.EventId)
                throw new InvalidDataException("Résultat de restauration incohérent");
        }
        var names = new List<string> { "order.json", "package.msi", "update-apply.v1.json", "result.v1.json", "result-acked.v1" };
        if (hasRollback) { names.Add("result-rollback.v1.json"); names.Add("result-rollback-acked.v1"); }
        if (File.Exists(Path.Combine(staging, RollbackVerification.FileName)) || File.Exists(Path.Combine(destination, RollbackVerification.FileName)))
            names.Add(RollbackVerification.FileName);
        foreach (string optional in new[] { "handoff-binding.v1.json", "handoff-retry.v1.json", "operator-repair.v1.json", "operator-repair.log", "helper-last-failure.v1.json", RebootEvidence.FileName, RebootControl.RequestFile, RebootControl.AttemptFile, RebootQualification.ConfigFile, RebootQualification.PolicyFile, RebootQualification.AttemptFile })
            if (File.Exists(Path.Combine(staging, optional)) || File.Exists(Path.Combine(destination, optional))) names.Add(optional);
        names.Add("handoff.v1.json");
        foreach (string name in names) _ = Select(name);
        foreach (string name in names)
        {
            string source = Path.Combine(staging, name), target = Path.Combine(destination, name);
            if (!File.Exists(source)) continue;
            checkFile(source); checkDir(destination); File.Move(source, target, false); checkFile(target);
        }
        return true;
    }
    private static byte[] ReadBounded(string path, int limit, Action<string> checkFile)
    {
        checkFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 || file.Length > limit) throw new InvalidDataException("Fichier de résultat invalide");
        var bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }
}
