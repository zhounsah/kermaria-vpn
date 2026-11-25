using System;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Kermaria.Server.Admin;

internal sealed record EngineAdmissionMaintenanceStatus(string Organization, ulong Revision, string Admission, ulong ActiveSessions, ulong PendingSessions, string Scope);

internal sealed partial class ConfigurationHaClient
{
    private const string MaintenanceRoute = "/api/v1/engine-setup/admission-maintenance";
    private EngineAdmissionMaintenanceStatus? maintenanceObservation;

    private void RequireMaintenanceSession()
    {
        if (!authenticated || !engineAdmissionMaintenanceEnabled || haAdministrationMode is not ("configuration-history" or "windows-engine"))
            throw new InvalidOperationException("engine_admission_maintenance_session_required");
    }

    internal async Task<EngineAdmissionMaintenanceStatus> ReadEngineAdmissionMaintenanceAsync(CancellationToken ct)
    {
        RequireMaintenanceSession();
        maintenanceObservation = null;
        using var doc = await Send(HttpMethod.Get, MaintenanceRoute, null, ct);
        try { return maintenanceObservation = ParseMaintenance(doc.RootElement); }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_engine_admission_maintenance_status"); }
    }

    internal async Task<EngineAdmissionMaintenanceStatus> ExecuteEngineAdmissionMaintenanceAsync(EngineAdmissionMaintenanceStatus observed, string reason, CancellationToken ct)
    {
        RequireMaintenanceSession();
        if (maintenanceObservation == null || observed != maintenanceObservation || observed.Revision == ulong.MaxValue)
            throw new InvalidOperationException("engine_admission_maintenance_review_required");
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(c => c <= 0x1f || c is >= '\x7f' and <= '\x9f') || !ValidUnicode(reason))
            throw new ArgumentException("engine_admission_maintenance_audit_reason_required");
        string target = observed.Admission == "open" ? "draining" : "open";
        maintenanceObservation = null;
        using var doc = await Send(HttpMethod.Put, MaintenanceRoute, new { baseRevision = observed.Revision, admission = target, key = Guid.NewGuid().ToString("D"), expectedScope = observed.Scope }, ct, reason);
        try
        {
            var result = ParseMaintenance(doc.RootElement);
            if (result.Organization != observed.Organization || result.Scope != observed.Scope || result.Revision != observed.Revision + 1 || result.Admission != target) throw new FormatException();
            return result;
        }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_engine_admission_maintenance_response"); }
    }

    private static EngineAdmissionMaintenanceStatus ParseMaintenance(JsonElement x)
    {
        if (x.ValueKind != JsonValueKind.Object || x.EnumerateObject().Count() != 8 || Num(x, "version") != 1 || Str(x, "mode") != "COMMERCIAL") throw new FormatException();
        string admission = Str(x, "admission");
        if (admission is not ("open" or "draining")) throw new FormatException();
        return new(Id(x, "organization"), Num(x, "revision"), admission, Num(x, "activeSessions"), Num(x, "pendingSessions"), Sha(x, "scope"));
    }
}
