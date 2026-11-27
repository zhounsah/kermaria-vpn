using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record CertificateActivationInput(string OrganizationId, string ExpectedCurrentSha256,
        string CertificateSha256, string ServerName, bool AcceptSessionInterruption);

    private static void MapEngineCertificateActivation(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        app.MapPost("/api/v1/engine-setup/server-certificates/activate", async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { ok = false, status = "refused", reason = "operation_in_progress" });
            try
            {
                var input = await TransitionBody<CertificateActivationInput>(context);
                string? serverName = CommercialCertificateSelectionApi.CanonicalServerDnsName(input.ServerName);
                if (serverName is null || !ProductConfiguration.Id(input.OrganizationId) ||
                    !CommercialCheckpointClient.Digest(input.ExpectedCurrentSha256) ||
                    !CommercialCheckpointClient.Digest(input.CertificateSha256) ||
                    Equal(input.ExpectedCurrentSha256, input.CertificateSha256) || !input.AcceptSessionInterruption)
                    return Results.BadRequest(new { ok = false, status = "refused", reason = "invalid_certificate_activation" });
                string administrator = actor();
                _ = SessionBinding(context, administrator);
                string reason = CommercialAuditReason.Read(context);
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                return await ActivateEngineCertificate(root, store, input, serverName, administrator, reason, context.RequestAborted);
            }
            catch (Exception failure) when (Known(failure))
            {
                return Results.Conflict(new { ok = false, status = "refused",
                    reason = failure is Refusal ? failure.Message : "certificate_activation_precheck_failed" });
            }
            finally { Gate.Release(); }
        });
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IResult> ActivateEngineCertificate(string root, ConfigurationStore store, CertificateActivationInput input,
        string serverName, string administrator, string reason, CancellationToken stop)
    {
        RequireEngineRestartAvailable(root, store);
        var previous = ReadOwnedEngineConfiguration(root);
        var scope = ReadEngineObservationScope(root);
        if (scope.Organization != input.OrganizationId) throw new Refusal("invalid_certificate_activation_scope");
        var package = ReadRestartPackage(root, previous.Ownership);
        var next = JsonNode.Parse(previous.Engine)!.AsObject();
        string currentHash = next["server_certificate_sha256"]!.GetValue<string>();
        byte[] currentCertificate = Read(next["server_certificate_der"]!.GetValue<string>(), 65536, false);
        if (!Equal(currentHash, input.ExpectedCurrentSha256) || !Equal(Hash(currentCertificate), currentHash))
            throw new Refusal("server_certificate_changed");
        using (var certificate = X509CertificateLoader.LoadCertificate(currentCertificate))
            if (!certificate.MatchesHostname(serverName, allowWildcards: true, allowCommonName: false))
                throw new Refusal("current_certificate_name_mismatch");

        CommercialCertificateSelectionApi.SelectedCertificate selected;
        try { selected = CommercialCertificateSelectionApi.PrepareCertificateActivation(root, input.CertificateSha256, serverName, administrator, reason); }
        catch (InvalidDataException) { throw new Refusal("certificate_unsuitable_for_activation"); }
        next["server_certificate_der"] = selected.CertificatePath;
        next["server_certificate_sha256"] = selected.Sha256;
        var change = new ObservedEngineConfigurationChange("certificate-activation", Guid.NewGuid().ToString("N"),
            previous, package, scope, scope, JsonSerializer.SerializeToUtf8Bytes(next), currentHash, selected.Sha256,
            new { serverName, previousCertificateSha256 = currentHash, nextCertificateSha256 = selected.Sha256 });
        var outcome = await ApplyObservedEngineConfiguration(root, store, change, administrator, reason, stop);
        return outcome.Status == "applied"
            ? Results.Json(new { ok = true, status = outcome.Status, operationId = change.Operation, certificateSha256 = selected.Sha256 })
            : Results.Conflict(new { ok = false, status = outcome.Status, operationId = change.Operation, reason = outcome.Reason });
    }
}
