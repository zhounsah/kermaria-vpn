using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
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
        var previousOwner = Owner(root);
        var scope = ReadEngineObservationScope(root);
        if (scope.Organization != input.OrganizationId) throw new Refusal("invalid_certificate_activation_scope");
        var package = ReadRestartPackage(root, previousOwner);
        using var service = new ServiceController(ServiceName);
        if (service.Status != ServiceControllerStatus.Running) throw new Refusal("service_not_running");

        byte[] previousEngine = Read(EngineConfig(root), 65536, true);
        byte[] previousHost = Read(HostConfig(root), 16384, true);
        byte[] previousMarker = Read(Marker(root), 8192, true);
        if (!Equal(Hash(previousEngine), previousOwner.EngineConfigSha256) ||
            !Equal(Hash(previousHost), previousOwner.HostConfigSha256) ||
            JsonSerializer.Deserialize<Owned>(previousMarker) != previousOwner)
            throw new Refusal("owned_files_changed");

        var next = JsonNode.Parse(previousEngine)!.AsObject();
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
        byte[] nextEngine = JsonSerializer.SerializeToUtf8Bytes(next);
        var host = JsonNode.Parse(previousHost)!.AsObject();
        host["engineConfigSha256"] = Hash(nextEngine);
        byte[] nextHost = JsonSerializer.SerializeToUtf8Bytes(host);
        string operation = Guid.NewGuid().ToString("N");
        var nextOwner = previousOwner with { OperationId = operation, EngineConfigSha256 = Hash(nextEngine), HostConfigSha256 = Hash(nextHost) };
        PackageFile[] files =
        [
            new(EngineConfig(root), previousEngine, nextEngine),
            new(HostConfig(root), previousHost, nextHost),
            new(Marker(root), previousMarker, JsonSerializer.SerializeToUtf8Bytes(nextOwner))
        ];

        string directory = Path.Combine(Dir(root), "transition-" + operation);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        string candidate = Path.Combine(directory, "engine.candidate.json");
        Write(candidate, nextEngine);
        await CheckTransitionCandidate(package, candidate, root, null);
        foreach (var file in files)
            Write(Path.Combine(directory, Path.GetFileNameWithoutExtension(file.Path) + ".previous.json"), file.Previous);

        RequireEngineRestartAvailable(root, store);
        service.Refresh();
        if (service.Status != ServiceControllerStatus.Running || Owner(root) != previousOwner || ReadRestartPackage(root, previousOwner) != package)
            throw new Refusal("certificate_activation_scope_changed");
        var baseline = await ObserveRestartPolicy(scope, stop);
        string? loaded = await CommercialSessionsApi.ReadBoundServerCertificate(scope.Organization, scope.Port, scope.ReadTokenFile, stop);
        if (baseline is null || !Equal(currentHash, loaded ?? ""))
            throw new Refusal("certificate_activation_requires_observed_engine");

        stop.ThrowIfCancellationRequested();
        Audit(root, operation, "certificate-activation-prepared", administrator, reason);
        WriteAuditRecord(Path.Combine(directory, "pending.json"), new
        {
            schema = "kermaria-server-certificate-activation-v1", operation, administrator, reason, scope.Organization, serverName,
            previousCertificateSha256 = currentHash, nextCertificateSha256 = selected.Sha256,
            policyRevision = baseline.Value.Revision, policySha256 = baseline.Value.Sha256,
            files = files.Select(file => new { name = Path.GetFileName(file.Path), oldSha256 = Hash(file.Previous), newSha256 = Hash(file.Next) }),
            replayJournalsMustNotBeRestored = true
        });

        bool candidateStartRequested = false, verified = false;
        try
        {
            service.Stop(stopDependentServices: false);
            await Wait(service, ServiceControllerStatus.Stopped);
            RequireEngineRestartAvailable(root, store, directory);
            if (Owner(root) != previousOwner || ReadRestartPackage(root, previousOwner) != package)
                throw new Refusal("certificate_activation_scope_changed");
            foreach (var file in files) ReplaceExact(file.Path, file.Previous, file.Next);
            if (Owner(root) != nextOwner) throw new Refusal("owned_files_changed");

            WriteAuditRecord(Path.Combine(directory, "start-attempted.json"), new { at = DateTimeOffset.UtcNow });
            candidateStartRequested = true;
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
            if (!await WaitForObservedEngine(scope, baseline, selected.Sha256) ||
                Owner(root) != nextOwner || ReadRestartPackage(root, nextOwner) != package)
                throw new Refusal("certificate_activation_not_observed");
            verified = true;
            Audit(root, operation, "certificate-activated", administrator, reason);
            WriteAuditRecord(Path.Combine(directory, "resolved.json"), new { phase = "certificate-activated", at = DateTimeOffset.UtcNow });
            return Results.Json(new { ok = true, status = "applied", operationId = operation, certificateSha256 = selected.Sha256 });
        }
        catch (Exception failure) when (Known(failure))
        {
            string diagnostic = failure is Refusal ? failure.Message : "certificate_activation_failed";
            if (!verified)
            {
                try
                {
                    await RestoreCertificateConfiguration(root, store, directory, service, previousOwner, nextOwner,
                        package, files, candidateStartRequested, scope, baseline.Value, currentHash);
                    Audit(root, operation, "certificate-restored", administrator, reason);
                    WriteAuditRecord(Path.Combine(directory, "resolved.json"), new { phase = "certificate-restored", diagnostic, at = DateTimeOffset.UtcNow });
                    return Results.Conflict(new { ok = false, status = "restored", operationId = operation, reason = diagnostic });
                }
                catch (Exception restoreFailure) when (Known(restoreFailure)) { }
            }
            try { Audit(root, operation, "certificate-activation-manual-review", administrator, reason); }
            catch (Exception auditFailure) when (Known(auditFailure)) { }
            return Results.Conflict(new { ok = false, status = "manual_review", operationId = operation, reason = diagnostic });
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task RestoreCertificateConfiguration(string root, ConfigurationStore store, string directory,
        ServiceController service, Owned previousOwner, Owned nextOwner, Payload package, PackageFile[] files,
        bool candidateStartRequested, EngineObservationScope scope, (string Revision, string Sha256) baseline, string previousCertificate)
    {
        RequireEngineRestartAvailable(root, store, directory);
        if (VerifyPayload() != package) throw new Refusal("certificate_activation_scope_changed");
        AssertService(previousOwner.Command);
        service.Refresh();
        if (candidateStartRequested && service.Status == ServiceControllerStatus.Running)
        {
            if (Owner(root) != nextOwner) throw new Refusal("owned_files_changed");
            service.Stop(stopDependentServices: false);
            await Wait(service, ServiceControllerStatus.Stopped);
        }
        else if (service.Status == ServiceControllerStatus.StopPending)
            await Wait(service, ServiceControllerStatus.Stopped);

        service.Refresh();
        // Restore configuration only. The previous configuration points to the
        // same signed-policy inputs and live replay journals as the candidate.
        if (service.Status == ServiceControllerStatus.Stopped)
        {
            foreach (var file in files.Reverse())
            {
                byte[] current = Read(file.Path, 65536, true);
                if (current.AsSpan().SequenceEqual(file.Previous)) continue;
                if (!current.AsSpan().SequenceEqual(file.Next)) throw new Refusal("live_configuration_changed");
                ReplaceExact(file.Path, file.Next, file.Previous);
            }
            if (Owner(root) != previousOwner) throw new Refusal("owned_files_changed");
            await CheckTransitionCandidate(package, EngineConfig(root), root, null);
            service.Start();
            await Wait(service, ServiceControllerStatus.Running);
        }
        else if (service.Status != ServiceControllerStatus.Running || candidateStartRequested)
            throw new Refusal("previous_service_state_unverifiable");

        if (Owner(root) != previousOwner || !await WaitForObservedEngine(scope, baseline, previousCertificate))
            throw new Refusal("previous_certificate_not_observed");
    }
}
