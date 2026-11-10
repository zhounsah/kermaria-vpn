using System.Diagnostics;
using System.ComponentModel;
using System.Text;
using System.Text.Json;

namespace Kermaria.NativeGateway.Transport;

public enum RrasRoleOperation { InitializeVpnRole, ConfigureIpsecPolicy, ReplaceStaticPool }
public enum RrasIpsecPolicy { Aes256Sha256Group14NoPfs }
public sealed record RrasRoleApplyRequest(RrasRoleConfiguration Configuration, string ExpectedMachineName,
    Guid ExpectedSmbiosId, RrasRoleOperation Operation, RrasIpsecPolicy IpsecPolicy,
    ushort Ikev2Ports, ushort L2tpPorts, string AuditOperationId, string RollbackPlanReference)
{
    public IReadOnlyList<HubAddressRange>? AuthorizedPreviousPool { get; init; }
    public bool AllowLastRangeRemoval { get; init; }
}

/// <summary>Parent verifies explicit authorization, target, exclusive maintenance and rollback before execution.</summary>
public interface IRrasRoleAuthorization { void Check(RrasRoleApplyRequest request); }
public sealed record RrasRoleApplyResult(int? ExitCode, bool TimedOutOrCancelled, bool MayHavePartialEffects, string BoundedOutput);

public sealed partial class RoleConfigurer
{
    public void ValidateApplyRequest(RrasRoleApplyRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var plan = Plan(request.Configuration);
        if (string.IsNullOrWhiteSpace(request.ExpectedMachineName) || request.ExpectedMachineName.Length > 15 ||
            request.ExpectedMachineName.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-') || request.ExpectedSmbiosId == Guid.Empty ||
            !Enum.IsDefined(request.Operation) || !Enum.IsDefined(request.IpsecPolicy) ||
            request.Ikev2Ports > 1024 || request.L2tpPorts > 1024 ||
            string.IsNullOrWhiteSpace(request.AuditOperationId) || request.AuditOperationId.Length > 128 || request.AuditOperationId.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(request.RollbackPlanReference) || request.RollbackPlanReference.Length > 512 || request.RollbackPlanReference.Any(char.IsControl))
            throw new ArgumentException("Cible, opération, audit et retour arrière explicites requis.");
        if (plan.Protocols.Contains(RrasTransportProtocol.Ikev2) != (request.Ikev2Ports > 0) ||
            plan.Protocols.Contains(RrasTransportProtocol.L2tpIpsec) != (request.L2tpPorts > 0))
            throw new ArgumentException("Comptages de ports incompatibles avec les protocoles autorisés.");
        // One desired shared range; existing ranges are mutated only by an explicitly authorized snapshot.
        if (plan.SharedHubAddressRanges.Count != 1) throw new NotSupportedException("Application initiale : une plage partagée de hub requise ; aucune fusion de pools implicite.");
        if (request.Operation == RrasRoleOperation.InitializeVpnRole && plan.Protocols.Count != 2)
            throw new NotSupportedException("Initialisation limitée au rôle IKEv2 + L2TP explicite ; ne pas prétendre désactiver les autres listeners.");
        if (request.Operation == RrasRoleOperation.ReplaceStaticPool)
        {
            if (request.AuthorizedPreviousPool is null || request.AuthorizedPreviousPool.Count > 16) throw new ArgumentException("Ancien pool exact autorisé requis (0 à 16 plages).");
            if (request.AuthorizedPreviousPool.Count != 0) _ = Plan(request.Configuration with { SharedHubAddressRanges = request.AuthorizedPreviousPool });
        }
        else if (request.AuthorizedPreviousPool is not null || request.AllowLastRangeRemoval) throw new ArgumentException("Autorisation de mutation de pool hors opération dédiée.");
    }

    /// <summary>Executes only the embedded fixed script. No caller-supplied script, cmdlet, path or command text.</summary>
    public async Task<RrasRoleApplyResult> ApplyAsync(RrasRoleApplyRequest request, IRrasRoleAuthorization authorization,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        ValidateApplyRequest(request);
        var frozenPlan = Plan(request.Configuration);
        request = request with
        {
            Configuration = new(frozenPlan.HubId, frozenPlan.Protocols, frozenPlan.SharedHubAddressRanges),
            AuthorizedPreviousPool = request.AuthorizedPreviousPool is null ? null : request.AuthorizedPreviousPool.Count == 0 ? Array.Empty<HubAddressRange>() :
                Plan(request.Configuration with { SharedHubAddressRanges = request.AuthorizedPreviousPool }).SharedHubAddressRanges
        };
        if (timeout < TimeSpan.FromSeconds(1) || timeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(timeout));
        cancellationToken.ThrowIfCancellationRequested();
        authorization.Check(request);
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) throw new PlatformNotSupportedException("Windows x64 requis.");
        // Freeze all user-supplied values before authorization and handoff; no script interpolation of raw data.
        var plan = Plan(request.Configuration);
        var payload = new
        {
            ExpectedMachineName = request.ExpectedMachineName, ExpectedSmbiosId = request.ExpectedSmbiosId,
            Operation = request.Operation.ToString(), IpsecPolicy = request.IpsecPolicy.ToString(),
            Protocols = plan.Protocols.Select(p => p.ToString()).ToArray(),
            First = plan.SharedHubAddressRanges[0].First.ToString(), Last = plan.SharedHubAddressRanges[0].Last.ToString(),
            AuthorizedPreviousPool = request.AuthorizedPreviousPool?.Select(p => new { First = p.First.ToString(), Last = p.Last.ToString() }).ToArray(),
            request.AllowLastRangeRemoval,
            request.Ikev2Ports, request.L2tpPorts, request.AuditOperationId, request.RollbackPlanReference, plan.HubId
        };
        string requestBase64 = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(payload));
        using var stream = typeof(RoleConfigurer).Assembly.GetManifestResourceStream("Kermaria.NativeGateway.Transport.Apply-RrasRole.ps1")
            ?? throw new InvalidOperationException("Script intégré absent.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        string fixedScript = await reader.ReadToEndAsync(cancellationToken);
        // Base64 contains no quote or metacharacter. The code portion is an assembly resource, not caller input.
        string command = "& {\n" + fixedScript + "\n} -RequestBase64 '" + requestBase64 + "'";
        var info = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        info.Environment["PSModulePath"] = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "Modules");
        if (command.Length > 65536) throw new NotSupportedException("Requête intégrée trop longue pour le lanceur borné.");
        // Short fixed bootstrap; embedded assembly code is sent by our private pipe, avoiding Win32 argv length limits.
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("& ([scriptblock]::Create([Console]::In.ReadToEnd()))"));
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded }) info.ArgumentList.Add(arg);
        using var child = new Process { StartInfo = info };
        authorization.Check(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (!child.Start()) throw new InvalidOperationException("Démarrage PowerShell impossible.");
        using var outputStop = new CancellationTokenSource();
        var stdout = ReadBoundedAsync(child.StandardOutput, outputStop.Token);
        var stderr = ReadBoundedAsync(child.StandardError, outputStop.Token);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        bool cancelled = false;
        try
        {
            await child.StandardInput.WriteAsync(command.AsMemory(), limit.Token);
            child.StandardInput.Close();
            await child.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException)
        {
            cancelled = true;
            try
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (Exception e) when (e is InvalidOperationException or Win32Exception or TimeoutException)
            {
                outputStop.Cancel();
                return new(null, true, true, "Arrêt du processus non confirmé ; état système à contrôler.");
            }
        }
        try { await Task.WhenAll(stdout, stderr).WaitAsync(TimeSpan.FromSeconds(5)); }
        catch (TimeoutException)
        {
            outputStop.Cancel();
            return new(child.ExitCode, cancelled, true, "Collecte de sortie incomplète ; état système à contrôler.");
        }
        string output = (await stdout) + (await stderr);
        int exit = child.ExitCode;
        // A zero exit is completion of fixed commands, never transport/admission validation.
        return new(exit, cancelled, cancelled || exit != 0, output);
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var text = new StringBuilder();
        char[] buffer = new char[1024];
        int count;
        try
        {
            while ((count = await reader.ReadAsync(buffer.AsMemory(), cancellationToken)) != 0)
                if (text.Length < 8192) text.Append(buffer, 0, Math.Min(count, 8192 - text.Length));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        return text.ToString();
    }
}
