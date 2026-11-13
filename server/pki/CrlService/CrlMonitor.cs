using System.Diagnostics;
using System.Text.Json;
using Kermaria.Crl;

public sealed record RenewalSettings(bool Enabled, string Executable, string StatePath, int PollSeconds);

public sealed class CrlMonitor(CrlSettings settings, PublicationCheckpoint checkpoint, RenewalSettings renewal, ILogger<CrlMonitor> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(renewal.PollSeconds));
        do
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                var crl = CrlValidator.Read(settings, now);
                checkpoint.Accept(crl.Bytes, settings.IssuerSha256);
                if (crl.NextUpdate - now <= TimeSpan.FromHours(settings.RenewWarningHours))
                {
                    logger.LogWarning("CRL proche de l'expiration : {NextUpdate}; renouvellement externe requis", crl.NextUpdate);
                    if (renewal.Enabled) await Renew(stoppingToken);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or System.Formats.Asn1.AsnContentException or JsonException or ArgumentException or InvalidOperationException)
            {
                logger.LogError("CRL indisponible ou invalide : {ErrorType}", ex.GetType().Name);
                if (renewal.Enabled) await Renew(stoppingToken);
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task Renew(CancellationToken token)
    {
        try
        {
            using (var stream = new FileStream(renewal.StatePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (stream.Length is <= 0 or > 16777216) throw new InvalidOperationException("Registre de renouvellement invalide.");
                using var document = JsonDocument.Parse(stream);
                var root = document.RootElement;
                string? profile = root.GetProperty("Profile").GetString();
                string? pin = root.GetProperty("IssuerSha256").GetString();
                string? crlPath = root.GetProperty("CrlPath").GetString();
                if (profile != "PREPRODUCTION_CANDIDATE" || !string.Equals(pin, settings.IssuerSha256, StringComparison.OrdinalIgnoreCase) || crlPath is null || !Path.IsPathFullyQualified(crlPath) || !string.Equals(Path.GetFullPath(crlPath), Path.GetFullPath(settings.CrlPath), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Registre incompatible avec la CA ou la publication configurée.");
            }
            var start = new ProcessStartInfo(renewal.Executable) { UseShellExecute = false, CreateNoWindow = true };
            start.ArgumentList.Add("renew");
            start.ArgumentList.Add("--state"); start.ArgumentList.Add(renewal.StatePath);
            start.ArgumentList.Add("--operation-id"); start.ArgumentList.Add(Guid.NewGuid().ToString("D"));
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Démarrage du renouvellement impossible.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { try { process.Kill(); } catch (InvalidOperationException) { } throw; }
            if (process.ExitCode != 0) logger.LogError("Échec du renouvellement CRL, code {ExitCode}", process.ExitCode);
            else logger.LogInformation("Renouvellement CRL terminé ; validation à la prochaine lecture.");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or OperationCanceledException or JsonException or KeyNotFoundException or ArgumentException)
        {
            logger.LogError("Renouvellement CRL impossible : {ErrorType}", ex.GetType().Name);
        }
    }
}
