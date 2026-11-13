using Microsoft.Extensions.Hosting.WindowsServices;
using Kermaria.Crl;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
var section = builder.Configuration.GetSection("Crl");
string serviceName = section["ServiceName"] ?? "KermariaVpnCrlCandidate";
if (serviceName.Length is < 1 or > 128 || serviceName.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))) throw new InvalidOperationException("Nom SCM invalide.");
builder.Host.UseWindowsService(options => options.ServiceName = serviceName);
string Required(string key) => section[key] is { Length: > 0 } value ? value : throw new InvalidOperationException($"Configuration Crl:{key} absente.");
string route = section["Route"] ?? "/crl";
if (!route.StartsWith('/') || route.Contains('{') || route.Contains('}') || route.Contains('?') || route.Contains('#') || route.Contains('%') || route.Contains('\\') || route.Contains(' ')) throw new InvalidOperationException("Chemin HTTP CRL invalide.");
var settings = new CrlSettings(Required("Path"), Required("IssuerCertificatePath"), Required("IssuerSha256"), section.GetValue("RenewWarningHours", 24));
var checkpoint = new PublicationCheckpoint(Required("CheckpointPath"));
if (!Path.IsPathFullyQualified(checkpoint.Path)) throw new InvalidOperationException("Chemin de checkpoint absolu requis.");
if (string.Equals(Path.GetFullPath(checkpoint.Path), Path.GetFullPath(settings.CrlPath), StringComparison.OrdinalIgnoreCase) || string.Equals(Path.GetFullPath(checkpoint.Path), Path.GetFullPath(settings.IssuerCertificatePath), StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Checkpoint et fichiers publics doivent être distincts.");
if (!Path.IsPathFullyQualified(settings.CrlPath) || !Path.IsPathFullyQualified(settings.IssuerCertificatePath) || settings.RenewWarningHours is < 1 or > 8760)
    throw new InvalidOperationException("Chemins absolus et seuil de renouvellement entre 1 et 8760 heures requis.");
if (Convert.FromHexString(settings.IssuerSha256).Length != 32) throw new InvalidOperationException("Empreinte SHA-256 invalide.");
var renewal = new RenewalSettings(section.GetValue("RenewEnabled", false), section["RenewExecutable"] ?? "", section["RenewStatePath"] ?? "", section.GetValue("PollSeconds", 300));
if (renewal.PollSeconds is < 5 or > 3600) throw new InvalidOperationException("Intervalle du moniteur entre 5 et 3600 secondes requis.");
if (renewal.Enabled && (!Path.IsPathFullyQualified(renewal.Executable) || !Path.IsPathFullyQualified(renewal.StatePath)))
    throw new InvalidOperationException("Chemins absolus de l'outil et du registre requis pour le renouvellement.");
builder.Services.AddSingleton(settings);
builder.Services.AddSingleton(checkpoint);
builder.Services.AddSingleton(renewal);
builder.Services.AddHostedService<CrlMonitor>();
var app = builder.Build();
app.MapGet(route, (HttpContext context, ILogger<Program> logger) =>
{
    context.Response.Headers.CacheControl = "no-store";
    try
    {
        var now = DateTimeOffset.UtcNow;
        var crl = CrlValidator.Read(settings, now);
        checkpoint.Accept(crl.Bytes, settings.IssuerSha256);
        if (crl.NextUpdate - now <= TimeSpan.FromHours(settings.RenewWarningHours))
            logger.LogWarning("CRL proche de l'expiration : {NextUpdate}; renouvellement externe requis", crl.NextUpdate);
        return Results.File(crl.Bytes, "application/pkix-crl");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or System.Formats.Asn1.AsnContentException or System.Text.Json.JsonException or ArgumentException or InvalidOperationException)
    {
        logger.LogError("CRL indisponible ou invalide : {ErrorType}", ex.GetType().Name);
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
});
app.Run();


