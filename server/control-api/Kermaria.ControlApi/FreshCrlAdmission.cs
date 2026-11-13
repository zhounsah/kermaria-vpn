using System.Security.Cryptography.X509Certificates;

// Fail closed: every admission performs a new network verification, never a cached success.
internal sealed class FreshCrlAdmission
{
    private readonly string issuerPin, stateDirectory, statePath;
    private readonly Uri url;
    private readonly byte[] issuerDer;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly Func<X509Certificate2, byte[], string, Uri, string, CancellationToken, Task> verify;

    internal FreshCrlAdmission(MachineEndpointSettings settings, byte[] issuerDer,
        Action<string> checkDirectory, Action<string> checkFile,
        Func<X509Certificate2, byte[], string, Uri, string, CancellationToken, Task> verify)
    {
        if (settings.FreshCrlUrl is null || settings.FreshCrlStateDirectory is null || !Path.IsPathFullyQualified(settings.FreshCrlStateDirectory))
            throw new InvalidDataException("Configuration CRL fraîche absente.");
        url = new Uri(settings.FreshCrlUrl, UriKind.Absolute);
        stateDirectory = Path.GetFullPath(settings.FreshCrlStateDirectory);
        statePath = Path.Combine(stateDirectory, "update-client-crl.v1.json");
        issuerPin = settings.RootCertificateSha256;
        this.issuerDer = issuerDer.ToArray(); this.checkDirectory = checkDirectory; this.checkFile = checkFile; this.verify = verify;
    }

    internal async Task VerifyAsync(X509Certificate2 certificate, CancellationToken token)
    {
        checkDirectory(stateDirectory);
        if (File.Exists(statePath)) checkFile(statePath);
        if (File.Exists(statePath + ".lock")) checkFile(statePath + ".lock");
        await verify(certificate, issuerDer, issuerPin, url, statePath, token);
        checkDirectory(stateDirectory);
        checkFile(statePath);
        checkFile(statePath + ".lock");
    }
}

internal static class FreshCrlConsumer
{
    internal static Task VerifyAsync(X509Certificate2 leaf, byte[] issuerDer, string pin, Uri url, string statePath, CancellationToken token) =>
        Kermaria.Crl.FreshCrlVerifier.VerifyLeafAsync(leaf, issuerDer, pin, url.AbsoluteUri, statePath, TimeSpan.FromSeconds(10), token);

    internal static Task VerifyEnrollmentAsync(string scope, X509Certificate2 certificate,
        Func<X509Certificate2, CancellationToken, Task>? verify, CancellationToken token)
    {
        if (scope is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE")) throw new InvalidDataException("Portée CRL invalide.");
        if (verify is not null) return verify(certificate, token);
        if (scope == "LAB_ONLY") return Task.CompletedTask;
        throw new InvalidDataException("Contrôle CRL fraîche indisponible.");
    }
}
