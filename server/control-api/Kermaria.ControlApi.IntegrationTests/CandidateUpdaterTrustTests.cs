using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Update;

internal static class CandidateUpdaterTrustTests
{
    private sealed class Inner : HttpMessageHandler
    {
        internal int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++;
            if (request.Headers.ConnectionClose != true || request.Version != HttpVersion.Version11 || request.VersionPolicy != HttpVersionPolicy.RequestVersionExact)
                throw new Exception("Connexion persistante ou version inattendue");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        }
    }
    internal static async Task RunAsync()
    {
        static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-update-trust-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        string pin = Convert.ToHexString(SHA256.HashData(cert.RawData));
        string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        var config = new UpdateServiceConfiguration("kermaria-update-config-v1", "c1", "https://unit.invalid/", "https://unit.invalid/poll", pin, new string('a', 64), spki, spki, 60, "PREPRODUCTION_CANDIDATE");
        string path = Path.Combine(dir, "candidate-trust.json");
        var trustConfig = new CandidateTrustConfig("kermaria-candidate-trust-v1", "PREPRODUCTION_CANDIDATE", pin, "http://fixture.invalid/crl", dir);
        int checks = 0; bool offline = false;
        Task Verify(X509Certificate2 leaf, byte[] issuer, string actualPin, string url, string state, CancellationToken token) {
            checks++;
            Check(ReferenceEquals(leaf, cert) && issuer.AsSpan().SequenceEqual(cert.RawData) && actualPin == pin && url == trustConfig.CrlUrl && Path.GetFileName(state) == "updater-crl.v1.json", "Liaison CRL client incorrecte");
            if (offline) throw new HttpRequestException("offline fixture");
            File.WriteAllText(state, "fixture"); File.WriteAllText(state + ".lock", ""); return Task.CompletedTask;
        }
        try {
            File.WriteAllText(path, JsonSerializer.Serialize(trustConfig, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            var trust = CandidateTrust.Load(dir, config, _ => { }, _ => { }, _ => cert.RawData, Verify)!;
            using (var nativeHandler = UpdateTransport.CreateCandidateHandler(cert, trust)) {
                Check(!nativeHandler.SslOptions.AllowTlsResume && nativeHandler.PooledConnectionLifetime == TimeSpan.Zero && !nativeHandler.AllowAutoRedirect,
                    "Réutilisation TLS ou redirection autorisée");
                Check(!nativeHandler.SslOptions.RemoteCertificateValidationCallback!(new object(), cert, null, SslPolicyErrors.RemoteCertificateNameMismatch),
                    "Callback TLS accepte un nom invalide");
            }
            Check(!trust.VerifyServer(cert, SslPolicyErrors.RemoteCertificateNameMismatch) && checks == 0, "Nom TLS invalide accepté");
            Check(!trust.VerifyServer(cert, SslPolicyErrors.RemoteCertificateChainErrors) && checks == 0, "Chaîne TLS invalide acceptée");
            Check(trust.VerifyServer(cert, SslPolicyErrors.None) && checks == 1, "Serveur fixture refusé");
            var inner = new Inner();
            using var invoker = new HttpMessageInvoker(new UpdateTransport.FreshClientHandler(cert, trust, _ => { }) { InnerHandler = inner });
            using (var ok = await invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://unit.invalid/"), CancellationToken.None))
                Check(ok.StatusCode == HttpStatusCode.NoContent && checks == 2 && inner.Calls == 1, "Contrôle client avant requête absent");
            offline = true;
            Check(!trust.VerifyServer(cert, SslPolicyErrors.None) && checks == 3, "Cache serveur accepté hors ligne");
            try { using var response = await invoker.SendAsync(new HttpRequestMessage(HttpMethod.Get, "https://unit.invalid/"), CancellationToken.None); throw new Exception("Cache client accepté hors ligne"); }
            catch (HttpRequestException) { }
            Check(checks == 4 && inner.Calls == 1, "Requête envoyée après CRL indisponible");
            offline = false;
            File.AppendAllText(path, " ");
            Check(!trust.VerifyServer(cert, SslPolicyErrors.None) && checks == 4, "Configuration modifiée acceptée");
            Check(CandidateTrust.Load(dir, config with { DeploymentScope = null }, _ => { }, _ => { }, _ => throw new Exception("Clé lue en mode historique"), Verify) is null, "Mode historique modifié");
            try { _ = CandidateTrust.Load(dir, config, _ => { }, _ => { }, _ => new byte[] {1}, Verify); throw new Exception("Pin incorrect accepté"); }
            catch (InvalidDataException) { }
            string configPath = Path.Combine(dir, "update-config.json");
            File.WriteAllText(configPath, JsonSerializer.Serialize(config, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            _ = UpdateServiceConfiguration.Load(dir, _ => { }, _ => { });
            await Task.Yield();
            Check(UpdateServiceConfiguration.CurrentCandidate is { } ctx && ctx.Directory == Path.GetFullPath(dir), "Contexte candidat perdu avant helper");
            File.Delete(configPath);
            try { using var http = UpdateTransport.Create(cert); throw new Exception("Helper accepte configuration candidate disparue"); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException) { }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Updater candidat : TLS nom/chaîne, CRL client et serveur, hors ligne et helper vérifiés sur doubles purs.");
    }
}
