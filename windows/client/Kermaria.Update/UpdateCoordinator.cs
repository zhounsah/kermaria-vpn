using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Update;

// A single polling transaction. It prepares and checks, but has no installer entry point.
public sealed partial class UpdateCoordinator : IDisposable
{
    private readonly HttpClient http;
    private readonly ReplayJournal journal;
    private readonly string directory, clientId;
    private readonly Uri origin, endpoint;
    private readonly ECDsa metadataKey, packageKey;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly Action<string, FileStream> verifyAuthenticode;
    private readonly SemaphoreSlim gate = new(1, 1);
    private PipelineConfiguration? pipeline;
    private ECDsa? catalogKey;
    internal void RequireCatalog(PipelineConfiguration config, ECDsa key) { pipeline = config; catalogKey = key; }

    public UpdateCoordinator(X509Certificate2 certificate, ReplayJournal journal, string directory, string clientId,
        Uri origin, Uri endpoint, ECDsa metadataKey, ECDsa packageKey, string codeSignerCertificateSha256)
        : this(UpdateTransport.Create(certificate), journal, directory, clientId, origin, endpoint, metadataKey, packageKey,
            ProtectedDirectory.Check, ProtectedDirectory.CheckFile, (path, file) => Authenticode.Verify(path, file, codeSignerCertificateSha256)) { }

    internal UpdateCoordinator(HttpClient http, ReplayJournal journal, string directory, string clientId,
        Uri origin, Uri endpoint, ECDsa metadataKey, ECDsa packageKey, Action<string> checkDirectory,
        Action<string> checkFile, Action<string, FileStream> verifyAuthenticode)
    {
        if (!origin.IsAbsoluteUri || origin.Scheme != Uri.UriSchemeHttps || origin.AbsolutePath != "/" ||
            origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            !endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps || endpoint.UserInfo.Length != 0 ||
            endpoint.Fragment.Length != 0 || endpoint.IdnHost != origin.IdnHost || endpoint.Port != origin.Port)
            throw new InvalidDataException("Origine de consultation invalide");
        this.http = http; this.journal = journal; this.directory = Path.GetFullPath(directory); this.clientId = clientId;
        this.origin = origin; this.endpoint = endpoint; this.metadataKey = metadataKey; this.packageKey = packageKey;
        this.checkDirectory = checkDirectory; this.checkFile = checkFile; this.verifyAuthenticode = verifyAuthenticode;
        journal.RequireBinding(ReplayJournal.Binding(clientId, origin, metadataKey.ExportSubjectPublicKeyInfo()));
    }

    public async Task<PreparedUpdate> PollAsync(CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        await gate.WaitAsync(deadline.Token);
        try { return await PollCoreAsync(deadline.Token); }
        finally { gate.Release(); }
    }

    private async Task<PreparedUpdate> PollCoreAsync(CancellationToken cancellationToken)
    {
        checkDirectory(directory);
        VerifiedCatalog? catalog = null;
        if (pipeline is not null)
        {
            var catalogBytes = await UpdateTransport.GetLimitedAsync(http, new Uri(origin, "/machine/v1/updates/catalog"), UpdateCatalog.MaxBytes, cancellationToken);
            catalog = UpdateCatalog.Verify(catalogBytes, catalogKey!, pipeline.Organization, DateTimeOffset.UtcNow);
            new CatalogJournal(directory, pipeline.Binding(), checkDirectory, checkFile).Reserve(catalog.Revision, catalogBytes);
        }
        var envelope = await UpdateTransport.GetEnvelopeAsync(http, endpoint, cancellationToken);
        var state = journal.Read();
        // Verification admits the current sequence only so Reserve can check its exact digest.
        var floor = state.Sequence == 0 ? 0 : state.Sequence - 1;
        var deployment = UpdateMetadata.Verify(envelope, metadataKey, clientId, floor, DateTimeOffset.UtcNow, origin);
        if (catalog is not null) UpdateCatalog.RequirePackage(catalog, deployment, DateTimeOffset.UtcNow);
        journal.Reserve(deployment.Sequence, deployment.DeploymentId, envelope);
        string path = Path.Combine(directory, ".update-package-" + Guid.NewGuid().ToString("N") + ".msi");
        FileStream? file = null;
        try
        {
            file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 65536,
                FileOptions.Asynchronous | FileOptions.WriteThrough);
            checkFile(path);
            // The machine endpoint serves full 200 responses only. Retry a broken transfer from byte zero;
            // never append untrusted partial bytes or treat a short response as a complete MSI.
            for (var attempt = 0; ; attempt++)
            {
                file.SetLength(0); file.Position = 0;
                _ = UpdateMetadata.Verify(envelope, metadataKey, clientId, floor, DateTimeOffset.UtcNow, origin);
                if (catalog is not null) UpdateCatalog.RequirePackage(catalog, deployment, DateTimeOffset.UtcNow);
                try
                {
                    using var response = await http.GetAsync(new Uri(deployment.Package.Url), HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                    if (response.StatusCode != HttpStatusCode.OK ||
                        (response.Content.Headers.ContentLength is long length && length != deployment.Package.Size))
                        throw new InvalidDataException("Réponse du paquet refusée");
                    await using var source = await response.Content.ReadAsStreamAsync(cancellationToken);
                    byte[] buffer = new byte[65536]; long total = 0; int read;
                    while ((read = await source.ReadAsync(buffer, cancellationToken)) != 0)
                    {
                        total += read;
                        if (total > deployment.Package.Size) throw new InvalidDataException("Paquet trop volumineux");
                        await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    }
                    if (total != deployment.Package.Size) throw new IOException("Transfert du paquet incomplet");
                    break;
                }
                catch (Exception error) when (attempt == 0 && !cancellationToken.IsCancellationRequested &&
                    error is (IOException or HttpRequestException or OperationCanceledException))
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
                }
            }
            file.Flush(true);
            // Windows Installer's Authenticode SIP rejects an MSI while any
            // writable handle to it remains open, even after a durable flush.
            // Reopen read-only and rehash the entire file under that lock.
            file.Dispose(); file = null;
            checkDirectory(directory); checkFile(path);
            // WinVerifyTrust's MSI SIP also rejects FILE_FLAG_OVERLAPPED handles.
            file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.None);
            await PackageDigest.VerifyAsync(file, deployment.Package, packageKey, cancellationToken);
            checkDirectory(directory); checkFile(path);
            verifyAuthenticode(path, file);
            // Expiration or a change of the signed order cannot be ignored after a long download.
            _ = UpdateMetadata.Verify(envelope, metadataKey, clientId, floor, DateTimeOffset.UtcNow, origin);
            if (catalog is not null) UpdateCatalog.RequirePackage(catalog, deployment, DateTimeOffset.UtcNow);
            return new PreparedUpdate(deployment, path, file, envelope);
        }
        catch
        {
            file?.Dispose();
            if (File.Exists(path)) File.Delete(path);
            throw;
        }
    }
    public void Dispose() => http.Dispose();
}

// The locked file is temporary and disposed after inspection. It is never installed here.
public sealed class PreparedUpdate : IDisposable
{
    private readonly string path;
    private readonly FileStream file;
    private readonly byte[] envelope;
    private bool disposed;
    internal PreparedUpdate(Deployment deployment, string path, FileStream file, byte[] envelope) { Deployment = deployment; this.path = path; this.file = file; this.envelope = envelope; }
    public Deployment Deployment { get; }
    // Explicit offline handoff, never called by the polling service. The directory must already be protected.
    public void StageLab(string directory)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVPN_UPDATE_APPLY") != "LAB_ONLY")
            throw new InvalidDataException("Mode LAB_ONLY requis");
        StageLabCore(directory);
    }
    internal void StageLabCore(string directory) => StageCore(directory, UpdateProductProfile.Lab);
    internal void StageCore(string directory, UpdateProductProfile profile)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", profile == UpdateProductProfile.Active ? "ActiveUpdate" : "Update", "ApplyLab");
        if (!string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)), expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Répertoire LAB_ONLY incorrect");
        ProtectedDirectory.Check(directory);
        string package = Path.Combine(directory, "package.msi"), order = Path.Combine(directory, "order.json");
        if (File.Exists(package) || File.Exists(order)) throw new InvalidDataException("Dépôt de transaction déjà occupé");
        using (var output = new FileStream(package, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.WriteThrough))
        { file.Position = 0; file.CopyTo(output); output.Flush(true); }
        ProtectedDirectory.CheckFile(package);
        using (var output = new FileStream(order, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { output.Write(envelope); output.Flush(true); }
        ProtectedDirectory.CheckFile(order);
    }
    public void Dispose()
    {
        if (disposed) return;
        disposed = true; file.Dispose();
        if (File.Exists(path)) File.Delete(path);
    }
}
