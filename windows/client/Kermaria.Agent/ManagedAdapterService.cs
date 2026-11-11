using System.Net.WebSockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal static class ManagedAdapterService
{
    private sealed record Settings(string Schema, MachineScope Scope, string Endpoint,
        string ServerCertificateSha256, string ClientCertificateSha256);

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    private static string DirectoryPath => Path.Combine(L3ActiveProfiles.DirectoryPath, "ManagedAdapters");
    private static string SettingsPath => Path.Combine(DirectoryPath, "managed-channel.json");

    internal static void Initialize()
    {
        var settings = Load();
        using var journal = new ManagedMachineJournal(DirectoryPath, settings.Scope, CheckDirectory, CheckFile, initialize: true);
    }

    internal static async Task RunIfConfiguredAsync(Action<string> audit, CancellationToken stop)
    {
        if (!File.Exists(SettingsPath))
            return;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var settings = Load();
                using var journal = new ManagedMachineJournal(DirectoryPath, settings.Scope, CheckDirectory, CheckFile);
                using var certificate = LabServiceCertificates.Find(StoreName.My, Hash(settings.ClientCertificateSha256),
                    requirePrivateKey: true);
                var worker = new ManagedChannelWorker(journal, new UnavailableExecutor(), TimeProvider.System);
                var client = new ManagedChannelClient(worker);
                await client.ConnectAsync(new Uri(settings.Endpoint, UriKind.Absolute), certificate,
                    Hash(settings.ServerCertificateSha256), stop);
                audit("channel_closed");
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                WebSocketException or HttpRequestException or CryptographicException or JsonException or ArgumentException or
                FormatException or System.Security.SecurityException or InvalidOperationException)
            {
                audit("channel_unavailable");
            }
            try { await Task.Delay(TimeSpan.FromSeconds(10), stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
        }
    }

    private static Settings Load()
    {
        CheckDirectory(DirectoryPath);
        CheckFile(SettingsPath);
        using var input = new FileStream(SettingsPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8192)
            throw new InvalidDataException("Configuration du canal machine invalide.");
        var settings = JsonSerializer.Deserialize<Settings>(input, Json)
            ?? throw new InvalidDataException("Configuration du canal machine absente.");
        if (settings.Schema != "kermaria-managed-adapters-v1" ||
            !L3ActiveProfiles.ValidId(settings.Scope.OrganizationId) || !L3ActiveProfiles.ValidId(settings.Scope.MachineId) ||
            settings.Scope.EnrollmentId == Guid.Empty)
            throw new InvalidDataException("Périmètre de gestion machine invalide.");
        _ = Hash(settings.ServerCertificateSha256);
        _ = Hash(settings.ClientCertificateSha256);
        return settings;
    }

    private static byte[] Hash(string value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit)
            ? Convert.FromHexString(value) : throw new InvalidDataException("Empreinte SHA-256 machine invalide.");

    private static void CheckDirectory(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Stockage machine local fixe requis.");
        var directory = new DirectoryInfo(path);
        PilotProfilesLab.CheckDirectory(directory);
        for (var parent = directory; parent is not null; parent = parent.Parent)
            L3ServiceLab.RequireDacl(parent.GetAccessControl());
    }

    private static void CheckFile(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Fichier de gestion machine absent ou redirigé.");
        var acl = file.GetAccessControl();
        L3ServiceLab.RequireDacl(acl);
        PilotProfilesLab.CheckAcl(acl);
    }

    private sealed class UnavailableExecutor : IManagedOperationExecutor
    {
        public Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop) =>
            Task.FromResult(entry.Result with { Status = OperationStatus.Failed,
                ReportedAt = DateTimeOffset.UtcNow, ErrorCode = "native_provider_unavailable" });

        public Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop) =>
            Task.FromResult<OperationResult?>(null);
    }
}
