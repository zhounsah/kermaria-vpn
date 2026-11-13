
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

/// <summary>
/// Explicit opt-in standalone LAB_ONLY entrypoint for a preinstalled, pinned TAP
/// interface. No driver or service installation; no secret in the manifest.
/// </summary>
internal static class TapWindows6LabStart
{
    private sealed record Manifest(string Schema, Guid GuestUuid, string Organization,
        Guid InterfaceId, string PnpInstanceId, string MacHex, ulong Revision);

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 4
    };

    private static Manifest Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length is < 40 or > 4096)
            throw new InvalidDataException("TAP lab manifest length invalid.");
        var doc = JsonSerializer.Deserialize<Manifest>(data, Json) ??
            throw new InvalidDataException("TAP manifest missing.");
        if (doc.Schema != "kermaria-tap-lab-v1" || doc.GuestUuid == Guid.Empty ||
            doc.Revision == 0 || string.IsNullOrWhiteSpace(doc.Organization) ||
            doc.Organization.Length > 64 || !doc.Organization.All(c =>
                char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new InvalidDataException("TAP lab scope invalid.");
        new TapWindows6Binding(doc.InterfaceId, doc.PnpInstanceId, doc.MacHex).Validate();
        return doc;
    }

    internal static bool ValidManifestBytes(ReadOnlySpan<byte> data)
    {
        try { _ = Parse(data); return true; }
        catch (Exception e) when (e is InvalidDataException or JsonException or ArgumentException)
        { return false; }
    }

    internal static async Task RunAsync(string manifestFile, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (string.IsNullOrWhiteSpace(manifestFile) || !Path.IsPathFullyQualified(manifestFile) ||
            manifestFile.StartsWith(@"\\", StringComparison.Ordinal) ||
            manifestFile.Contains("..", StringComparison.Ordinal))
            throw new InvalidDataException("Local absolute TAP manifest path required.");
        var file = new FileInfo(Path.GetFullPath(manifestFile));
        var parent = file.Directory ?? throw new InvalidDataException("Manifest directory absent.");
        PilotProfilesLab.CheckDirectory(parent);
        if (!file.Exists || file.Length is < 40 or > 4096 ||
            (file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("TAP manifest file not suitable.");
        PilotProfilesLab.CheckAcl(file.GetAccessControl());
        byte[] bytes = await File.ReadAllBytesAsync(file.FullName, token);
        byte[] digest = SHA256.HashData(bytes);
        var doc = Parse(bytes);
        L3ServiceLab.ValidateCurrentGuest(doc.GuestUuid);
        var settings = LabServiceSettings.Read(Environment.GetEnvironmentVariable) ??
            throw new InvalidDataException("LAB_ONLY service profile not configured.");
        if (settings.Profile.Organization != doc.Organization)
            throw new InvalidDataException("TAP lab organization mismatch.");

        bool IsPolicyUnchanged()
        {
            try
            {
                var current = new FileInfo(file.FullName);
                PilotProfilesLab.CheckDirectory(current.Directory!);
                PilotProfilesLab.CheckAcl(current.GetAccessControl());
                if (!current.Exists || current.Length != bytes.Length ||
                    (current.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                return CryptographicOperations.FixedTimeEquals(
                    SHA256.HashData(File.ReadAllBytes(current.FullName)), digest);
            }
            catch { return false; }
        }

        using var bounded = CancellationTokenSource.CreateLinkedTokenSource(token);
        bounded.CancelAfter(TimeSpan.FromMinutes(3));
        await TapWindows6QuicBridgeLab.RunAsync(settings,
            new TapWindows6Binding(doc.InterfaceId, doc.PnpInstanceId, doc.MacHex),
            doc.Revision, IsPolicyUnchanged, bounded.Token);
    }
}
