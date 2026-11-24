using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record WindowsHaPeer(string ProofUrl, string CertificateSha256, string ZabbixUrl, string TriggerId);
public sealed record WindowsHaSettings(Guid PairId, string Role, string ServiceAddress, int PrefixLength, Guid InterfaceId, WindowsHaPeer? Peer);
public sealed record WindowsHaOwnership(Guid PairId, string State, string Address, int PrefixLength, Guid InterfaceId, Guid Operation);

public static class WindowsHaStorage
{
    public const string SettingsName = "windows-ha.json";
    public const string OwnershipName = "windows-ha-ownership.json";
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    public static WindowsHaSettings? Settings(string root)
    {
        var value = Read<WindowsHaSettings>(root, SettingsName);
        if (value is null) return null;
        Validate(value);
        return value;
    }

    public static void Validate(WindowsHaSettings value)
    {
        if (value.PairId == Guid.Empty || value.InterfaceId == Guid.Empty || value.Role is not ("primary" or "standby") ||
            !IPAddress.TryParse(value.ServiceAddress, out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != value.ServiceAddress || IPAddress.IsLoopback(address) || address.GetAddressBytes()[0] is 0 or >= 224 ||
            value.PrefixLength is < 1 or > 32 || (value.Role == "standby") != (value.Peer is not null))
            throw new InvalidDataException("Invalid Windows HA settings");
        if (value.Peer is { } peer &&
            (!SafeHttps(peer.ProofUrl, "/internal/ha/v1/ownership") || !SafeHttps(peer.ZabbixUrl, null) ||
             peer.CertificateSha256 is not { Length: 64 } || !peer.CertificateSha256.All(Uri.IsHexDigit) ||
             peer.TriggerId is not { Length: > 0 and <= 20 } || !peer.TriggerId.All(char.IsAsciiDigit) ||
             !ulong.TryParse(peer.TriggerId, out var trigger) || trigger == 0))
            throw new InvalidDataException("Invalid Windows HA peer");
    }

    private static bool SafeHttps(string url, string? path) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == "https" &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0 &&
        (path is null ? uri.AbsolutePath.EndsWith("/api_jsonrpc.php", StringComparison.Ordinal) : uri.AbsolutePath == path);

    public static WindowsHaOwnership? Ownership(string root, WindowsHaSettings? settings)
    {
        var value = Read<WindowsHaOwnership>(root, OwnershipName);
        if (value is null) return null;
        if (settings is null || value.PairId != settings.PairId || value.Address != settings.ServiceAddress ||
            value.PrefixLength != settings.PrefixLength || value.InterfaceId != settings.InterfaceId || value.Operation == Guid.Empty ||
            (settings.Role == "primary" ? value.State != "released" : value.State is not ("starting" or "active" or "blocked")))
            throw new InvalidDataException("Windows HA ownership does not match this deployment");
        return value;
    }

    public static bool CanStart(WindowsHaSettings? settings, WindowsHaOwnership? ownership, string? address, bool livePermit = false) =>
        settings is null ? ownership is null : settings.ServiceAddress == address &&
        (settings.Role == "primary" ? ownership is null : ownership?.State == "active" ||
            (ownership?.State == "starting" && livePermit));

    public static string StartPermitName(Guid operation) => @"Global\KermariaVpnHaStart-" + operation.ToString("N");

    public static bool StartPermitExists(WindowsHaOwnership? ownership)
    {
        if (!OperatingSystem.IsWindows() || ownership?.State != "starting" ||
            !EventWaitHandle.TryOpenExisting(StartPermitName(ownership.Operation), out var permit)) return false;
        permit.Dispose();
        return true;
    }

    private static T? Read<T>(string root, string name) where T : class
    {
        string path = Path.Combine(root, name);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        StorageSecurity.Verify(path, true);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (stream.Length is < 1 or > 8192) throw new InvalidDataException("Invalid Windows HA storage length");
        using var document = JsonDocument.Parse(stream);
        ConfigurationStore.Unique(document.RootElement);
        return document.Deserialize<T>(Json) ?? throw new InvalidDataException("Missing Windows HA storage value");
    }
}
