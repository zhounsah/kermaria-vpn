using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.QuicActive;

public sealed record ActiveConfig(string Schema, string Mode, string BinarySha256, string Organization,
    string[] Listeners, string[] AllowedPeers, int ShutdownSeconds, string? CrlPath = null, string? CrlHealthUrl = null, bool AllowHostGateway = false,string? AdministrationFile=null, string? ListenerConfigFile=null)
{
    private static bool IsPrivateHost(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return b.Length == 4 && (b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168))
            && b[3] is > 0 and < 255;
    }

    public void VerifyBinary(Stream binary) { if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(BinarySha256), SHA256.HashData(binary))) throw new InvalidDataException("Empreinte du relais incorrecte."); }

    // Explicit local JSON under the application's protected ProgramData tree; no default path.
    private static bool ValidListenerConfigPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetExtension(path), ".json", StringComparison.OrdinalIgnoreCase) ||
            path.AsSpan(2).Contains(':')) return false;
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(data)) return false;
        var root = Path.Combine(data, "KermariaVPN") + Path.DirectorySeparatorChar;
        return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }

    public static ActiveConfig Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > 16384) throw new InvalidDataException("Configuration absente ou trop volumineuse.");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Objet attendu.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in doc.RootElement.EnumerateObject())
            if (!seen.Add(property.Name)) throw new InvalidDataException("Champ dupliqué.");
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 4 };
        var c = doc.Deserialize<ActiveConfig>(options) ?? throw new InvalidDataException("Configuration absente.");
        if (c.Schema != "kermaria-quic-l3-active-v1" || c.Mode != "ACTIVE_CANDIDATE" || c.BinarySha256 is null || c.BinarySha256.Length != 64 || !c.BinarySha256.All(Uri.IsHexDigit) ||
            string.IsNullOrWhiteSpace(c.Organization) || c.Organization.Length > 128 || c.Organization.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')) ||
            c.Listeners is null || c.Listeners.Length is < 1 or > 2 || c.AllowedPeers is null || c.AllowedPeers.Length is < 1 or > 32 || c.ShutdownSeconds is < 1 or > 30)
            throw new InvalidDataException("Configuration active invalide.");
        if (c.ListenerConfigFile is not null && !ValidListenerConfigPath(c.ListenerConfigFile))
            throw new InvalidDataException("Chemin JSON listeners local absolu sous ProgramData KermariaVPN requis.");
        var listeners = new HashSet<IPEndPoint>();
        if(c.AdministrationFile is not null && (!Path.IsPathFullyQualified(c.AdministrationFile)||c.AdministrationFile.StartsWith(@"\\",StringComparison.Ordinal)||Path.GetFullPath(c.AdministrationFile)!=c.AdministrationFile))throw new InvalidDataException("Configuration d'administration locale absolue requise.");
        if (c.CrlPath is not null && (!Path.IsPathFullyQualified(c.CrlPath) || c.CrlPath.StartsWith(@"\\",StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(c.CrlPath),c.CrlPath,StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Chemin CRL local absolu requis.");
        if(c.CrlHealthUrl is not null && (c.CrlPath is null || !Uri.TryCreate(c.CrlHealthUrl,UriKind.Absolute,out var crlUri) ||
            crlUri.Scheme != Uri.UriSchemeHttp || crlUri.UserInfo.Length != 0 || crlUri.Query.Length != 0 || crlUri.Fragment.Length != 0))
            throw new InvalidDataException("Point HTTP CRL explicite requis.");
        foreach (string? value in c.Listeners)
            if (!IPEndPoint.TryParse(value, out var ep) || ep.Port == 0 || !IsPrivateHost(ep.Address) || !listeners.Add(ep)) throw new InvalidDataException("Adresse d'écoute invalide.");
        var peers = new HashSet<IPAddress>();
        foreach (string? value in c.AllowedPeers)
            if (!IPAddress.TryParse(value, out var ip) || !IsPrivateHost(ip) || !peers.Add(ip) || (!c.AllowHostGateway && listeners.Any(ep => ep.Address.Equals(ip)))) throw new InvalidDataException("Pair invalide.");
        return c;
    }
}
