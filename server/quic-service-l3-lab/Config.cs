using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.QuicLab;

public sealed record RelayConfig(string Schema, string Mode, string BinarySha256, string Organization,
    string[] Listeners, string[] AllowedPeers, int ShutdownSeconds, string? ListenerConfigFile = null)
{
    private static bool IsLabAddress(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19);
    }

    private static int Segment24(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
    }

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

    public static RelayConfig Parse(byte[] bytes)
    {
        if (bytes.Length is 0 or > 16384) throw new InvalidDataException("Configuration absente ou trop volumineuse.");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Objet attendu.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in doc.RootElement.EnumerateObject())
            if (!seen.Add(property.Name)) throw new InvalidDataException("Champ dupliqué.");
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 4 };
        var c = doc.Deserialize<RelayConfig>(options) ?? throw new InvalidDataException("Configuration absente.");
        if (c.Schema != "kermaria-quic-l3-service-v1" || c.Mode != "LAB_ONLY" || c.BinarySha256 is null || c.BinarySha256.Length != 64 || !c.BinarySha256.All(Uri.IsHexDigit) ||
            string.IsNullOrWhiteSpace(c.Organization) || c.Organization.Length > 128 || c.Organization.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')) ||
            c.Listeners is null || c.Listeners.Length is < 1 or > 2 || c.AllowedPeers is null || c.AllowedPeers.Length is < 1 or > 32 || c.ShutdownSeconds is < 1 or > 30)
            throw new InvalidDataException("Configuration LAB_ONLY invalide.");
        if (c.ListenerConfigFile is not null && !ValidListenerConfigPath(c.ListenerConfigFile))
            throw new InvalidDataException("Chemin JSON listeners local absolu sous ProgramData KermariaVPN requis.");
        var listeners = new HashSet<IPEndPoint>();
        foreach (string? value in c.Listeners)
        {
            if (!IPEndPoint.TryParse(value, out var ep) || ep.Port == 0 || !IsLabAddress(ep.Address) || !listeners.Add(ep))
                throw new InvalidDataException("Adresse d'écoute invalide ou dupliquée.");
        }
        var peers = new HashSet<IPAddress>();
        foreach (string? value in c.AllowedPeers)
            if (!IPAddress.TryParse(value, out var ip) || !IsLabAddress(ip) || !peers.Add(ip))
                throw new InvalidDataException("Pair invalide ou dupliqué.");
        if (listeners.Count == 2)
        {
            var segments = listeners.Select(ep => Segment24(ep.Address)).ToHashSet();
            var peerSegments = peers.Select(Segment24).ToHashSet();
            if (segments.Count != 2 || !segments.SetEquals(peerSegments))
                throw new InvalidDataException("Deux segments /24 distincts avec au moins un pair chacun sont requis.");
        }
        return c;
    }

    public void VerifyBinary(Stream input)
    {
        byte[] expected = Convert.FromHexString(BinarySha256);
        if (!CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(input))) throw new InvalidDataException("Empreinte du relais incorrecte.");
    }
}
