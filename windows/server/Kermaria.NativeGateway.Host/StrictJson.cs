using System.Buffers.Binary;
using System.Text.Json;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

public static class NativeHostFrames
{
    public const int MaximumLength = 131072;
    public static NativeBackendRequest Parse(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length is <= 0 or > MaximumLength) throw new InvalidDataException("Longueur de requête refusée.");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
        StrictJson.NoDuplicates(doc.RootElement);
        return doc.Deserialize<NativeBackendRequest>(ManagedNativeContract.Json) ?? throw new InvalidDataException("Requête absente.");
    }
    public static async Task<byte[]> ReadAsync(Stream stream, CancellationToken token)
    {
        byte[] header = new byte[4]; await stream.ReadExactlyAsync(header, token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > MaximumLength) throw new InvalidDataException("Frame hors limites.");
        byte[] payload = new byte[length]; await stream.ReadExactlyAsync(payload, token); return payload;
    }
    public static async Task WriteAsync(Stream stream, byte[] bytes, CancellationToken token)
    {
        if (bytes.Length is <= 0 or > MaximumLength) throw new InvalidDataException("Réponse hors limites.");
        byte[] header = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length);
        await stream.WriteAsync(header, token); await stream.WriteAsync(bytes, token); await stream.FlushAsync(token);
    }
}
internal static class StrictJson
{
    internal static T Read<T>(ReadOnlyMemory<byte> bytes)
    {
        if(bytes.Length is <=0 or >131072) throw new InvalidDataException("JSON local hors limites.");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=12});NoDuplicates(doc.RootElement);
        return doc.Deserialize<T>(ManagedNativeContract.Json)??throw new InvalidDataException("JSON absent.");
    }
    internal static void NoDuplicates(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in value.EnumerateObject()) { if (!names.Add(p.Name)) throw new InvalidDataException("Propriété JSON dupliquée."); NoDuplicates(p.Value); }
        }
        else if (value.ValueKind == JsonValueKind.Array) foreach (var item in value.EnumerateArray()) NoDuplicates(item);
    }
}
