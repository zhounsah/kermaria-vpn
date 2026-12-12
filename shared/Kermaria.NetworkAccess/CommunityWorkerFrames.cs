using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.NetworkAccess;

public sealed record CommunityWorkerPublicFile(string Path, string Sha256);
public sealed record CommunityWorkerPackage(string Executable, string ImageSha256,
    string OpensslCryptoSha256, string OpensslTlsSha256, string Pkcs11Sha256, string VcRuntimeSha256);

/// <summary>Exact length-prefixed messages for a worker's private inherited pipes.</summary>
public static class CommunityWorkerFrames
{
    private const int MaximumFrame = 32 * 1024;

    public static async Task<T> ReadAsync<T>(Stream stream, CancellationToken token)
    {
        var length = new byte[4];
        await stream.ReadExactlyAsync(length, token).ConfigureAwait(false);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(length);
        if (count is 0 or > MaximumFrame) throw Invalid();
        var payload = new byte[(int)count];
        try
        {
            await stream.ReadExactlyAsync(payload, token).ConfigureAwait(false);
            return ManagedNativeContract.Read<T>(payload);
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    public static async Task WriteAsync<T>(Stream stream, T value, CancellationToken token)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, ManagedNativeContract.Json);
        try
        {
            if (payload.Length is 0 or > MaximumFrame) throw Invalid();
            byte[] length = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(length, (uint)payload.Length);
            await stream.WriteAsync(length, token).ConfigureAwait(false);
            await stream.WriteAsync(payload, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    private static InvalidDataException Invalid() => new("Taille de trame Community invalide.");
}
