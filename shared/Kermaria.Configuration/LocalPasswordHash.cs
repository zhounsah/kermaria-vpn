using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;

namespace Kermaria.Configuration;

internal static class LocalPasswordHash
{
    // Immutable format identifier: Argon2id v=19, 19 MiB, two passes, one lane.
    // A new parameter set needs a new identifier and explicit verification support.
    internal const string Algorithm = "argon2id-v19-m19456-t2-p1";
    // Per-process ceiling: at most two 19 MiB Argon2 work areas concurrently.
    static readonly SemaphoreSlim Gate = new(2, 2);

    internal static byte[] Derive(string password, byte[] salt)
    {
        Gate.Wait();
        byte[]? passwordBytes = null;
        try
        {
            passwordBytes = Encoding.UTF8.GetBytes(password);
            var config = new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,
                Version = Argon2Version.Nineteen,
                MemoryCost = 19_456,
                TimeCost = 2,
                Lanes = 1,
                Threads = 1,
                HashLength = 32,
                Password = passwordBytes,
                Salt = salt
            };
            using var argon = new Argon2(config);
            using var hash = argon.Hash();
            return hash.Buffer.ToArray();
        }
        finally
        {
            if (passwordBytes is not null) CryptographicOperations.ZeroMemory(passwordBytes);
            Gate.Release();
        }
    }
}
