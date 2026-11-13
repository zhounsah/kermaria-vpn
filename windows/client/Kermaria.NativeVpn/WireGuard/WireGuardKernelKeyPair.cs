using System.Security.Cryptography;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>Owned secret bytes. The public key is derived by the official WireGuardNT driver.</summary>
public sealed class WireGuardKernelKeyPair : IDisposable
{
    public byte[] PrivateKey { get; }
    public byte[] PublicKey { get; }
    internal WireGuardKernelKeyPair(byte[] privateKey, byte[] publicKey) { PrivateKey = privateKey; PublicKey = publicKey; }
    public void Dispose() { CryptographicOperations.ZeroMemory(PrivateKey); CryptographicOperations.ZeroMemory(PublicKey); }
}
