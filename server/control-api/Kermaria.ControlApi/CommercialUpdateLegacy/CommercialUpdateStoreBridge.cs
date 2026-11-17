using System.Security.Cryptography;

// Keeps the updater's protected, locked storage and signature implementation unchanged.
public static class CommercialUpdateStoreBridge
{
    public static UpdateStore Open(string path, ECDsa catalogKey, ECDsa packageKey, bool initialize, Action<string> directoryGuard, Action<string> fileGuard) =>
        new(path, catalogKey, packageKey, initialize, directoryGuard, fileGuard);
}
