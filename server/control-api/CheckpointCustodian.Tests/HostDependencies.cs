using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Configuration
{
    public static class StorageSecurity { public static void Verify(string path, bool confidential) => throw new NotSupportedException(); }
}
public static class CommercialControl
{
    public static X509Certificate2 ManagementCertificate(string pin) => throw new NotSupportedException();
}
public static class EngineProvisionApi
{
    public static Task<byte[]> RunCheckpointCustodian(string root, byte[] input, CancellationToken stop) => throw new NotSupportedException();
}
