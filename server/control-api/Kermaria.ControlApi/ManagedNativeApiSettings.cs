using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.NetworkAccess;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

public sealed record ManagedNativeApiSettings(string RootPath, string ServerName, int Port,
    string ServerCertificateSha256, string ClientRootSha256, string PipeName)
{
    internal void Validate()
    {
        if (!Path.IsPathFullyQualified(RootPath) || RootPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            Uri.CheckHostName(ServerName) != UriHostNameType.Dns || Port is < 1 or > 65535 ||
            !ManagedNativeContract.Hash(ServerCertificateSha256) || !ManagedNativeContract.Hash(ClientRootSha256) ||
            PipeName is not { Length: > 0 and <= 128 } || PipeName.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
            throw new InvalidDataException("Configuration API native invalide");
    }
    internal bool IsListener(HttpContext context) => context.Connection.LocalPort == Port && context.Request.IsHttps;
    internal X509Certificate2 Certificate(StoreName store, string sha, bool privateKey)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var s = new X509Store(store, StoreLocation.LocalMachine); s.Open(OpenFlags.ReadOnly);
        var matches = s.Certificates.Cast<X509Certificate2>().Where(c => c.GetCertHashString(HashAlgorithmName.SHA256).Equals(sha, StringComparison.OrdinalIgnoreCase))
            .GroupBy(c => c.GetCertHashString(HashAlgorithmName.SHA256), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderByDescending(c => c.HasPrivateKey).First()).ToArray();
        if (matches.Length != 1 || privateKey && !matches[0].HasPrivateKey) throw new InvalidDataException("Certificat natif absent ou ambigu");
        return matches[0];
    }
    internal void Configure(KestrelServerOptions options, X509Certificate2 certificate, X509Certificate2 root,
        IPAddress? listenAddress = null)
    {
        Validate();
        options.Listen(listenAddress ?? IPAddress.Any, Port, listen =>
        {
            listen.Protocols = HttpProtocols.Http1;
            listen.UseHttps(https =>
            {
                https.ServerCertificate = certificate; https.SslProtocols = SslProtocols.Tls13;
                https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                https.CheckCertificateRevocation = true;
                https.ClientCertificateValidation = (peer, _, _) =>
                {
                    if (peer is null) return false;
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.Add(root);
                    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                    chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                    return chain.Build(peer) && chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData);
                };
            });
        });
    }
}

internal sealed record ManagedNativeClientRegistration(string ClientId, string BaseProfileId, Guid MachineId);
internal sealed record ManagedNativeApiConfiguration(string Schema, string Mode, string Organization, string Hub,
    string PhysicalAddress, ManagedNativeClientRegistration[] Clients);
