namespace Kermaria.NativeGateway.Policy;

/// <summary>
/// Le contrôle serveur doit vérifier mTLS, droits du hub, validité du grant et possession
/// de la session crypto/interface pour ce tuple exact. Une IPv4 ne constitue pas une identité.
/// CheckBinding doit lever une exception dès révocation ou changement de session/interface.
/// </summary>
public interface IServerPeerAuthorization : IServerAuthorization
{
    void CheckBinding(Ipv4Prefix client, ulong interfaceLuid, string principalCertificateSha256);
}

/// <summary>Le caller atteste le préstage mTLS/Kerberos et la nouvelle session crypto ; pas encore un grant de données.</summary>
public interface IServerBootstrapAuthorization : IServerPeerAuthorization { }

public sealed record NativePeerBinding
{
    public Ipv4Prefix Client { get; }
    public ulong InterfaceLuid { get; }
    public string PrincipalCertificateSha256 { get; }
    public NativePeerBinding(Ipv4Prefix client, ulong interfaceLuid, string principalCertificateSha256)
    {
        if (client.Length != 32 || interfaceLuid == 0) throw new ArgumentException("Client /32 et LUID requis.");
        if (principalCertificateSha256 is null || principalCertificateSha256.Length != 64 || !principalCertificateSha256.All(Uri.IsHexDigit))
            throw new ArgumentException("Empreinte SHA-256 du principal mTLS requise.");
        Client = client; InterfaceLuid = interfaceLuid; PrincipalCertificateSha256 = principalCertificateSha256.ToUpperInvariant();
    }
    public void Check(IServerPeerAuthorization authorization)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        authorization.Check();
        authorization.CheckBinding(Client, InterfaceLuid, PrincipalCertificateSha256);
    }
}
