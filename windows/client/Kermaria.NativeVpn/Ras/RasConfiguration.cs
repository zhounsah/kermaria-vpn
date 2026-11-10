using System.Security;

namespace Kermaria.NativeVpn.Ras;

// Les valeurs proviennent d'une politique authentifiée externe ; elles ne constituent pas une autorisation.
public enum RasVpnProtocol { Ikev2, L2tp }
public enum RasAuthentication { MachineCertificate = 0, LabMschapV2 = 1, BrokeredMschapV2 = 2 }

public sealed class RasConfiguration
{
    public required string PhonebookPath { get; init; }
    public required string PhonebookSha256 { get; init; }
    public required string EntryName { get; init; }
    public required Guid EntryId { get; init; }
    public required Guid CampaignId { get; init; }
    public required string ServerName { get; init; }
    public required RasVpnProtocol Protocol { get; init; }
    // SID explicitement approuvés pour posséder ou modifier le fichier et ses ancêtres.
    public required IReadOnlyCollection<string> TrustedSids { get; init; }
    public RasAuthentication Authentication { get; init; } = RasAuthentication.MachineCertificate;
    public string? UserName { get; init; }
    public string? Domain { get; init; }
    public SecureString? Password { get; init; }
    // Empreinte SHA-1 fournie par l'API WFP pour corréler le certificat pair L2TP
    // avec une valeur explicitement approuvée par le service de confiance.
    public string? ExpectedPeerCertificateThumbprint { get; init; }
    public TimeSpan DialTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public TimeSpan TeardownTimeout { get; init; } = TimeSpan.FromSeconds(20);
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(250);
    public override string ToString() => "RasConfiguration [masquée]";
}

public enum RasValidationCode
{
    InvalidRequest, UnsupportedPlatform, Cancelled, ProvenanceRejected,
    PhonebookUnavailable, NativeUnavailable, ConfigurationRejected, EntryFieldsMatch
}

// Une inspection n'est jamais une autorisation de connexion ou une preuve de session.
public sealed record RasValidationResult(RasValidationCode Code, uint? NativeError = null);
