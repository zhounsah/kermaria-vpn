using System.Security.Authentication;
using System.Text;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

// Exact Windows Community profile for a verified managed stage. Files and
// TAP are supplied by the owning Agent, separately from the received stage.
internal static class ManagedOpenVpnClientProfile
{
    internal static string Render(ManagedNativeStage stage, DateTimeOffset now, Guid tapInterface,
        string machineCertificateThumbprint, string serverCaPath, string serverCrlPath, string stageCredentialPath)
    {
        ManagedNativeContract.ValidateOpenVpnStageCandidate(stage, now);
        if (tapInterface == Guid.Empty || machineCertificateThumbprint is not { Length: 40 } ||
            !machineCertificateThumbprint.All(Uri.IsHexDigit))
            throw new AuthenticationException("Interface et sélection de certificat machine Community requises.");
        var pin = Convert.FromHexString(stage.OpenVpnServerCertificateSha256!);
        string fingerprint = BitConverter.ToString(pin).Replace('-', ':');
        string ca = LocalPath(serverCaPath);
        string crl = LocalPath(serverCrlPath);
        string credentials = LocalPath(stageCredentialPath);
        return new StringBuilder()
            .Append("client\ndev tun\nwindows-driver tap-windows6\ndisable-dco\ntopology subnet\n")
            .Append("dev-node '").Append(tapInterface.ToString("B").ToUpperInvariant()).Append("'\n")
            .Append("proto udp4\nnobind\nremote ").Append(stage.EndpointIp).Append(' ').Append(stage.EndpointPort.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('\n')
            .Append("tls-version-min 1.3\ntls-version-max 1.3\nremote-cert-tls server\n")
            .Append("ca '").Append(ca).Append("'\ncrl-verify '").Append(crl).Append("'\n")
            .Append("peer-fingerprint ").Append(fingerprint).Append('\n')
            .Append("cryptoapicert \"THUMB:").Append(machineCertificateThumbprint).Append("\"\n")
            .Append("auth-user-pass '").Append(credentials).Append("'\nauth-nocache\nauth-retry none\n")
            .Append("data-ciphers AES-256-GCM\nallow-compression no\nroute-nopull\n")
            .Append("pull-filter reject \"ifconfig-ipv6\"\nscript-security 1\n")
            .ToString();
    }

    private static string LocalPath(string path)
    {
        if (path.Length is < 4 or > 1024 || !char.IsAsciiLetter(path[0]) ||
            !path.AsSpan(1, 2).SequenceEqual(":\\") ||
            !Path.IsPathFullyQualified(path) ||
            path.Any(c => c is < ' ' or > '~' or '\'' or '"') ||
            path[3..].Split('\\').Any(segment => segment.Length == 0 || segment.EndsWith(' ') ||
                segment.EndsWith('.') || segment.Contains(':') || segment.Contains('/')))
            throw new AuthenticationException("Chemin Community Windows local non canonique.");
        return path.Replace('\\', '/');
    }
}
