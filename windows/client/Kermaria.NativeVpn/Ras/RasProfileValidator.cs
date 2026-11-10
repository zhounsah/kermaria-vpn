using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeVpn.Ras;

// Lecture seule. Windows RAS rouvre le chemin : cette inspection ne garantit pas
// l'identité atomique des ancêtres jusqu'à une utilisation ultérieure.
public sealed class RasProfileValidator
{
    private const uint BufferTooSmall = 603;
    private const uint MaximumEntryBytes = 65536;
    private const long MaximumPhonebookBytes = 1024 * 1024;
    private const string SystemSid = "S-1-5-18";
    private const string AdministratorsSid = "S-1-5-32-544";
    private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    // DELETE, WRITE_DAC, WRITE_OWNER, écriture générique/totale, attributs,
    // attributs étendus et droits propres au fichier ou au répertoire.
    private const uint UnsafeFileAccess = 0x500D0156;
    // La création d'un autre enfant ne permet pas de remplacer un composant
    // dont le handle est conservé sans FILE_SHARE_DELETE par RasProfileLease.
    private const uint UnsafeAncestorAccess = UnsafeFileAccess & ~0x6u;

    public RasValidationResult Validate(RasConfiguration? configuration, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested) return new(RasValidationCode.Cancelled);
        if (!ValidRequest(configuration)) return new(RasValidationCode.InvalidRequest);
        if (!OperatingSystem.IsWindows()) return new(RasValidationCode.UnsupportedPlatform);
        var c = configuration!;
        try
        {
            var trusted = new HashSet<string>(c.TrustedSids, StringComparer.Ordinal);
            using var identity = WindowsIdentity.GetCurrent();
            string serviceSid = identity.User?.Value ?? throw new SecurityException();
            var fileTrusted = FileTrustedSids(trusted, serviceSid);
            byte[] expected = Convert.FromHexString(c.PhonebookSha256);
            CheckAncestors(c.PhonebookPath, trusted);
            using var stream = new FileStream(c.PhonebookPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!CheckFile(stream, expected, fileTrusted)) return new(RasValidationCode.ProvenanceRejected);
            cancellationToken.ThrowIfCancellationRequested();
            var read = ReadEntry(c.PhonebookPath, c.EntryName, c);
            cancellationToken.ThrowIfCancellationRequested();
            CheckAncestors(c.PhonebookPath, trusted);
            if (!CheckFile(stream, expected, fileTrusted)) return new(RasValidationCode.ProvenanceRejected);
            return read;
        }
        catch (OperationCanceledException) { return new(RasValidationCode.Cancelled); }
        catch (SecurityException) { return new(RasValidationCode.ProvenanceRejected); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { return new(RasValidationCode.PhonebookUnavailable); }
    }

    internal static HashSet<string> FileTrustedSids(ISet<string> configured, string serviceSid)
    {
        // Un SID de service n'est admis que s'il est explicitement configuré et
        // correspond à l'identité effective du processus qui effectue l'accès.
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var sid in new[] { SystemSid, AdministratorsSid, serviceSid })
            if (configured.Contains(sid)) allowed.Add(sid);
        return allowed;
    }

    internal static bool ValidRequest(RasConfiguration? c)
    {
        if (c is null || c.EntryId == Guid.Empty || c.CampaignId == Guid.Empty || !Enum.IsDefined(c.Protocol) || !Enum.IsDefined(c.Authentication) ||
            c.DialTimeout < TimeSpan.FromSeconds(1) || c.DialTimeout > TimeSpan.FromMinutes(5) ||
            c.TeardownTimeout < TimeSpan.FromSeconds(1) || c.TeardownTimeout > TimeSpan.FromMinutes(2) ||
            c.PollInterval < TimeSpan.FromMilliseconds(50) || c.PollInterval > TimeSpan.FromSeconds(5) ||
            (c.Authentication == RasAuthentication.MachineCertificate &&
                (c.Protocol != RasVpnProtocol.Ikev2 || c.UserName is not null || c.Password is not null || c.Domain is not null)) ||
            (c.Authentication is RasAuthentication.LabMschapV2 or RasAuthentication.BrokeredMschapV2 &&
                (c.Protocol != RasVpnProtocol.L2tp || !Token(c.UserName, 256) || c.Password is null || c.Password.Length is < 1 or > 256 ||
                 c.ExpectedPeerCertificateThumbprint is not { Length: 40 } || !c.ExpectedPeerCertificateThumbprint.All(Uri.IsHexDigit) ||
                 (c.Domain is not null && !Token(c.Domain, 15)))) ||
            c.PhonebookSha256 is not { Length: 64 } || !c.PhonebookSha256.All(Uri.IsHexDigit) ||
            !Token(c.EntryName, 256) || !ValidHost(c.ServerName) ||
            c.TrustedSids is null || c.TrustedSids.Count is < 1 or > 32) return false;
        try
        {
            foreach (string sid in c.TrustedSids)
                if (string.IsNullOrEmpty(sid) || new SecurityIdentifier(sid).Value != sid) return false;
            string p = c.PhonebookPath;
            return p is { Length: >= 8 and <= 240 } && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\' &&
                !p[2..].Contains(':') && !p.Contains('/') && !p.Any(char.IsControl) &&
                p.EndsWith(".pbk", StringComparison.OrdinalIgnoreCase) &&
                p.Split('\\').Skip(1).All(s => s.Length > 0 && s != "." && s != ".." && !s.EndsWith(' ') && !s.EndsWith('.')) &&
                string.Equals(Path.GetFullPath(p), p, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or SecurityException or PlatformNotSupportedException) { return false; }
    }

    private static bool Token(string? s, int max) => s is { Length: > 0 } && s.Length <= max &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    private static bool ValidHost(string? host) => host is { Length: >= 3 and <= 253 } && host.Contains('.') &&
        !System.Net.IPAddress.TryParse(host, out _) && host.Split('.').All(s => s is { Length: >= 1 and <= 63 } &&
            char.IsAsciiLetterOrDigit(s[0]) && char.IsAsciiLetterOrDigit(s[^1]) &&
            s.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));

    private static void CheckAncestors(string path, ISet<string> trusted)
    {
        string root = Path.GetPathRoot(path) ?? throw new SecurityException();
        if (new DriveInfo(root).DriveType != DriveType.Fixed) throw new SecurityException();
        // Fichier et chaque répertoire, racine incluse. Les contrôles de réanalyse
        // et de sécurité sont par chemin et restent soumis à une course concurrente.
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new SecurityException();
        for (string? dir = Path.GetDirectoryName(path); dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0 ||
                !ProtectedAcl(new DirectoryInfo(dir).GetAccessControl(), trusted, false)) throw new SecurityException();
            if (string.Equals(dir, root, StringComparison.OrdinalIgnoreCase)) break;
        }
    }

    private static bool CheckFile(FileStream stream, byte[] expected, ISet<string> trusted)
    {
        if (stream.Length is <= 0 or > MaximumPhonebookBytes ||
            !ProtectedAcl(stream.GetAccessControl(), trusted, true)) return false;
        stream.Position = 0;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), expected);
    }

    private static bool ProtectedAcl(FileSystemSecurity security, ISet<string> trusted, bool file)
    {
        if (file && !security.AreAccessRulesProtected) return false;
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        return ProtectedDescriptor(descriptor, trusted, file);
    }

    internal static bool ProtectedDescriptor(RawSecurityDescriptor descriptor, ISet<string> trusted, bool file)
    {
        bool Trusted(SecurityIdentifier? sid) => sid is not null &&
            (trusted.Contains(sid.Value) || (!file && sid.Value == TrustedInstallerSid));
        if (!Trusted(descriptor.Owner)) return false;
        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0) return false;
        if (descriptor.DiscretionaryAcl is not { Count: > 0 } acl) return false;
        foreach (GenericAce ace in acl)
        {
            if (!file && (ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (ace is not CommonAce a || a.IsCallback ||
                a.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied)) return false;
            if (a.AceQualifier == AceQualifier.AccessAllowed && !Trusted(a.SecurityIdentifier) &&
                ((uint)a.AccessMask & (file ? UnsafeFileAccess : UnsafeAncestorAccess)) != 0) return false;
        }
        return true;
    }

    private static unsafe RasValidationResult ReadEntry(string path, string name, RasConfiguration c)
    {
        try
        {
            fixed (char* p = path)
            fixed (char* n = name)
            {
                uint size = 0;
                uint error = PInvoke.RasGetEntryProperties(new PCWSTR(p), new PCWSTR(n), null, &size, null, null);
                if (error != 0 && error != BufferTooSmall) return new(RasValidationCode.NativeUnavailable, error);
                if (size < sizeof(RASENTRYW) || size > MaximumEntryBytes) return new(RasValidationCode.NativeUnavailable);
                byte* buffer = (byte*)NativeMemory.AllocZeroed(size);
                try
                {
                    var entry = (RASENTRYW*)buffer;
                    entry->dwSize = (uint)sizeof(RASENTRYW);
                    uint returned = size;
                    error = PInvoke.RasGetEntryProperties(new PCWSTR(p), new PCWSTR(n), entry, &returned, null, null);
                    if (error != 0) return new(RasValidationCode.NativeUnavailable, error);
                    if (returned < sizeof(RASENTRYW) || returned > size || entry->dwSize != sizeof(RASENTRYW))
                        return new(RasValidationCode.NativeUnavailable);
                    return new(Matches(*entry, c) ? RasValidationCode.EntryFieldsMatch : RasValidationCode.ConfigurationRejected);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>(buffer, checked((int)size)));
                    NativeMemory.Free(buffer);
                }
            }
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or MarshalDirectiveException)
        { return new(RasValidationCode.NativeUnavailable); }
    }

    private static bool Matches(RASENTRYW e, RasConfiguration c)
    {
        if (!Text(e.szDeviceType.AsSpan(), out string device) || !Text(e.szLocalPhoneNumber.AsSpan(), out string host) ||
            !Text(e.szScript.AsSpan(), out string script) || !Text(e.szCustomDialDll.AsSpan(), out string custom) ||
            !Text(e.szAutodialDll.AsSpan(), out string autodial) || !Text(e.szAutodialFunc.AsSpan(), out string function) ||
            !Text(e.szPrerequisitePbk.AsSpan(), out string pbk) || !Text(e.szPrerequisiteEntry.AsSpan(), out string prerequisite)) return false;
        return e.guidId == c.EntryId && e.dwType == PInvoke.RASET_Vpn && device == PInvoke.RASDT_Vpn &&
            e.dwVpnStrategy == (c.Protocol == RasVpnProtocol.Ikev2 ? PInvoke.VS_Ikev2Only : PInvoke.VS_L2tpOnly) &&
            string.Equals(host, c.ServerName, StringComparison.OrdinalIgnoreCase) &&
            e.dwAlternateOffset == 0 && e.dwSubEntries <= 1 && e.dwRedialCount == 0 && e.dwfOptions3 == 0 &&
            script.Length + custom.Length + autodial.Length + function.Length + pbk.Length + prerequisite.Length == 0 &&
            (e.dwfOptions & (PInvoke.RASEO_RemoteDefaultGateway | PInvoke.RASEO_UseLogonCredentials | PInvoke.RASEO_Custom |
                PInvoke.RASEO_CustomScript | PInvoke.RASEO_RequirePAP | PInvoke.RASEO_RequireSPAP | PInvoke.RASEO_RequireCHAP |
                PInvoke.RASEO_RequireMsCHAP | PInvoke.RASEO_RequireEAP)) == 0 &&
            ((e.dwfOptions & PInvoke.RASEO_RequireMsCHAP2) != 0) == (c.Authentication is RasAuthentication.LabMschapV2 or RasAuthentication.BrokeredMschapV2) &&
            (e.dwfOptions2 & (PInvoke.RASEO2_ReconnectIfDropped | PInvoke.RASEO2_UsePreSharedKey |
                PInvoke.RASEO2_IPv6RemoteDefaultGateway)) == 0;
    }

    private static bool Text(ReadOnlySpan<char> chars, out string value)
    {
        value = string.Empty;
        int end = chars.IndexOf('\0');
        if (end < 0) return false;
        foreach (char c in chars[..end]) if (char.IsControl(c) || char.IsSurrogate(c)) return false;
        value = new string(chars[..end]);
        return true;
    }
}
