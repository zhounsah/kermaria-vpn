using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

internal sealed record MachineEnrollmentRequest(int Version, string Organization, string ProfileId, ulong Luid,
    string InstanceHex, string MacHex, string RootSha256);
internal sealed record MachineEnrollmentState(MachineEnrollmentRequest Request, string KeyName, string? PublicKeySha256, string? InstalledCertificateSha256);

internal static partial class MachineEnrollmentLab
{
    private static readonly JsonSerializerOptions JsonOptions = new() { MaxDepth = 8, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private const string Prefix = "KermariaVpnLab-enrollment-";
    private static bool Identifier(string s) => !string.IsNullOrEmpty(s) && s.Length <= 64 &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
    private static bool Hex(string s, int length) => s is not null && s.Length == length && s.All(c => char.IsAsciiHexDigitUpper(c) || char.IsAsciiDigit(c));
    internal static void ValidateRequest(MachineEnrollmentRequest request)
    {
        if (request is null || request.Version != 1 || !Identifier(request.Organization) || !Identifier(request.ProfileId) ||
            request.Luid == 0 || !Hex(request.InstanceHex, 32) || !Hex(request.MacHex, 12) || !Hex(request.RootSha256, 64) ||
            request.InstanceHex.All(c => c == '0') || request.MacHex.All(c => c == '0') ||
            (Convert.FromHexString(request.MacHex)[0] & 1) != 0)
            throw new InvalidDataException("Demande d'enrôlement invalide");
    }
    private static string Sid()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException("Administrateur local élevé requis");
        return identity.User?.Value ?? throw new UnauthorizedAccessException("Identité absente");
    }
    private static string StatePath(string id) => Path.Combine(MachineManifestLab.DirectoryPath, "enrollment-" + id + ".json");
    private static string CsrPath(string id) => Path.Combine(MachineManifestLab.DirectoryPath, "enrollment-" + id + ".csr.pem");
    private static byte[] ReadBounded(string path, int maximum)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 || input.Length > maximum) throw new InvalidDataException("Fichier d'enrôlement invalide");
        byte[] bytes = new byte[checked((int)input.Length)]; input.ReadExactly(bytes); return bytes;
    }
    private static T Parse<T>(byte[] bytes)
    {
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        return json.Deserialize<T>(JsonOptions) ?? throw new InvalidDataException("Données d'enrôlement absentes");
    }
    private static void CheckFile(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("État d'enrôlement absent ou redirigé");
        PilotProfilesLab.CheckAcl(info.GetAccessControl());
    }
    private static void WriteProtected(string path, byte[] bytes)
    {
        PilotProfilesLab.CheckDirectory(new DirectoryInfo(MachineManifestLab.DirectoryPath));
        if (File.Exists(path)) CheckFile(path);
        var temp = Path.Combine(MachineManifestLab.DirectoryPath, ".enrollment-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { output.Write(bytes); output.Flush(true); }
            CheckFile(temp);
            File.Move(temp, path, overwrite: true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    private static MachineEnrollmentState ReadState(string profileId)
    {
        if (!Identifier(profileId)) throw new InvalidDataException("Profil invalide");
        PilotProfilesLab.CheckDirectory(new DirectoryInfo(MachineManifestLab.DirectoryPath));
        string path = StatePath(profileId); CheckFile(path);
        var state = Parse<MachineEnrollmentState>(ReadBounded(path, 16384));
        ValidateRequest(state.Request);
        if (state.Request.ProfileId != profileId || !state.KeyName.StartsWith(Prefix, StringComparison.Ordinal) ||
            !Guid.TryParseExact(state.KeyName[Prefix.Length..], "N", out _) ||
            (state.PublicKeySha256 is not null && !Hex(state.PublicKeySha256, 64)) ||
            (state.InstalledCertificateSha256 is not null && !Hex(state.InstalledCertificateSha256, 64)))
            throw new InvalidDataException("État d'enrôlement invalide");
        return state;
    }
    private static void Save(MachineEnrollmentState state) => WriteProtected(StatePath(state.Request.ProfileId), JsonSerializer.SerializeToUtf8Bytes(state, JsonOptions));
    private static FileStream Lock() => new(Path.Combine(MachineManifestLab.DirectoryPath, "enrollment.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    private static void VerifyMiniport(MachineEnrollmentRequest request) => _ = PilotMiniports.Assign(
        new(request.ProfileId, request.Luid, request.InstanceHex, request.MacHex), PilotMiniports.Discover());
    private static X500DistinguishedName Subject(MachineEnrollmentRequest request) => new($"CN={request.ProfileId}, O={request.Organization}");
    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value));
    internal static string CreateCsr(MachineEnrollmentRequest request, RSA rsa)
    {
        ValidateRequest(request);
        var csr = new CertificateRequest(Subject(request), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        return csr.CreateSigningRequestPem();
    }
    private static CngKey OpenKey(string name)
    {
        var key = CngKey.Open(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        if (!key.IsMachineKey || key.ExportPolicy != CngExportPolicies.None || key.Algorithm != CngAlgorithm.Rsa || key.KeySize != 3072)
        { key.Dispose(); throw new InvalidDataException("Clé machine ou politique d'export invalide"); }
        return key;
    }

    internal static string RequestCsr(string requestPath)
    {
        string sid = Sid();
        var request = Parse<MachineEnrollmentRequest>(ReadBounded(requestPath, 16384)); ValidateRequest(request);
        VerifyMiniport(request);
        using var root = LabServiceCertificates.Find(StoreName.Root, Convert.FromHexString(request.RootSha256), false);
        if (!root.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority)) throw new InvalidDataException("CA invalide");
        MachineManifestLab.EnsureDirectory();
        using var gate = Lock();
        MachineEnrollmentState state;
        if (File.Exists(StatePath(request.ProfileId)))
        {
            state = ReadState(request.ProfileId);
            if (state.Request != request || state.InstalledCertificateSha256 is not null) throw new InvalidDataException("Demande déjà engagée ou différente");
        }
        else
        {
            state = new(request, Prefix + Guid.NewGuid().ToString("N"), null, null);
            MachineManifestLab.Audit("enrollment_csr", sid, request.Organization, "requested", profileId: request.ProfileId);
            Save(state);
        }
        if (!CngKey.Exists(state.KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey))
        {
            if (state.PublicKeySha256 is not null) throw new InvalidDataException("Clé machine précédemment enregistrée absente");
            var parameters = new CngKeyCreationParameters { Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                KeyCreationOptions = CngKeyCreationOptions.MachineKey, ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing };
            parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(3072), CngPropertyOptions.None));
            using var created = CngKey.Create(CngAlgorithm.Rsa, state.KeyName, parameters);
        }
        using var key = OpenKey(state.KeyName);
        using var rsa = new RSACng(key);
        string publicHash = Hash(rsa.ExportSubjectPublicKeyInfo());
        if (state.PublicKeySha256 is not null && state.PublicKeySha256 != publicHash) throw new InvalidDataException("Clé d'enrôlement remplacée");
        WriteProtected(CsrPath(request.ProfileId), Encoding.ASCII.GetBytes(CreateCsr(request, rsa)));
        Save(state with { PublicKeySha256 = publicHash });
        MachineManifestLab.Audit("enrollment_csr", sid, request.Organization, "created", profileId: request.ProfileId);
        return CsrPath(request.ProfileId);
    }

    internal static void ValidateCertificate(MachineEnrollmentState state, X509Certificate2 certificate, RSA key)
    {
        if (state.PublicKeySha256 is null || !certificate.SubjectName.RawData.AsSpan().SequenceEqual(Subject(state.Request).RawData) ||
            Hash(key.ExportSubjectPublicKeyInfo()) != state.PublicKeySha256 ||
            Hash(certificate.PublicKey.ExportSubjectPublicKeyInfo()) != state.PublicKeySha256)
            throw new InvalidDataException("Certificat, organisation ou clé incohérents");
    }
    internal static void Install(string profileId, string certificatePath, string organization)
    {
        string sid = Sid();
        using var gate = Lock();
        var state = ReadState(profileId);
        if (state.Request.Organization != organization || state.PublicKeySha256 is null) throw new InvalidDataException("Organisation ou demande incorrecte");
        VerifyMiniport(state.Request);
        byte[] der = ReadBounded(certificatePath, 12288);
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        if (!certificate.RawData.AsSpan().SequenceEqual(der) || certificate.HasPrivateKey) throw new InvalidDataException("Certificat public DER requis");
        using var key = OpenKey(state.KeyName); using var rsa = new RSACng(key);
        ValidateCertificate(state, certificate, rsa);
        using var attached = certificate.CopyWithPrivateKey(rsa);
        using var root = LabServiceCertificates.Find(StoreName.Root, Convert.FromHexString(state.Request.RootSha256), false);
        LabServiceCertificates.ValidateIdentities(root, attached, DateTime.UtcNow);
        string hash = Hash(der);
        if (state.InstalledCertificateSha256 is not null && state.InstalledCertificateSha256 != hash) throw new InvalidDataException("Certificat déjà installé différent");
        MachineManifestLab.Audit("enrollment_certificate", sid, organization, "requested", profileId: profileId);
        using (var store = new X509Store(StoreName.My, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            var certificates = store.Certificates.Cast<X509Certificate2>().ToArray();
            var matches = certificates.Where(x => x.GetCertHashString(HashAlgorithmName.SHA256) == hash).ToArray();
            try
            {
                if (matches.Length > 1) throw new InvalidDataException("Certificat machine ambigu");
                if (matches.Length == 0) store.Add(attached);
                else
                {
                    using var existing = matches[0].GetRSAPrivateKey() as RSACng;
                    if (existing is null || existing.Key.KeyName != state.KeyName || !existing.Key.IsMachineKey || existing.Key.ExportPolicy != CngExportPolicies.None)
                        throw new InvalidDataException("Clé existante différente");
                }
            }
            finally { foreach (var item in certificates) item.Dispose(); }
        }
        using (var installed = LabServiceCertificates.Find(StoreName.My, Convert.FromHexString(hash), true))
        using (var installedRsa = installed.GetRSAPrivateKey() as RSACng)
            if (installedRsa is null || installedRsa.Key.KeyName != state.KeyName || !installedRsa.Key.IsMachineKey || installedRsa.Key.ExportPolicy != CngExportPolicies.None)
                throw new InvalidDataException("Association de clé machine non confirmée");
        Save(state with { InstalledCertificateSha256 = hash });
        MachineManifestLab.Audit("enrollment_certificate", sid, organization, "installed", profileId: profileId);
    }

    internal static void ValidateProfile(PilotProfile profile)
    {
        var state = ReadState(profile.Id);
        var request = state.Request;
        if (request.Organization != profile.Settings.Profile.Organization || request.Luid != profile.Settings.Profile.Luid ||
            request.InstanceHex != Convert.ToHexString(profile.Settings.Profile.InstanceId) || request.MacHex != Convert.ToHexString(profile.Settings.Profile.Mac) ||
            request.RootSha256 != Convert.ToHexString(profile.Settings.RootSha256) ||
            state.InstalledCertificateSha256 != Convert.ToHexString(profile.Settings.ClientSha256))
            throw new InvalidDataException("Profil et enrôlement incohérents");
        VerifyMiniport(request);
        using var key = OpenKey(state.KeyName); using var rsa = new RSACng(key);
        using var certificate = LabServiceCertificates.Find(StoreName.My, profile.Settings.ClientSha256, true);
        ValidateCertificate(state, certificate, rsa);
        using var linked = certificate.GetRSAPrivateKey() as RSACng;
        if (linked is null || linked.Key.KeyName != state.KeyName || !linked.Key.IsMachineKey || linked.Key.ExportPolicy != CngExportPolicies.None)
            throw new InvalidDataException("Certificat lié à une autre clé");
    }
}
