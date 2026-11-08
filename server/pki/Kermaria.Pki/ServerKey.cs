using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;

namespace Kermaria.Pki;

internal static class ServerKey
{
    internal static void Create(Options o)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("CNG Windows requis.");
        CreateWindows(o);
    }

    [SupportedOSPlatform("windows")]
    private static void CreateWindows(Options o)
    {
        string profile = o.Required("profile");
        string policy = o.Required("policy");
        string keyName = o.Required("key-name");
        string cn = o.Required("cn");
        string output = o.Required("out");
        string auditPath = o.Required("audit-out");
        string operationId = o.Required("operation-id");
        string secretDirectory = o.Required("secret-dir");
        o.Complete();
        if (profile != "PREPRODUCTION_CANDIDATE" || policy != "ALLOW_QUIC_SERVER_DER" || !Guid.TryParseExact(operationId, "D", out var id) || id == Guid.Empty) throw new ArgumentException("Profil, politique d'export serveur ou UUID invalide.");
        if (string.IsNullOrWhiteSpace(cn) || cn.Length > 64 || cn.IndexOfAny([',', '=', '+', '"', '\\', '<', '>', ';', '\0']) >= 0) throw new ArgumentException("CN invalide.");
        if (!Path.IsPathFullyQualified(output) || !Path.IsPathFullyQualified(auditPath) || !Path.IsPathFullyQualified(secretDirectory)) throw new ArgumentException("Chemins absolus requis.");
        string secretPath = Path.Combine(Path.GetFullPath(secretDirectory), "server-key.der");
        if (new[] { Path.GetFullPath(output), Path.GetFullPath(auditPath), secretPath }.Distinct(StringComparer.OrdinalIgnoreCase).Count() != 3) throw new ArgumentException("Chemins distincts requis.");
        VerifyProtectedDirectory(secretDirectory);
        if (CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey)) throw new InvalidOperationException("Clé existante : refus de remplacement ou d'export.");
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport,
            KeyUsage = CngKeyUsages.Signing
        };
        using var audit = new FileStream(auditPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        Program.Audit(audit, operationId, "server-key-start", keyName, null);
        try
        {
            using var csrFile = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var secret = new FileStream(secretPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            SetPrivateFileAcl(secretPath);
            using var key = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, parameters);
            using var ecdsa = new ECDsaCng(key);
            var request = new CertificateRequest($"CN={cn}", ecdsa, HashAlgorithmName.SHA256);
            byte[] csr = Encoding.ASCII.GetBytes(request.CreateSigningRequestPem());
            byte[] der = ecdsa.ExportPkcs8PrivateKey();
            try { secret.Write(der); secret.Flush(true); } finally { CryptographicOperations.ZeroMemory(der); }
            csrFile.Write(csr); csrFile.Flush(true);
            Program.Audit(audit, operationId, "server-key-complete", keyName, Convert.ToHexString(SHA256.HashData(request.PublicKey.ExportSubjectPublicKeyInfo())));
            Console.WriteLine("CSR serveur et fichier DER privé créés ; conserver et protéger la clé selon la politique QUIC.");
        }
        catch (Exception ex)
        {
            try { Program.Audit(audit, operationId, "server-key-incomplete", keyName, null); } catch (IOException) { }
            throw new InvalidOperationException("Création serveur incomplète : conserver et inventorier les éléments avant toute reprise ; aucun nettoyage automatique.", ex);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyProtectedDirectory(string path)
    {
        var directory = new DirectoryInfo(path);
        if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidOperationException("Répertoire de secrets absent ou réparse interdit.");
        for (var parent = directory.Parent; parent is not null; parent = parent.Parent)
            if (parent.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidOperationException("Un répertoire parent est un point de réanalyse.");
        var acl = directory.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier ?? throw new InvalidOperationException("Propriétaire du répertoire secret absent.");
        if (!acl.AreAccessRulesProtected || (owner != system && owner != admins)) throw new InvalidOperationException("Répertoire secret : héritage ou propriétaire non autorisé.");
        bool systemFull = false, adminsFull = false;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType != AccessControlType.Allow || (sid != system && sid != admins)) throw new InvalidOperationException("Répertoire secret : ACL autre que SYSTEM/Administrateurs.");
            if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
            {
                if (sid == system) systemFull = true;
                if (sid == admins) adminsFull = true;
            }
        }
        if (!systemFull || !adminsFull) throw new InvalidOperationException("Répertoire secret : contrôle total SYSTEM et Administrateurs requis.");
    }

    [SupportedOSPlatform("windows")]
    private static void SetPrivateFileAcl(string path)
    {
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(true, false);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        acl.SetOwner(admins);
        acl.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    }
}
