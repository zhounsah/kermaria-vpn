using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Cryptography;
using Kermaria.Configuration;
using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;

// Action MSI fixe : aucun chemin, aucun INF et aucun argument fourni par l'appelant.
// Le paquet installe est toujours celui du produit, sous %ProgramFiles%.
internal static partial class DriverPackage
{
    // Identite de production. Doit rester disjointe des paquets LAB_ONLY :
    // le controle statique windows/driver/package/tester-coherence-lab.ps1
    // verifie la meme table cote sources.
    private const string InfName = "KermariaVpn.inf";
    private const string CatalogName = "KermariaVpn.cat";
    private const string BinaryName = "KermariaVpn.sys";
    private const string HardwareId = @"ROOT\KERMARIAVPN";
    private const string KernelService = "KermariaVpnAdapter";

    private static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Kermaria VPN", "Client");
    private static string Directory => Path.Combine(Root, "driver");
    private static string InfPath => Path.Combine(Directory, InfName);

    private static void Audit(object payload) =>
        EventLog.WriteEntry("Application", JsonSerializer.Serialize(payload), EventLogEntryType.Information);

    private static void RequireInstalledHost()
    {
        if (!OperatingSystem.IsWindows() || !WindowsIdentity.GetCurrent().IsSystem)
            throw new UnauthorizedAccessException("Configuration MSI réservée à SYSTEM");
        string host = Path.Combine(Root, "host", "Kermaria.ServiceHost.exe");
        if (!string.Equals(Environment.ProcessPath, host, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Configurateur hors du produit installé");
    }

    // Le paquet pilote est facultatif : un MSI construit sans pilote reste
    // installable et le declare explicitement, sans jamais le simuler.
    // Ce meme controle vaut au retrait : l'action de desinstallation est
    // sequencee AVANT RemoveFiles, donc la charge utile est encore la quand
    // elle a ete livree par ce MSI, et absente quand elle ne l'a pas ete.
    internal static bool PackageShipped(string directory)
    {
        if (!File.Exists(Path.Combine(directory, InfName))) return false;
        foreach (string name in new[] { CatalogName, BinaryName })
            if (!File.Exists(Path.Combine(directory, name)))
                throw new InvalidDataException("Paquet pilote incomplet");
        return true;
    }

    private static bool Present() => PackageShipped(Directory);

    // Controle structurel seulement. La confiance de signature n'est PAS
    // reimplementee ici : c'est PnP qui applique la politique de signature du
    // noyau et refuse un catalogue non approuve. Aucune protection Windows
    // n'est desactivee ni contournee.
    private static void RequireProductionIdentity()
    {
        string text = File.ReadAllText(InfPath);
        foreach (string expected in new[] { "CatalogFile=" + CatalogName, @"ServiceBinary=%13%\" + BinaryName,
            "AddService=" + KernelService + ",0x00000002,Service.Install", "ExcludeFromSelect=" + HardwareId, "PnpLockdown=1" })
            if (!text.Contains(expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("INF de production non conforme au contrat d’identité");
        foreach (string forbidden in new[] { "LAB_ONLY", "KERMARIAVPNLAB", "KermariaVpnLab" })
            if (text.Split('\n').Any(line => !line.TrimStart().StartsWith(';') &&
                line.Contains(forbidden, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Identité de laboratoire présente dans le paquet de production");
    }

    private static (int Code, string Output) Run(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "pnputil.exe"))
        { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new Win32Exception();
        string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        if (!process.WaitForExit(120_000)) { try { process.Kill(true); } catch (InvalidOperationException) { } throw new TimeoutException("pnputil n’a pas répondu"); }
        return (process.ExitCode, output);
    }

    // Noms publies (oemN.inf) du paquet, relus dans la banque de pilotes.
    private static string[] Published()
    {
        var (code, output) = Run("/enum-drivers");
        if (code != 0) throw new InvalidDataException("Banque de pilotes illisible");
        return ParsePublished(output);
    }

    // Le format de pnputil est « etiquette : valeur » et les etiquettes sont
    // traduites. L'analyse ne depend donc que des valeurs : un nom publie est
    // exactement oemN.inf, et le nom d'origine est compare au notre.
    internal static string[] ParsePublished(string output)
    {
        var names = new List<string>();
        string? candidate = null;
        foreach (string line in output.Split('\n'))
        {
            int separator = line.IndexOf(':');
            if (separator < 0) continue;
            string value = line[(separator + 1)..].Trim();
            if (PublishedName().IsMatch(value)) candidate = value;
            else if (candidate is not null && string.Equals(value, InfName, StringComparison.OrdinalIgnoreCase))
            { names.Add(candidate); candidate = null; }
        }
        return [.. names.Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^oem\d+\.inf$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex PublishedName();

    internal sealed record OwnershipReceipt(int Version, string Directory, string InfSha256, string? OwnedPublishedName, string[] Before, string[] After);

    private static string ReceiptDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Client", "driver-ownership");
    private static string ReceiptPath => Path.Combine(ReceiptDirectory, "receipt.json");
    private static string Digest(string path) { using var file = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(file)); }
    private static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    // No pre-existing name may ever be claimed. A zero delta is accepted only
    // for one pre-existing, byte-identical package. Every other case is ambiguous.
    internal static string? SelectOwnership(string[] before, string[] after, string payloadHash, Func<string, string> systemHash, string[]? systemBefore = null)
    {
        var old = new HashSet<string>(before, StringComparer.OrdinalIgnoreCase);
        var current = new HashSet<string>(after, StringComparer.OrdinalIgnoreCase);
        if (old.Count != before.Length || current.Count != after.Length ||
            before.Concat(after).Any(n => !PublishedName().IsMatch(n)) || !old.IsSubsetOf(current))
            throw new InvalidDataException("Inventaire pilote ambigu ou incohérent");
        var added = current.Except(old, StringComparer.OrdinalIgnoreCase).ToArray();
        if (added.Length > 1 || (added.Length == 0 && current.Count != 1))
            throw new InvalidDataException("Attribution du pilote ambiguë");
        string selected = added.Length == 1 ? added[0] : current.Single();
        if (added.Length == 1 && systemBefore is not null && systemBefore.Any(n => Same(n, selected)))
            throw new InvalidDataException("Nom INF déjà présent avant installation");
        if (!Same(systemHash(selected), payloadHash)) throw new InvalidDataException("INF système différent du paquet installé");
        return added.Length == 1 ? selected : null;
    }

    internal static string? SelectRemoval(OwnershipReceipt? receipt, string directory, string payloadHash, string[] published, Func<string, string> systemHash)
    {
        if (receipt is null || receipt.Version != 1 || !Same(receipt.Directory, directory) ||
            !Same(receipt.InfSha256, payloadHash) || payloadHash.Length != 64 || !payloadHash.All(Uri.IsHexDigit))
            throw new InvalidDataException("Reçu de propriété absent ou incompatible");
        if (receipt.Before is null || receipt.After is null ||
            !Same(SelectOwnership(receipt.Before, receipt.After, payloadHash, _ => payloadHash), receipt.OwnedPublishedName))
            throw new InvalidDataException("Preuve d’attribution du reçu invalide");
        if (receipt.OwnedPublishedName is null) return null;
        string name = receipt.OwnedPublishedName;
        if (!PublishedName().IsMatch(name) || published.Count(n => Same(n, name)) != 1 ||
            !Same(systemHash(name), payloadHash))
            throw new InvalidDataException("Propriété ou INF système non confirmé");
        return name;
    }

    private static string SystemInfDigest(string name)
    {
        if (!PublishedName().IsMatch(name)) throw new InvalidDataException("Nom INF publié invalide");
        return Digest(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", name));
    }

    private static void RequireReceiptTrust()
    {
        StorageSecurity.Verify(ReceiptDirectory, false);
        StorageSecurity.Verify(ReceiptPath, false);
        var owner = new FileInfo(ReceiptPath).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
            throw new InvalidDataException("Propriétaire du reçu non fiable");
    }

    // The generic client does not ship an NDIS package. There is no supported
    // authoritative attribution for a new publication. Refuse before invoking
    // any PnP command or creating/reserving machine storage.
    internal static void ExecuteInstallPreflight(bool packageShipped, Action onAbsent)
    {
        if (packageShipped)
            throw new InvalidDataException("Installation NDIS indisponible : attribution native non établie");
        onAbsent();
    }

    internal static void Install()
    {
        RequireInstalledHost();
        ExecuteInstallPreflight(Present(), () => Audit(new { event_name = "kermaria_driver_package_absent", driver_included = false }));
    }

    internal static void Remove()
    {
        RequireInstalledHost();
        if (!Present()) { Audit(new { event_name = "kermaria_driver_package_absent", driver_included = false }); return; }
        StorageSecurity.Verify(Directory, false);
        StorageSecurity.Verify(InfPath, false);
        using var payload = new FileStream(InfPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        RequireProductionIdentity();
        RequireReceiptTrust();
        using var receiptFile = new FileStream(ReceiptPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (receiptFile.Length is <= 0 or > 16384) throw new InvalidDataException("Reçu de propriété invalide");
        using var document = JsonDocument.Parse(receiptFile);
        ConfigurationStore.Unique(document.RootElement);
        var receipt = document.RootElement.Deserialize<OwnershipReceipt>(new JsonSerializerOptions { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow });
        // A no-owned receipt never needs a PnP query or delete operation.
        string[] published = receipt?.OwnedPublishedName is null ? [] : Published();
        string? owned = SelectRemoval(receipt, Path.GetFullPath(Directory), Convert.ToHexString(SHA256.HashData(payload)), published, SystemInfDigest);
        if (owned is null) { Audit(new { event_name = "kermaria_driver_package_preexisting" }); return; }
        var (code, _) = Run("/delete-driver", owned, "/uninstall");
        if (code != 0) throw new InvalidDataException($"Retrait du pilote refusé par PnP ({code})");
        if (Published().Any(n => Same(n, owned))) throw new InvalidDataException("Pilote propriétaire toujours présent après retrait");
        Audit(new { event_name = "kermaria_driver_package_removed", removed = owned });
    }
}
