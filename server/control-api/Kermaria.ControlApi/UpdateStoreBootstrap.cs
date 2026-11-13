using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed record UpdateBootstrapConfig(string Schema, string Mode, string Organization, string CatalogPublicKey, string PackagePublicKey, string? AuthenticodeSignerSha256 = null, string? OrderSignerCertificateSha256 = null, bool EnableRenewal = false);

public sealed class UpdateStoreBootstrap : IDisposable
{
    public static void ValidateSigningAuditPath(string path)
    {
        if(!Path.IsPathFullyQualified(path))throw new InvalidDataException("Chemin d'audit de signature absolu requis.");
        UpdateStorageProtection.CheckDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        if(File.Exists(path))UpdateStorageProtection.CheckFile(path);
    }
    private readonly ECDsa catalogKey, packageKey;
    private readonly string? orderSignerCertificateSha256;
    private bool enableRenewal;
    public UpdateStore Store { get; }
    public UpdateMachineJournal MachineJournal { get; }
    public MachineInventoryStore? Inventory { get; }
    private UpdateStoreBootstrap(UpdateStore store, UpdateMachineJournal machineJournal, MachineInventoryStore? inventory, ECDsa catalogKey, ECDsa packageKey, string? orderSignerCertificateSha256)
    { Store = store; MachineJournal = machineJournal; Inventory = inventory; this.catalogKey = catalogKey; this.packageKey = packageKey; this.orderSignerCertificateSha256 = orderSignerCertificateSha256; }

    internal MachineUpdateDelivery CreateDelivery() => new(Store, MachineJournal, now =>
        orderSignerCertificateSha256 is null ? throw new InvalidDataException("Signataire d'ordre non configuré.") :
        UpdateOrderSigner.Open(orderSignerCertificateSha256, catalogKey, now), Inventory);

    internal UpdateRenewalService? CreateRenewal() => !enableRenewal ? null : new(Store, now =>
        UpdateOrderSigner.Open(orderSignerCertificateSha256 ?? throw new InvalidDataException("Signataire de renouvellement absent."), catalogKey, now));
    internal Func<DateTimeOffset,UpdateOrderSigner> CreateNetworkSigner() => now =>
        UpdateOrderSigner.Open(orderSignerCertificateSha256 ?? throw new InvalidDataException("Signataire réseau absent"),catalogKey,now);

    public static UpdateStoreBootstrap? FromEnvironment(LabSettings settings, bool initialize = false)
        => FromMode(settings, Environment.GetEnvironmentVariable("KVPN_LAB_UPDATE_STORE"), initialize);

    internal static UpdateStoreBootstrap? FromMode(LabSettings settings, string? mode, bool initialize = false)
    {
        if (mode is null && !initialize) return null;
        if (mode != "LAB_ONLY") throw new InvalidDataException("Activation LAB_ONLY explicite requise.");
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "DEV", "Update");
        return Open(root, settings.Organization, initialize, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile);
    }

    internal static string V212Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "V212UpdateLabKvpV12", "Update");
    internal static UpdateStoreBootstrap OpenV212(string organization, bool initialize = false) =>
        Open(V212Root, organization, initialize, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile);

    internal static UpdateStoreBootstrap Open(string root, string organization, bool initialize, Action<string> checkDirectory, Action<string> checkFile, bool initializeInventory = false, string expectedMode = "LAB_ONLY")
    {
        checkDirectory(root);
        string configPath = Path.Combine(root, "update-config.json"), storePath = Path.Combine(root, "store");
        checkDirectory(storePath); checkFile(configPath);
        byte[] bytes;
        using (var input = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length is <= 0 or > 8192) throw new InvalidDataException("Configuration de stockage invalide.");
            using var output = new MemoryStream(); input.CopyTo(output); bytes = output.ToArray();
        }
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
        UpdateStore.NoDuplicates(json.RootElement);
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 4 };
        var config = json.Deserialize<UpdateBootstrapConfig>(options) ?? throw new InvalidDataException("Configuration absente.");
        if (config.Schema != "kermaria-update-store-v1" || config.Mode != expectedMode || expectedMode is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE") || !LabSettings.ValidId(organization) || config.Organization != organization)
            throw new InvalidDataException("Configuration LAB_ONLY ou organisation invalide.");
        if (config.AuthenticodeSignerSha256 is not null && !UpdateStore.ValidSigner(config.AuthenticodeSignerSha256))
            throw new InvalidDataException("Pin Authenticode invalide.");
        if (config.OrderSignerCertificateSha256 is not null && !UpdateStore.ValidSigner(config.OrderSignerCertificateSha256))
            throw new InvalidDataException("Pin du signataire d'ordre invalide.");
        if (config.EnableRenewal && config.OrderSignerCertificateSha256 is null) throw new InvalidDataException("Signataire de renouvellement absent.");
        var catalogKey = ReadKey(config.CatalogPublicKey);
        ECDsa? packageKey = null;
        try
        {
            packageKey = ReadKey(config.PackagePublicKey);
            var binding = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new {
                config.Organization, catalog = Convert.ToBase64String(catalogKey.ExportSubjectPublicKeyInfo()),
                package = Convert.ToBase64String(packageKey.ExportSubjectPublicKeyInfo()) })));
            var configHash = SHA256.HashData(bytes);
            string bindingPath = Path.Combine(root, "store.binding");
            if (initialize)
            {
                if (File.Exists(Path.Combine(storePath, "update-store.v1.json"))) throw new InvalidDataException("État déjà présent.");
                using (var output = new FileStream(bindingPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                { output.Write(Encoding.ASCII.GetBytes(binding)); output.Flush(true); }
            }
            void CheckContext(string path)
            {
                checkDirectory(root); checkDirectory(storePath); checkFile(configPath); checkFile(bindingPath);
                using var configFile = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                using var bindingFile = new FileStream(bindingPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (configFile.Length is <= 0 or > 8192 || bindingFile.Length != 64 ||
                    !CryptographicOperations.FixedTimeEquals(SHA256.HashData(configFile), configHash))
                    throw new InvalidDataException("Configuration ou liaison modifiée.");
                using var bindingReader = new StreamReader(bindingFile, Encoding.ASCII);
                if (bindingReader.ReadToEnd() != binding) throw new InvalidDataException("Configuration ou liaison modifiée.");
            }
            CheckContext(storePath);
            var store = new UpdateStore(storePath, catalogKey, packageKey, initialize, CheckContext, checkFile, config.AuthenticodeSignerSha256);
            try {
                var machineJournal = new UpdateMachineJournal(storePath, catalogKey, initialize, CheckContext, checkFile);
                try {
                    var inventoryPath = Path.Combine(storePath, "machine-inventory.v1.json");
                    var inventory = initialize || initializeInventory || File.Exists(inventoryPath)
                        ? new MachineInventoryStore(storePath, initialize || initializeInventory, CheckContext, checkFile) : null;
                    return new(store, machineJournal, inventory, catalogKey, packageKey, config.OrderSignerCertificateSha256) { enableRenewal = config.EnableRenewal };
                } catch { machineJournal.Dispose(); throw; }
            } catch { store.Dispose(); throw; }
        }
        catch { catalogKey.Dispose(); packageKey?.Dispose(); throw; }
    }

    internal static void InitializeInventory(LabSettings settings)
    {
        if (Environment.GetEnvironmentVariable("KVPN_LAB_UPDATE_STORE") != "LAB_ONLY") throw new InvalidDataException("Activation LAB_ONLY requise.");
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "DEV", "Update");
        using var bootstrap = Open(root, settings.Organization, false, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile, initializeInventory: true);
    }

    private static ECDsa ReadKey(string encoded)
    {
        if (encoded is null || encoded.Length is < 1 or > 1024) throw new InvalidDataException("Clé publique absente.");
        byte[] bytes;
        try { bytes = Convert.FromBase64String(encoded); }
        catch (FormatException e) { throw new InvalidDataException("Clé publique invalide.", e); }
        if (Convert.ToBase64String(bytes) != encoded) throw new InvalidDataException("Clé non canonique.");
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(bytes, out var read);
            if (read != bytes.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new InvalidDataException("Clé publique P-256 requise.");
            return key;
        }
        catch { key.Dispose(); throw; }
    }
    public void Dispose() { Inventory?.Dispose(); MachineJournal.Dispose(); Store.Dispose(); catalogKey.Dispose(); packageKey.Dispose(); }
}
