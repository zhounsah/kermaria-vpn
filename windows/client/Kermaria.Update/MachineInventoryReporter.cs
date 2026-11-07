using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record InventoryState(int Format, string Binding, long Sequence, string EventId,
    string ProductVersion, string ProductCode, bool Acknowledged);

// The provisioned state is held under an exclusive lock by one updater process.
public sealed class MachineInventoryReporter : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 4
    };
    private readonly string directory, path, binding;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly FileStream lease;
    private InventoryState state;

    public static string Binding(string clientId, Uri origin, string certificateSha256)
    {
        if (clientId.Length is < 1 or > 128 || !clientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ||
            !origin.IsAbsoluteUri || origin.Scheme != Uri.UriSchemeHttps || origin.AbsolutePath != "/" ||
            origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            certificateSha256.Length != 64 || !certificateSha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Liaison d'inventaire invalide");
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            "KVP-MSI-INVENTORY-1\n" + clientId + "\n" + origin.GetLeftPart(UriPartial.Authority) + "\n" + certificateSha256.ToUpperInvariant())));
    }

    internal MachineInventoryReporter(string directory, string binding, Action<string> checkDirectory, Action<string> checkFile, bool initialize = false)
    {
        if (!Path.IsPathFullyQualified(directory) || binding.Length != 64 || !binding.All(Uri.IsHexDigit))
            throw new InvalidDataException("Chemin ou liaison d'inventaire invalide");
        this.directory = Path.GetFullPath(directory); this.binding = binding.ToUpperInvariant();
        this.checkDirectory = checkDirectory; this.checkFile = checkFile;
        checkDirectory(this.directory);
        path = Path.Combine(this.directory, "machine-inventory.v1.json");
        string lockPath = Path.Combine(this.directory, "machine-inventory.lock");
        if (File.Exists(lockPath)) checkFile(lockPath);
        lease = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try {
            checkFile(lockPath);
            if (initialize) {
                var initial = new InventoryState(1, this.binding, 0, "", "", "", true);
                using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                var bytes = JsonSerializer.SerializeToUtf8Bytes(initial, Json); output.Write(bytes); output.Flush(true);
            }
            state = Read();
        } catch { lease.Dispose(); throw; }
    }

    public static void Provision(string directory, string binding) =>
        new MachineInventoryReporter(directory, binding, ProtectedDirectory.Check, ProtectedDirectory.CheckFile, true).Dispose();

    private InventoryState Read()
    {
        checkDirectory(directory); checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 1024) throw new InvalidDataException("Journal d'inventaire invalide");
        using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 4 });
        UpdateMetadata.NoDuplicates(document.RootElement);
        var value = document.Deserialize<InventoryState>(Json) ?? throw new InvalidDataException("Journal d'inventaire absent");
        if (value.Format != 1 || value.Binding != binding || value.Sequence < 0 ||
            (value.Sequence == 0 ? value.EventId != "" || value.ProductVersion != "" || value.ProductCode != "" || !value.Acknowledged :
                !CanonicalId(value.EventId, "D") || value.ProductVersion is null ||
                !WindowsInstallerInventory.TryMsiVersion(value.ProductVersion, out _) || !CanonicalId(value.ProductCode, "B")))
            throw new InvalidDataException("Journal d'inventaire incohérent");
        return value;
    }

    private static bool CanonicalId(string? value, string format) => Guid.TryParseExact(value, format, out var id) && id != Guid.Empty &&
        value == (format == "B" ? id.ToString("B").ToUpperInvariant() : id.ToString("D"));

    private void Save(InventoryState next)
    {
        if (Read() != state) throw new InvalidDataException("Journal d'inventaire modifié hors processus");
        string temp = Path.Combine(directory, ".machine-inventory-" + Guid.NewGuid().ToString("N"));
        try {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
                var bytes = JsonSerializer.SerializeToUtf8Bytes(next, Json); output.Write(bytes); output.Flush(true);
            }
            checkFile(temp); checkDirectory(directory); checkFile(path);
            File.Move(temp, path, true); state = next;
        } finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    internal async Task<string> ReportAsync(HttpClient http, Uri origin, (string ProductCode, Version Version) installed, CancellationToken token)
    {
        var disk = Read();
        if (disk != state) throw new InvalidDataException("Journal d'inventaire modifié hors processus");
        string version = installed.Version.ToString(3);
        string productCode = installed.ProductCode.ToUpperInvariant();
        if (!WindowsInstallerInventory.TryMsiVersion(version, out _) || !CanonicalId(productCode, "B"))
            throw new InvalidDataException("Produit MSI invalide");
        // A changed installed MSI supersedes an unsent old observation. Same MSI retries exact bytes/key.
        if (state.Sequence == 0 || state.Acknowledged || state.ProductVersion != version || state.ProductCode != productCode) {
            if (state.Sequence == long.MaxValue) throw new InvalidDataException("Compteur d'inventaire épuisé");
            Save(new InventoryState(1, binding, state.Sequence + 1, Guid.NewGuid().ToString("D"), version, productCode, false));
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/machine/v1/updates/inventory"));
        request.Headers.Add("Idempotency-Key", state.EventId);
        request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(new {
            productVersion = state.ProductVersion, productCode = state.ProductCode, sequence = state.Sequence
        }));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        if (response.StatusCode != HttpStatusCode.OK) return "inventory_unavailable";
        Save(state with { Acknowledged = true });
        return "inventory_reported";
    }

    public void Dispose() => lease.Dispose();
}
