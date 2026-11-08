using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record OperatorRepairReceipt(string Schema, string DeploymentId, string Version, string PackageSha256,
    string ProductCode, int ExitCode, string ProfileSha256, string LogSha256);

// An explicit local MSI repair is not an automatic update. The polling service
// independently verifies the repaired installation before reporting its result.
internal static class ActiveRepairVerification
{
    internal static async Task<bool> VerifyAndReleaseAsync(string staging, Deployment order, CancellationToken token)
    {
        string receiptPath = Path.Combine(staging,"operator-repair.v1.json");
        if (!File.Exists(receiptPath)) return false;
        ProtectedDirectory.Check(staging); ProtectedDirectory.CheckFile(receiptPath);
        OperatorRepairReceipt receipt;
        using (var input = new FileStream(receiptPath,FileMode.Open,FileAccess.Read,FileShare.Read)) {
            if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Reçu de réparation invalide");
            using var document = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(document.RootElement);
            receipt = document.Deserialize<OperatorRepairReceipt>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
            { UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true }) ?? throw new InvalidDataException("Reçu de réparation absent");
        }
        if (receipt.DeploymentId != order.DeploymentId) return false;
        if (receipt.Schema != "kermaria-operator-msi-repair-v1" || receipt.ExitCode != 0 || receipt.Version != order.Version ||
            !string.Equals(receipt.PackageSha256,order.Package.Sha256,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Réparation non liée à l'ordre");
        string profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"KermariaVpnL3Active","profiles.json");
        foreach (var item in new[] {(Path:profile,Hash:receipt.ProfileSha256),(Path:Path.Combine(staging,"operator-repair.log"),Hash:receipt.LogSha256)}) {
            ProtectedDirectory.CheckFile(item.Path);
            using var input = new FileStream(item.Path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input),Convert.FromHexString(item.Hash))) throw new InvalidDataException("Preuve de réparation modifiée");
        }
        var installed = WindowsInstallerInventory.Installed(UpdateProductProfile.Active);
        if (!string.Equals(installed.ProductCode,receipt.ProductCode,StringComparison.OrdinalIgnoreCase) ||
            UpdateResults.InspectHealth(staging,order,UpdateProductProfile.Active) != InstallationHealth.Verified) return false;
        string root = Path.GetDirectoryName(staging)!;
        var config = UpdateServiceConfiguration.Load(root);
        string product = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),UpdateProductProfile.Active.InstallDirectory);
        foreach (string relative in new[] {"Kermaria.L3Active.Client.exe",@"service\Kermaria.Agent.exe",@"updater\Kermaria.Update.Service.exe"}) {
            string path=Path.Combine(product,relative); ProtectedDirectory.CheckFile(path);
            using var file = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            Authenticode.Verify(path,file,config.CodeSignerCertificateSha256);
        }
        var status = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus",token,true);
        if (status.State != "Idle") return false;
        if (status.Result == "maintenance") _ = await ActiveMaintenanceControl.SendAsync("MaintenanceExit",token);
        return true;
    }
}
