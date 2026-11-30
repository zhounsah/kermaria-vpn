using System.Security.Principal;
using Kermaria.NativeGateway.Policy;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

/// <summary>Verifies or removes the native gateway's recorded persistent WFP baseline.</summary>
public static class NativeGatewayMsiCleanup
{
    /// <remarks>The caller must stop the gateway service and establish ownership of the state directory.</remarks>
    public static void VerifyOrPurge(string stateDirectory, bool purge)
    {
        if (!OperatingSystem.IsWindows())
            throw new UnauthorizedAccessException("Windows SYSTEM is required.");
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException("Windows SYSTEM is required.");
        HostStateSecurity.PrivatePath(stateDirectory, true);

        string intentPath = Path.Combine(stateDirectory, "host-wfp-intent.json");
        string receiptPath = Path.Combine(stateDirectory, "host-wfp-receipt.json");
        bool hasIntent = Exists(intentPath);
        bool hasReceipt = Exists(receiptPath);
        if (!hasIntent && !hasReceipt) return;
        if (hasIntent != hasReceipt)
            throw new InvalidDataException("The native WFP intent and receipt are incomplete.");

        HostStateSecurity.PrivatePath(intentPath, false);
        HostStateSecurity.PrivatePath(receiptPath, false);
        // Keep both documents open against replacement during inspection and purge.
        using var intentFile = new FileStream(intentPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var receiptFile = new FileStream(receiptPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var intent = StrictJson.Read<HostWfpIntent>(ReadBounded(intentFile));
        var stored = StrictJson.Read<HostWfpReceipt>(ReadBounded(receiptFile));
        Validate(intent, stored);

        WfpPolicyStatus status = RetainedWfpBackend.Inspect(stored.Receipt);
        if (AllAbsent(status)) return;
        if (!status.BaselineIntact)
            throw new InvalidDataException("The recorded native WFP baseline is partial or changed.");
        if (!purge) return;

        RetainedWfpBackend.PurgeBaseline(stored.Receipt, new SystemHostAuthorization());
        if (!AllAbsent(RetainedWfpBackend.Inspect(stored.Receipt)))
            throw new InvalidOperationException("Native WFP baseline removal was not confirmed.");
    }

    private static bool Exists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static byte[] ReadBounded(FileStream file)
    {
        if (file.Length is <= 0 or > 131072) throw new InvalidDataException("Native WFP document is out of bounds.");
        byte[] bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1) throw new InvalidDataException("Native WFP document changed while reading.");
        return bytes;
    }

    internal static void Validate(HostWfpIntent intent, HostWfpReceipt stored)
    {
        WfpBaselineReceipt? receipt = stored.Receipt;
        if (intent.Schema != "kermaria-native-host-wfp-intent-v1" ||
            stored.Schema != "kermaria-native-host-wfp-receipt-v1" ||
            !ManagedNativeContract.Hash(intent.ConfigDigest) ||
            !string.Equals(intent.ConfigDigest, stored.ConfigDigest, StringComparison.Ordinal) ||
            intent.Provider == Guid.Empty || intent.Sublayer == Guid.Empty || intent.Provider == intent.Sublayer ||
            receipt is null || receipt.Provider != intent.Provider || receipt.Sublayer != intent.Sublayer ||
            !ManagedNativeContract.Hash(receipt.ProviderFingerprint) || !ManagedNativeContract.Hash(receipt.SublayerFingerprint) ||
            receipt.Filters is not { Length: > 0 } ||
            receipt.Filters.Any(f => f is null || f.Key == Guid.Empty || f.Key == intent.Provider || f.Key == intent.Sublayer ||
                f.Id == 0 || !ManagedNativeContract.Hash(f.Fingerprint) || !ManagedNativeContract.Hash(f.SecurityFingerprint)) ||
            receipt.Filters.Select(f => f.Key).Distinct().Count() != receipt.Filters.Length ||
            receipt.Filters.Select(f => f.Id).Distinct().Count() != receipt.Filters.Length)
            throw new InvalidDataException("The native WFP intent and receipt do not match.");
    }

    internal static bool AllAbsent(WfpPolicyStatus status) =>
        !status.ProviderPresent && !status.SublayerPresent && status.Filters.All(filter => !filter.Present);
}
