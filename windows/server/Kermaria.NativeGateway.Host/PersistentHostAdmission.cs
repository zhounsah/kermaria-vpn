using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Policy;

namespace Kermaria.NativeGateway.Host;

internal sealed record HostWfpIntent(string Schema, string ConfigDigest, Guid Provider, Guid Sublayer);
internal sealed record HostWfpReceipt(string Schema, string ConfigDigest, WfpBaselineReceipt Receipt);
internal sealed class PersistentHostAdmission : IHostAdmission
{
    private readonly RetainedWfpBackend backend;
    private readonly NativeGatewayRuntimeConfig config;
    internal PersistentHostAdmission(NativeGatewayRuntimeConfig config, IHostLedgerStore store, string configDigest, Action verifyNoExistingPpp, bool requirePrepared = false)
    {
        this.config = config;
        var plan = HostConfiguration.Plan(config);
        bool blockPppIpv6 = HostConfiguration.UsesRras(config);
        bool hasIntent = store.Exists("host-wfp-intent.json"), hasReceipt = store.Exists("host-wfp-receipt.json");
        if (hasIntent != hasReceipt) throw new InvalidDataException("Intention/reçu WFP partiels : baseline conservée, récupération explicite requise.");
        if (!hasReceipt && requirePrepared)
            throw new InvalidOperationException("Préparez la baseline WFP avec --prepare-baseline avant de démarrer la passerelle native.");
        var authorization = new SystemHostAuthorization();
        if (hasReceipt)
        {
            var intent = Read<HostWfpIntent>(store.Read("host-wfp-intent.json"));
            var receipt = Read<HostWfpReceipt>(store.Read("host-wfp-receipt.json"));
            if (intent.Schema != "kermaria-native-host-wfp-intent-v1" || receipt.Schema != "kermaria-native-host-wfp-receipt-v1" || intent.ConfigDigest != configDigest || receipt.ConfigDigest != configDigest || intent.Provider != receipt.Receipt.Provider || intent.Sublayer != receipt.Receipt.Sublayer || !AcceptFilterCount(config, plan.Baseline.Count, receipt.Receipt.Filters.Length))
                throw new InvalidDataException("Propriété WFP/version de baseline refusée.");
            backend = RetainedWfpBackend.AttachExisting(plan, receipt.Receipt, authorization);
        }
        else
        {
            verifyNoExistingPpp();
            var intent = new HostWfpIntent("kermaria-native-host-wfp-intent-v1", configDigest, Guid.NewGuid(), Guid.NewGuid());
            store.Write("host-wfp-intent.json", JsonSerializer.SerializeToUtf8Bytes(intent, ManagedNativeContract.Json));
            backend = RetainedWfpBackend.CreateBaseline(plan, intent.Provider, intent.Sublayer, authorization, blockPppIpv6);
            // Crash avant écriture : l'intention seule provoque un refus au prochain démarrage, pas une adoption/reset.
            store.Write("host-wfp-receipt.json", JsonSerializer.SerializeToUtf8Bytes(new HostWfpReceipt("kermaria-native-host-wfp-receipt-v1", configDigest, backend.Receipt), ManagedNativeContract.Json));
        }
        EnsureIntact();
    }
    internal static bool AcceptFilterCount(NativeGatewayRuntimeConfig config, int baseline, int count)
    {
        // An older WireGuard-only installation may still own the two PPP denies.
        // Reattach the complete receipt and verify all filters, never purge them on upgrade.
        if (HostConfiguration.WireGuardOnly(config) && HostConfiguration.HasRasPool(config) && count == baseline + 2) return true;
        return count == baseline + (HostConfiguration.UsesRras(config) ? 2 : 0);
    }

    private static T Read<T>(byte[] bytes)
    {
        if (bytes.Length > 131072) throw new InvalidDataException("Reçu hors limites.");
        using var doc = JsonDocument.Parse(bytes); StrictJson.NoDuplicates(doc.RootElement);
        return doc.Deserialize<T>(ManagedNativeContract.Json) ?? throw new InvalidDataException("Reçu vide.");
    }
    public void EnsureIntact() { if (!backend.ReadStatus().BaselineIntact) throw new UnauthorizedAccessException("Baseline native WFP absente ou modifiée."); }
    public void EnsureLease(IDisposable lease)
    {
        if(lease is not HostWfpPermit permit || permit.Completion.IsCompleted || permit.Failure is not null || RetainedWfpBackend.InspectFilters(permit.Filters).Any(f=>!f.Present||!f.Matches)) throw new UnauthorizedAccessException("Permission WFP effective perdue.");
    }
    private static NativePeerBinding Peer(NativeHostCryptoBinding binding, string certificate) => new(Ipv4Prefix.Parse(binding.ClientIp + "/32"), binding.InterfaceLuid, binding.Protocol == "openvpn"
            ? binding.OpenVpnPeer?.PeerCertificateSha256 ?? throw new UnauthorizedAccessException("Certificat pair OpenVPN absent.")
            : certificate);
    public IDisposable Bootstrap(NativeHostCryptoBinding binding, IServerBootstrapAuthorization authorization, TimeSpan lifetime)
    {
        if (authorization is not HostPeerAuthorization host) throw new UnauthorizedAccessException("Attestation Host requise.");
        return backend.Bootstrap(Peer(binding, host.Certificate), Ipv4Prefix.Parse(binding.PeerIp + "/32"), config.ControlPort, authorization, lifetime);
    }
    public IDisposable Permit(NativeHostCryptoBinding binding, NativeBackendContext context, IServerPeerAuthorization authorization, TimeSpan lifetime)
        => backend.Permit(Peer(binding, context.ClientCertificateSha256), context.AllowedPrefixes.Select(Ipv4Prefix.Parse), Ipv4Prefix.Parse(binding.PeerIp + "/32"), config.ControlPort, authorization, lifetime);
    public void Dispose() => backend.Dispose(); // Aucune purge : default-deny demeure après arrêt/crash.
}
internal sealed class SystemHostAuthorization : IServerAuthorization, Kermaria.NativeVpn.INativeAuthorization
{
    public void Check() { if (!OperatingSystem.IsWindows() || !System.Security.Principal.WindowsIdentity.GetCurrent().IsSystem) throw new UnauthorizedAccessException("SYSTEM requis."); }
}
internal sealed class HostPeerAuthorization(string certificate, Action check, Action<Ipv4Prefix, ulong, string> binding) : IServerBootstrapAuthorization
{
    internal string Certificate => certificate;
    public void Check() => check();
    public void CheckBinding(Ipv4Prefix client, ulong luid, string cert) { check(); binding(client, luid, cert); }
}
