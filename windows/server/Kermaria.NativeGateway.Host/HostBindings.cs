using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Policy;

namespace Kermaria.NativeGateway.Host;

public static class NativeHostLimits { public const int CandidateGlobalLeases = 1; public const int CandidateWireGuardPeers = 1; }

public sealed record NativeHostCryptoBinding(Guid LeaseId, string ClientIp, string PeerIp, ulong InterfaceLuid,
    Guid InterfaceGuid, string Protocol, string ActualCryptoIdentity, bool Authenticated, bool CreatedAfterStage, DateTimeOffset ObservedAt,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    bool UsesWintun = false)
{
    [System.Text.Json.Serialization.JsonIgnore]
    internal OpenVpnPeerEvidence? OpenVpnPeer { get; init; }
}
public sealed record NativeHostTransportOpen(object Holder, NativeBackendStage Stage);
/// <summary>Seul un fournisseur natif détenteur des ressources peut implémenter cette frontière ; jamais un corps HTTP.</summary>
public interface INativeHostTransport : IAsyncDisposable
{
    void EnsureRuntimeReady();
    void ValidateOpenContext(NativeBackendContext context) { }
    Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context, CancellationToken token);
    Task<NativeHostCryptoBinding?> ObserveAsync(object holder, string? nativeClientIp, CancellationToken token);
    Task ConfirmAsync(object holder, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token);
    Task RenewAsync(object holder, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token);
    Task CloseAsync(object holder, CancellationToken token);
}
// The Community process must remain held at client-auth until the Host
// has checked the actual bootstrap filter for this exact lease/interface.
internal interface IOpenVpnBootstrapTransport
{
    Task AcknowledgeBootstrapAsync(object holder, NativeHostCryptoBinding proof,
        Action verifyEffectiveBootstrap, CancellationToken token);
}
internal interface IHostAdmission : IDisposable
{
    void EnsureIntact();
    void EnsureLease(IDisposable lease);
    IDisposable Bootstrap(NativeHostCryptoBinding binding, IServerBootstrapAuthorization authorization, TimeSpan lifetime);
    IDisposable Permit(NativeHostCryptoBinding binding, NativeBackendContext context, IServerPeerAuthorization authorization, TimeSpan lifetime);
}
