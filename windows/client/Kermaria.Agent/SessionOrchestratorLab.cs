using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// LAB_ONLY. This is a locally supplied authorization profile. It must itself
// be provisioned through a trusted channel; comparing it is not authorization
// from the server and does not activate the kernel data plane.
internal sealed class AuthorizedSessionProfileLab
{
    private readonly byte[] instanceId, mac;
    internal ulong Luid { get; }
    internal string Organization { get; }
    internal string Hub { get; }
    internal ReadOnlySpan<byte> InstanceId => instanceId;
    internal ReadOnlySpan<byte> Mac => mac;

    internal AuthorizedSessionProfileLab(ulong luid, byte[] instanceId, byte[] mac, string organization, string hub)
    {
        ArgumentNullException.ThrowIfNull(instanceId);
        ArgumentNullException.ThrowIfNull(mac);
        if (luid == 0 || instanceId.Length != 16 || instanceId.All(b => b == 0) ||
            mac.Length != 6 || (mac[0] & 3) != 2) throw new ArgumentException("Identité du profil invalide");
        _ = QuicAdmissionLab.Request(organization, hub);
        Luid = luid; this.instanceId = (byte[])instanceId.Clone(); this.mac = (byte[])mac.Clone();
        Organization = organization; Hub = hub;
    }
    internal bool Matches(DriverIdentityLab identity) => identity.Luid == Luid && identity.Generation != 0 &&
        identity.InstanceId.Span.SequenceEqual(instanceId) && identity.Mac.Span.SequenceEqual(mac);
}

// KVK1's 16-byte organization field has no security meaning on its own.
// This stable namespace-separated label is NOT an activation format, a MAC,
// or a substitute for a signed server binding. Kernel/server agreement remains
// required before it can be used in data IOCTLs.
internal static class OrganizationTagLab
{
    internal static byte[] ForId(string organization)
    {
        _ = QuicAdmissionLab.Request(organization, "tag");
        var bytes = Encoding.ASCII.GetBytes("KermariaVPN/KVK1/organization/v1\0" + organization);
        return SHA256.HashData(bytes)[..16];
    }
}

internal interface ISessionControlLab : IDisposable
{
    void VerifyCapabilities();
    DriverIdentityLab QueryIdentity(ulong luid);
    DriverIdentityLab BindIdentity(ulong luid);
    void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl);
    void RevokeLease(SessionLeaseProtocolLab proposal);
}

internal sealed class SessionControlLab(DriverControlLab control) : ISessionControlLab
{
    public void VerifyCapabilities() => control.VerifyCapabilities();
    public DriverIdentityLab QueryIdentity(ulong luid) => control.QueryIdentity(luid);
    public DriverIdentityLab BindIdentity(ulong luid) => control.BindIdentity(luid);
    public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl) => control.ActivateLease(proposal, ttl);
    public void RevokeLease(SessionLeaseProtocolLab proposal) => control.RevokeLease(proposal);
    public void Dispose() => control.Dispose();
}

internal enum SessionResultLab { DriverDataUnavailable }

// This preparatory path opens only the control device. It always releases both
// resources after the verified admission and never reports a connected VPN.
// DeviceIoControl calls are synchronous; cancellation is checked immediately
// before and after them, not while a driver call is blocked.
internal static class SessionOrchestratorLab
{
    internal static Task<SessionResultLab> RunAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, CancellationToken token) =>
        RunCoreAsync(profile, options, () => new SessionControlLab(DriverControlLab.Open()),
            async (config, cancellation) => await QuicTransportLab.ConnectAsync(config, cancellation).ConfigureAwait(false), token);

    internal static async Task<SessionResultLab> RunCoreAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, Func<ISessionControlLab> openControl,
        Func<QuicTransportOptionsLab, CancellationToken, Task<IAsyncDisposable>> connect,
        CancellationToken token, Action<SessionLeaseProtocolLab>? observePreparedLease = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(openControl);
        ArgumentNullException.ThrowIfNull(connect);
        if (options.Binding is null || options.Binding.Organization != profile.Organization || options.Binding.Hub != profile.Hub)
            throw new InvalidDataException("Périmètre du profil incohérent");
        token.ThrowIfCancellationRequested();
        ISessionControlLab? control = null;
        IAsyncDisposable? transport = null;
        SessionLeaseProtocolLab? proposal = null;
        var activated = false;
        try
        {
            control = openControl() ?? throw new InvalidOperationException("Contrôle pilote absent");
            token.ThrowIfCancellationRequested();
            control.VerifyCapabilities();
            token.ThrowIfCancellationRequested();
            var before = control.QueryIdentity(profile.Luid);
            token.ThrowIfCancellationRequested();
            if (!profile.Matches(before)) throw new InvalidDataException("Identité PnP ou MAC non autorisée");
            var bound = control.BindIdentity(profile.Luid);
            token.ThrowIfCancellationRequested();
            if (!profile.Matches(bound) || before.Generation != bound.Generation ||
                !before.InstanceId.Span.SequenceEqual(bound.InstanceId.Span) || !before.Mac.Span.SequenceEqual(bound.Mac.Span))
                throw new InvalidDataException("Instance modifiée pendant la réservation");
            var binding = new FrameBridgeBinding(Convert.ToHexString(bound.InstanceId.Span), profile.Organization,
                profile.Hub, Guid.NewGuid().ToString("N"), bound.Generation);
            transport = await connect(options with { Binding = binding }, token).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Transport admis absent");
            token.ThrowIfCancellationRequested();
            // Only prepare the local proposal after the connector has completed
            // double admission. It cannot issue an activation or data IOCTL.
            proposal = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, bound);
            observePreparedLease?.Invoke(proposal);
            token.ThrowIfCancellationRequested();
            control.ActivateLease(proposal, SessionLeaseProtocolLab.MinimumTtl);
            activated = true;
            token.ThrowIfCancellationRequested();
            // TX/RX have no usable capability or activation in this build.
            return SessionResultLab.DriverDataUnavailable;
        }
        finally
        {
            // A successful lease is explicitly revoked; on an ambiguous or
            // failed IOCTL, closing the file is the kernel's fallback cleanup.
            // No data IOCTLs can be in flight in this preparatory path.
            try { if (activated && proposal is not null) control?.RevokeLease(proposal); }
            finally
            {
                proposal?.Dispose();
                try { control?.Dispose(); }
                finally { if (transport is not null) await transport.DisposeAsync().ConfigureAwait(false); }
            }
        }
    }
}
