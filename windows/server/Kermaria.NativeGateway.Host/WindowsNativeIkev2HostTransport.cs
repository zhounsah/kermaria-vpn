using System.Net;
using System.Net.NetworkInformation;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

/// <summary>Certificate IKEv2 over the dedicated daemon's Wintun interface.</summary>
internal sealed class WindowsNativeIkev2HostTransport : INativeHostTransport
{
    private readonly NativeGatewayRuntimeConfig config;
    private readonly WindowsIpsecRegistration registration;
    private readonly HostLedger ledger;
    private readonly WindowsIpsecLeaseController controller;
    private readonly WindowsIpsecDaemonScope daemon;
    private readonly IPAddress gateway, client;
    private readonly TimeProvider clock;
    private Holder? active;
    private bool disposed;

    internal WindowsNativeIkev2HostTransport(NativeGatewayRuntimeConfig config, WindowsIpsecRegistration registration,
        HostLedger ledger, TimeProvider? clock = null)
    {
        if (!registration.Ikev2ManagedProvider || registration.CreateWintunPerLease)
            throw new InvalidDataException("The IKEv2 daemon must own the registered Wintun adapter.");
        this.config = config;
        this.registration = registration;
        this.ledger = ledger;
        this.clock = clock ?? TimeProvider.System;
        gateway = IPAddress.Parse(config.RasGatewayIp);
        client = IPAddress.Parse(config.RasFirstClientIp);
        controller = new(registration.ControllerExecutable, registration.ControllerSha256, registration.ViciSocket);
        controller.EnsureReady();
        daemon = new(registration, IPAddress.Parse(config.PhysicalAddress));
        try { EnsureRuntimeReady(); }
        catch { daemon.Dispose(); throw; }
    }

    public void EnsureRuntimeReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        daemon.EnsureReady();
        ReadAdapter();
    }

    public void ValidateOpenContext(NativeBackendContext context)
    {
        if (context.Protocol != "ikev2") throw new UnauthorizedAccessException("The dedicated provider only accepts IKEv2.");
        _ = registration.Resolve(context, config);
    }

    public async Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context, CancellationToken token)
    {
        EnsureRuntimeReady();
        if (active is not null || context.Protocol != "ikev2") throw new UnauthorizedAccessException("The IKEv2 provider is occupied or out of scope.");
        var profile = registration.Resolve(context, config);
        var adapter = ReadAdapter();
        EnsureUnusedAddresses();
        var route = await WindowsL2tpDataPath.PrepareOwnedRouteAsync(adapter.Index, registration.WintunInterfaceId,
            registration.WintunName, gateway, client, new SystemHostAuthorization(), token).ConfigureAwait(false);
        try
        {
            await controller.StageAsync(context.LeaseId, context.Protocol, profile, token).ConfigureAwait(false);
        }
        catch (Exception failure)
        {
            var errors = new List<Exception> { failure };
            try { await controller.CloseAsync(context.LeaseId, context.Protocol, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception cleanup) { errors.Add(cleanup); }
            try { route.Dispose(); }
            catch (Exception cleanup) { errors.Add(cleanup); }
            if (errors.Count > 1) throw new AggregateException("IKEv2 stage cleanup not confirmed.", errors);
            throw;
        }
        var holder = new Holder(context, profile, adapter, route);
        active = holder;
        return new(holder, new(config.RasGatewayIp, config.RasPoolPrefix, config.RasFirstClientIp, 500,
            config.ServerCertificateThumbprint, null, null, null, []));
    }

    public async Task<NativeHostCryptoBinding?> ObserveAsync(object value, string? nativeClientIp, CancellationToken token)
    {
        var holder = Own(value);
        if (nativeClientIp is not null && nativeClientIp != config.RasFirstClientIp)
            throw new UnauthorizedAccessException("IKEv2 client address differs from the reserved address.");
        VerifyRoute(holder);
        var crypto = await ReadAssociationAsync(holder, token).ConfigureAwait(false);
        if (holder.Crypto is null)
        {
            if (crypto is null) return null;
            // WFP's retained deny rules already cover the pool. HostCoordinator installs
            // only the mTLS control permit after this association has been confirmed.
            await ArmAsync(holder, crypto, holder.Context.ExpiresAt, token).ConfigureAwait(false);
        }
        else if (crypto != holder.Crypto || clock.GetTimestamp() >= holder.ArmDeadline)
        {
            throw new UnauthorizedAccessException("The armed IKEv2 association changed or expired.");
        }
        VerifyRoute(holder);
        var association = holder.Crypto!;
        string identity = FormattableString.Invariant(
            $"vici:{association.IkeId}:{association.RequestId}:{association.InboundSpi}:{association.OutboundSpi}");
        return new(holder.Context.LeaseId, config.RasFirstClientIp, config.RasGatewayIp, holder.Adapter.Luid,
            registration.WintunInterfaceId, "ikev2", identity, true, true, clock.GetUtcNow(), UsesWintun: true);
    }

    public async Task ConfirmAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        var holder = Own(value);
        await UpdateAsync(holder, activeContext, binding, token).ConfigureAwait(false);
        if (HostInterfaceIdentity.EnableOwnedForwarding(binding)) holder.ChangedForwarding = binding;
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
    }

    public async Task RenewAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        var holder = Own(value);
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
        await UpdateAsync(holder, activeContext, binding, token).ConfigureAwait(false);
    }

    private async Task UpdateAsync(Holder holder, NativeBackendContext context, NativeHostCryptoBinding binding, CancellationToken token)
    {
        if (holder.Crypto is null || holder.Context.LeaseId != context.LeaseId || context.Protocol != "ikev2" ||
            binding.LeaseId != context.LeaseId || !binding.UsesWintun || !binding.Authenticated ||
            binding.InterfaceGuid != registration.WintunInterfaceId || binding.InterfaceLuid != holder.Adapter.Luid)
            throw new UnauthorizedAccessException("IKEv2 confirmation does not match the owned transport.");
        VerifyRoute(holder);
        await ArmAsync(holder, holder.Crypto, context.ExpiresAt, token).ConfigureAwait(false);
    }

    private async Task ArmAsync(Holder holder, WindowsIpsecToolReply expected, DateTimeOffset expiresAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ulong next = ledger.ReserveIkev2Generation(holder.Context.LeaseId);
        // The helper may spend its invocation budget before sending the relative TTL.
        long startedAt = clock.GetTimestamp();
        var remaining = expiresAt - clock.GetUtcNow() - WindowsIpsecLeaseController.InvocationTimeout;
        if (remaining < TimeSpan.FromMilliseconds(1) || remaining > TimeSpan.FromSeconds(120))
            throw new UnauthorizedAccessException("The remaining IKEv2 authorization cannot cover an arm invocation.");
        holder.Prior = holder.Generation;
        holder.Generation = next;
        uint duration = (uint)remaining.TotalMilliseconds;
        await controller.ArmAsync(holder.Context.LeaseId, holder.Profile, next, duration, token).ConfigureAwait(false);
        holder.Prior = 0;
        holder.ArmDeadline = checked(startedAt + ((long)duration * clock.TimestampFrequency / 1000));
        if (await ReadAssociationAsync(holder, token).ConfigureAwait(false) != expected || clock.GetTimestamp() >= holder.ArmDeadline)
            throw new UnauthorizedAccessException("The IKEv2 association did not remain stable while arming the transport.");
        holder.Crypto = expected;
    }

    private Task<WindowsIpsecToolReply?> ReadAssociationAsync(Holder holder, CancellationToken token) =>
        controller.ObserveAsync(holder.Context.LeaseId, "ikev2", holder.Profile, token);

    public async Task CloseAsync(object value, CancellationToken token)
    {
        var holder = Own(value);
        var errors = new List<Exception>();
        try { await DisarmAsync(holder, token).ConfigureAwait(false); }
        catch (Exception failure) { errors.Add(failure); }
        if (!holder.StageClosed)
        {
            try
            {
                await controller.CloseAsync(holder.Context.LeaseId, "ikev2", token).ConfigureAwait(false);
                holder.StageClosed = true;
            }
            catch (Exception failure) { errors.Add(failure); }
        }
        if (holder.ChangedForwarding is { } changed)
        {
            try
            {
                HostInterfaceIdentity.RestoreWintunForwarding(changed);
                holder.ChangedForwarding = null;
            }
            catch (Exception failure) { errors.Add(failure); }
        }
        try
        {
            holder.Route?.Dispose();
            holder.Route = null;
            await WaitForRouteRemovalAsync(token).ConfigureAwait(false);
        }
        catch (Exception failure) { errors.Add(failure); }
        if (errors.Count != 0) throw new AggregateException("IKEv2 cleanup was not confirmed.", errors);
        active = null;
    }

    private async Task DisarmAsync(Holder holder, CancellationToken token)
    {
        if (holder.Generation == 0) return;
        try { await controller.DisarmAsync(holder.Generation, token).ConfigureAwait(false); }
        catch (IOException first) when (holder.Prior != 0)
        {
            try { await controller.DisarmAsync(holder.Prior, token).ConfigureAwait(false); }
            catch (Exception previous) { throw new AggregateException("Neither IKEv2 generation was revoked.", first, previous); }
        }
        holder.Generation = holder.Prior = 0;
    }

    private async Task WaitForRouteRemovalAsync(CancellationToken token)
    {
        for (int attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try { EnsureUnusedAddresses(); return; }
            catch (UnauthorizedAccessException) when (attempt < 29) { await Task.Delay(100, token).ConfigureAwait(false); }
        }
    }

    private void EnsureUnusedAddresses()
    {
        if (NetworkInterface.GetAllNetworkInterfaces().Any(adapter => adapter.GetIPProperties().UnicastAddresses
                .Any(address => address.Address.Equals(gateway) || address.Address.Equals(client))))
            throw new UnauthorizedAccessException("A reserved IKEv2 tunnel address already exists.");
        HostInterfaceIdentity.EnsurePeerRoute(client);
    }

    private Adapter ReadAdapter(bool requireLeaseAddress = false)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
            Guid.TryParse(item.Id, out var guid) && guid == registration.WintunInterfaceId && item.Name == registration.WintunName);
        int index = adapter?.GetIPProperties().GetIPv4Properties()?.Index ?? 0;
        if (index <= 0 || adapter!.OperationalStatus != OperationalStatus.Up)
            throw new UnauthorizedAccessException("The daemon-owned Wintun adapter is not ready.");
        if (requireLeaseAddress && !adapter.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(gateway) &&
            address.PrefixLength == 32 && address.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred))
            throw new UnauthorizedAccessException("The IKEv2 gateway address is no longer owned by Wintun.");
        HostInterfaceIdentity.VerifyWintun(registration.WintunInterfaceId);
        return new((uint)index, HostInterfaceIdentity.ReadLuid(registration.WintunInterfaceId));
    }

    private void VerifyRoute(Holder holder)
    {
        if (ReadAdapter(requireLeaseAddress: true) != holder.Adapter) throw new UnauthorizedAccessException("The IKEv2 Wintun interface changed.");
        HostInterfaceIdentity.EnsurePeerRoute(client, holder.Adapter.Index);
    }

    private Holder Own(object value) => value is Holder holder && ReferenceEquals(active, holder)
        ? holder : throw new UnauthorizedAccessException("The native IKEv2 lease is not owned.");

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true;
        try { if (active is { } holder) await CloseAsync(holder, CancellationToken.None).ConfigureAwait(false); }
        finally { daemon.Dispose(); }
    }

    private sealed record Adapter(uint Index, ulong Luid);

    private sealed class Holder(NativeBackendContext context, WindowsIpsecProfile profile, Adapter adapter, IDisposable route)
    {
        internal NativeBackendContext Context { get; } = context;
        internal WindowsIpsecProfile Profile { get; } = profile;
        internal Adapter Adapter { get; } = adapter;
        internal IDisposable? Route { get; set; } = route;
        internal WindowsIpsecToolReply? Crypto { get; set; }
        internal ulong Generation { get; set; }
        internal ulong Prior { get; set; }
        internal long ArmDeadline { get; set; }
        internal NativeHostCryptoBinding? ChangedForwarding { get; set; }
        internal bool StageClosed { get; set; }
    }
}
