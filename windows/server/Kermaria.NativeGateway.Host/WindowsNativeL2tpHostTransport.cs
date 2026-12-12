using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;
using Kermaria.NativeGateway.Policy;
using Kermaria.NativeGateway.Transport;
using Kermaria.NativeGateway.Transport.L2tp;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

/// <summary>RRAS-free L2TP host transport backed by strongSwan, WFP and an owned Wintun adapter.</summary>
internal sealed class WindowsNativeL2tpHostTransport : INativeHostTransport
{
    private readonly NativeGatewayRuntimeConfig config;
    private readonly WindowsIpsecRegistration registration;
    private readonly WindowsIpsecLeaseController controller;
    private readonly WindowsIpsecDaemonScope daemon;
    private readonly IPAddress gateway;
    private readonly IPAddress assigned;
    private readonly int prefixLength;
    private readonly TimeProvider clock;
    private readonly WindowsL2tpResourceClaims claims = new();
    private Holder? active;
    private bool disposed;

    internal WindowsNativeL2tpHostTransport(NativeGatewayRuntimeConfig config, WindowsIpsecRegistration registration, TimeProvider? clock = null)
    {
        this.config = config;
        this.registration = registration;
        this.clock = clock ?? TimeProvider.System;
        gateway = IPAddress.Parse(config.RasGatewayIp);
        assigned = IPAddress.Parse(config.RasFirstClientIp);
        prefixLength = Ipv4Prefix.Parse(config.RasPoolPrefix).Length;
        controller = new(registration.ControllerExecutable, registration.ControllerSha256, registration.ViciSocket);
        controller.EnsureReady();
        HostStateSecurity.PrivatePath(registration.WintunLibrary, false);
        using var device = WintunDevice.Load(registration.WintunLibrary, registration.WintunSha256);
        daemon = new(registration, IPAddress.Parse(config.PhysicalAddress));
        try { EnsureRuntimeReady(); }
        catch { daemon.Dispose(); throw; }
    }

    public void EnsureRuntimeReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        daemon.EnsureReady();
        HostStateSecurity.PrivatePath(registration.WintunLibrary, false);
        if (!string.Equals(registration.WintunSha256, WintunDevice.OfficialAmd64Sha256, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("The Windows adapter driver is not the approved distribution.");
        if (registration.CreateWintunPerLease)
        {
            if (active is null)
                WindowsL2tpDataPath.EnsureNewAdapterScope(registration.WintunName, registration.WintunInterfaceId, gateway, assigned);
            return;
        }
        var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            Guid.TryParse(n.Id, out var id) && id == registration.WintunInterfaceId).ToArray();
        if (interfaces.Length != 1 ||
            !string.Equals(interfaces[0].Name, registration.WintunName, StringComparison.Ordinal) ||
            !interfaces[0].GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(gateway) && a.PrefixLength == prefixLength))
            throw new UnauthorizedAccessException("The approved Wintun endpoint is not provisioned.");
        HostInterfaceIdentity.VerifyWintun(registration.WintunInterfaceId);
    }

    public void ValidateOpenContext(NativeBackendContext context)
    {
        if (context.Protocol != "l2tp_ipsec")
            throw new UnauthorizedAccessException("Only the native L2TP data path is provisioned.");
        _ = registration.Resolve(context, config);
    }

    public async Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context, CancellationToken token)
    {
        EnsureRuntimeReady();
        if (context.Protocol != "l2tp_ipsec" || active is not null)
            throw new UnauthorizedAccessException("The Windows L2TP provider can open one L2TP lease.");
        var profile = registration.Resolve(context, config);
        string account = "KVP" + context.LeaseId.ToString("N")[..16].ToUpperInvariant();
        string domain = Environment.MachineName;
        var password = CreatePassword();
        byte[] secret = Encoding.ASCII.GetBytes(password);
        Holder? holder = null;
        try
        {
            var claim = claims.Reserve(context.LeaseId, registration.WintunName, registration.WintunInterfaceId, gateway, assigned);
            holder = new Holder(context, profile, account, domain, password, claim);
            // Stage may have taken effect even if its acknowledgement is lost.
            // Keep the claim on failure; the broker retains its recovery intent.
            await controller.StageAsync(context.LeaseId, context.Protocol, profile, token).ConfigureAwait(false);
            active = holder;
            holder.Worker = Task.Run(() => RunLeaseAsync(holder));
            return new(holder, new NativeBackendStage(config.RasGatewayIp, config.RasPoolPrefix, config.RasFirstClientIp,
                1701, config.ServerCertificateThumbprint, account, domain, null, secret));
        }
        catch
        {
            if (holder is null) CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
            else holder.Dispose();
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }

    private async Task RunLeaseAsync(Holder holder)
    {
        var token = holder.Stop.Token;
        try
        {
            WindowsIpsecToolReply? crypto = null;
            while (crypto is null)
            {
                token.ThrowIfCancellationRequested();
                if (clock.GetUtcNow() >= holder.Context.ExpiresAt) return;
                crypto = await controller.ObserveAsync(holder.Context.LeaseId, holder.Context.Protocol, holder.Profile, token).ConfigureAwait(false);
                if (crypto is null) await Task.Delay(TimeSpan.FromMilliseconds(250), clock, token).ConfigureAwait(false);
            }

            token.ThrowIfCancellationRequested();
            var expected = new L2tpStrongSwanTransport(holder.Profile.ServerEndpoint,
                holder.Profile.PeerEndpoint, crypto.InboundSpi!.Value, crypto.OutboundSpi!.Value);
            var ingress = WindowsL2tpIngressLease.Open(holder.Context.LeaseId, expected, assigned,
                holder.Context.ExpiresAt, new SystemHostAuthorization(), clock);
            using var interrupt = token.Register(ingress.Dispose);
            L2tpPppCoordinator? ppp = null;
            try
            {
                ppp = new L2tpPppCoordinator(holder.Context.LeaseId, ingress.PeerToken,
                    RandomId(), RandomId(), Encoding.ASCII.GetBytes(holder.Domain), holder.Context.ExpiresAt,
                    gateway, assigned, Encoding.ASCII.GetBytes(holder.Domain + "\\" + holder.Account),
                    holder.Password, RandomByte(), RandomByte(), clock: clock);
                holder.ClearPassword();
                token.ThrowIfCancellationRequested();
                HostStateSecurity.PrivatePath(registration.WintunLibrary, false);
                var path = await WindowsL2tpDataPath.OpenAsync(registration, gateway, assigned, ingress, ppp,
                    RandomByte(), token).ConfigureAwait(false);
                holder.Crypto = crypto;
                Volatile.Write(ref holder.Path, path);
                await path.Completion.ConfigureAwait(false);
            }
            finally
            {
                if (holder.Path is null)
                {
                    ppp?.Dispose();
                    ingress.Dispose();
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally { holder.ClearPassword(); }
    }

    public async Task<NativeHostCryptoBinding?> ObserveAsync(object value, string? nativeClientIp, CancellationToken token)
    {
        var holder = Own(value);
        if (nativeClientIp is not null && nativeClientIp != config.RasFirstClientIp)
            throw new UnauthorizedAccessException("The PPP address differs from the reserved lease address.");
        if (holder.Worker.IsFaulted)
            throw new IOException("The native Windows L2TP data path stopped.", holder.Worker.Exception);
        var path = Volatile.Read(ref holder.Path);
        if (path is null || !path.DataOpen) return null;
        path.VerifyBinding();
        var observed = await controller.ObserveAsync(holder.Context.LeaseId,
            holder.Context.Protocol, holder.Profile, token).ConfigureAwait(false);
        if (observed is null || observed != holder.Crypto)
            throw new UnauthorizedAccessException("The authenticated L2TP IPsec association changed.");
        path.VerifyBinding();
        string identity = FormattableString.Invariant($"vici:{observed.IkeId}:{observed.RequestId}:{observed.InboundSpi}:{observed.OutboundSpi}");
        return new(holder.Context.LeaseId, config.RasFirstClientIp, config.RasGatewayIp, path.InterfaceLuid,
            path.InterfaceGuid, holder.Context.Protocol, identity, true, true, clock.GetUtcNow(), UsesWintun: true);
    }

    public Task ConfirmAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var holder = Own(value);
        UpdateActiveDeadline(holder, activeContext, binding);
        if (HostInterfaceIdentity.EnableOwnedForwarding(binding) && !registration.CreateWintunPerLease)
            holder.EnabledForwarding = binding;
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
        return Task.CompletedTask;
    }

    public Task RenewAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var holder = Own(value);
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
        UpdateActiveDeadline(holder, activeContext, binding);
        return Task.CompletedTask;
    }

    private static void UpdateActiveDeadline(Holder holder, NativeBackendContext context, NativeHostCryptoBinding binding)
    {
        var path = Volatile.Read(ref holder.Path) ?? throw new UnauthorizedAccessException("L2TP data path absent.");
        if (context.LeaseId != holder.Context.LeaseId || binding.LeaseId != context.LeaseId || !binding.UsesWintun ||
            !binding.Authenticated || binding.InterfaceGuid != path.InterfaceGuid || binding.InterfaceLuid != path.InterfaceLuid)
            throw new UnauthorizedAccessException("L2TP lease confirmation does not match its adapter.");
        path.UpdateDeadline(context.ExpiresAt);
    }

    public async Task CloseAsync(object value, CancellationToken token)
    {
        var holder = Own(value);
        Exception? localFailure = null;
        try
        {
            holder.Stop.Cancel();
            var path = Volatile.Read(ref holder.Path);
            if (path is not null) await path.DisposeAsync().ConfigureAwait(false);
            await holder.Worker.WaitAsync(TimeSpan.FromSeconds(6), token).ConfigureAwait(false);
        }
        catch (Exception failure) { localFailure = failure; }

        try { await controller.CloseAsync(holder.Context.LeaseId, holder.Context.Protocol, CancellationToken.None).ConfigureAwait(false); }
        catch (Exception failure) when (localFailure is not null)
        {
            throw new AggregateException("Unable to confirm closure of the native L2TP lease.", localFailure, failure);
        }
        if (!holder.Worker.IsCompleted || localFailure is WindowsL2tpCleanupException ||
            holder.Worker.Exception?.Flatten().InnerExceptions.Any(error => error is WindowsL2tpCleanupException) == true)
            throw new IOException("Local L2TP data path closure is unconfirmed.", localFailure);
        if (registration.CreateWintunPerLease)
            await WindowsL2tpDataPath.WaitForAdapterRemovalAsync(registration.WintunName,
                registration.WintunInterfaceId, gateway, assigned).ConfigureAwait(false);
        if (holder.EnabledForwarding is { } changed)
        {
            HostInterfaceIdentity.RestoreWintunForwarding(changed);
            holder.EnabledForwarding = null;
        }
        claims.ReleaseAfterVerification(holder.Claim, () =>
        {
            if (!holder.Worker.IsCompleted || holder.Path is { Completion.IsCompleted: false })
                throw new IOException("L2TP owner is still active.");
            if (registration.CreateWintunPerLease)
                WindowsL2tpDataPath.EnsureNewAdapterScope(registration.WintunName,
                    registration.WintunInterfaceId, gateway, assigned);
        });
        active = null;
        holder.Dispose();
        if (localFailure is not null)
            HostAudit.Log.Resource("l2tp.pump.stopped", holder.Context.LeaseId.ToString("D"), localFailure.HResult);
    }

    private Holder Own(object value) => value is Holder holder && ReferenceEquals(active, holder)
        ? holder : throw new UnauthorizedAccessException("Windows L2TP lease is not owned.");

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true;
        try { if (active is { } holder) await CloseAsync(holder, CancellationToken.None).ConfigureAwait(false); }
        finally { daemon.Dispose(); }
    }

    private static ushort RandomId() => (ushort)RandomNumberGenerator.GetInt32(1, 65536);
    private static byte RandomByte() => (byte)RandomNumberGenerator.GetInt32(256);
    private static char[] CreatePassword()
    {
        Span<byte> seed = stackalloc byte[24];
        RandomNumberGenerator.Fill(seed);
        const string digits = "0123456789abcdef";
        var chars = new char[48];
        for (int i = 0; i < seed.Length; i++)
        {
            chars[i * 2] = digits[seed[i] >> 4];
            chars[i * 2 + 1] = digits[seed[i] & 15];
        }
        CryptographicOperations.ZeroMemory(seed);
        return chars;
    }

    private sealed class Holder(NativeBackendContext context, WindowsIpsecProfile profile, string account,
        string domain, char[] password, WindowsL2tpResourceClaims.Claim claim) : IDisposable
    {
        internal WindowsL2tpResourceClaims.Claim Claim { get; } = claim;
        internal NativeBackendContext Context { get; } = context;
        internal WindowsIpsecProfile Profile { get; } = profile;
        internal string Account { get; } = account;
        internal string Domain { get; } = domain;
        internal char[] Password { get; } = password;
        internal CancellationTokenSource Stop { get; } = new();
        internal Task Worker { get; set; } = Task.CompletedTask;
        internal WindowsL2tpDataPath? Path;
        internal WindowsIpsecToolReply? Crypto;
        internal NativeHostCryptoBinding? EnabledForwarding;
        internal void ClearPassword() => CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(Password.AsSpan()));
        public void Dispose() { ClearPassword(); Stop.Dispose(); }
    }
}
