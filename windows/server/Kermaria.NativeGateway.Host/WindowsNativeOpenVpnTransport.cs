using System.Buffers.Text;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Agent;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.WireGuard;

namespace Kermaria.NativeGateway.Host;

internal sealed record WindowsOpenVpnProviderPlan(
    string WorkerExecutable, string WorkerSha256, CommunityWorkerPackage Package, string ProfileFile,
    string Listen, ushort ListenPort, TapWindows6Binding Tap, CommunityWorkerPublicFile ClientCa, CommunityWorkerPublicFile ClientCrl)
{
    internal static WindowsOpenVpnProviderPlan Read(NativeGatewayRuntimeConfig config)
    {
        if (!HostConfiguration.OpenVpnOnly(config) || config.OpenVpnRegistrationSha256 is not { } hash)
            throw new UnauthorizedAccessException("Fournisseur Community candidat absent.");
        string path = Path.Combine(config.StateRoot, "openvpn-provider.json");
        HostStateSecurity.PrivatePath(path, false);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 32768) throw new InvalidDataException("Inscription Community hors limites.");
        byte[] bytes = new byte[checked((int)file.Length)];
        file.ReadExactly(bytes);
        return ReadPinned(bytes, hash);
    }

    internal static WindowsOpenVpnProviderPlan ReadPinned(ReadOnlyMemory<byte> bytes, string hash)
    {
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes.Span), Convert.FromHexString(hash)))
            throw new UnauthorizedAccessException("Inscription Community différente de la révision approuvée.");
        return StrictJson.Read<WindowsOpenVpnProviderPlan>(bytes);
    }
}

/// <summary>
/// Stage and WFP bootstrap composition for the managed Community transport.
/// Startup selection remains disabled until Windows and client qualification.
/// </summary>
internal sealed class WindowsNativeOpenVpnTransport : INativeHostTransport, IOpenVpnBootstrapTransport
{
    private readonly NativeGatewayRuntimeConfig config;
    private readonly WindowsOpenVpnProviderPlan plan;
    private readonly TimeProvider clock;
    private readonly byte prefix;
    private readonly WindowsBorrowedNativeNat nat;
    private Holder? active;
    private bool disposed;

    internal WindowsNativeOpenVpnTransport(NativeGatewayRuntimeConfig config, WindowsOpenVpnProviderPlan plan,
        TimeProvider? clock = null)
    {
        this.config = config;
        this.plan = plan;
        this.clock = clock ?? TimeProvider.System;
        nat = new(config.BorrowedNatName, config.BorrowedNatPrefix);
        prefix = ValidateBindings(config, plan);
    }

    internal static byte ValidateBindings(NativeGatewayRuntimeConfig config, WindowsOpenVpnProviderPlan plan)
    {
        var pool = NetworkGrantVerifier.Prefix(config.RasPoolPrefix);
        if (!pool.Contains(ManagedNativeContract.Address(config.RasFirstClientIp)) ||
            !pool.Contains(ManagedNativeContract.Address(config.RasGatewayIp)) ||
            config.RasFirstClientIp == config.RasGatewayIp ||
            !ManagedNativeContract.Hash(plan.WorkerSha256) ||
            plan.ListenPort == 0 || !IPEndPoint.TryParse(plan.Listen, out var listen) ||
            listen.Address.ToString() != config.PhysicalAddress || listen.Port != plan.ListenPort)
            throw Refused();
        plan.Tap.Validate();
        return checked((byte)pool.PrefixLength);
    }

    public void EnsureRuntimeReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        new SystemHostAuthorization().Check();
        nat.EnsurePresent();
        HostStateSecurity.PrivatePath(plan.WorkerExecutable, false);
        HostStateSecurity.PrivatePath(plan.ProfileFile, false);
    }

    public void ValidateOpenContext(NativeBackendContext context)
    {
        if (context.Protocol != "openvpn" || context.Organization != config.Organization || context.Hub != config.Hub)
            throw Refused();
        ManagedNativeContract.ValidateBackendRights(context, config.RasPoolPrefix);
    }

    public async Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context, CancellationToken token)
    {
        EnsureRuntimeReady();
        ValidateOpenContext(context);
        if (active is not null) throw Refused();
        ReadAdapter(expectGateway: false);
        var duration = context.ExpiresAt - clock.GetUtcNow();
        string serverPin = ReadServerLeaf();
        if (duration <= TimeSpan.Zero || duration > TimeSpan.FromSeconds(115)) throw Refused();
        var driver = TapWindows6NativeDevice.PinApprovedDriver();
        byte[] random = RandomNumberGenerator.GetBytes(32);
        byte[]? secret = null;
        OpenVpnWorkerChannel? controller = null;
        try
        {
            secret = Base64Url.EncodeToUtf8(random);
            var expected = new CommunityWorkerStage(context.LeaseId.ToString("D"),
                OpenVpnPeerEvidence.StageSecretDigest(secret), context.ClientCertificateSha256, config.RasFirstClientIp,
                checked((uint)duration.TotalMilliseconds));
            var request = new CommunityWorkerOpen(expected, plan.Package, plan.ProfileFile, plan.Listen,
                config.RasGatewayIp, prefix, plan.Tap.InterfaceId.ToString("D"), config.ServerCertificateThumbprint,
                plan.ClientCa, plan.ClientCrl);
            controller = await OpenVpnWorkerChannel.StartAsync(plan.WorkerExecutable, plan.WorkerSha256, request, token).ConfigureAwait(false);
            var holder = new Holder(context, expected.StageSecretSha256, controller, driver);
            active = holder;
            return new(holder, new(config.RasGatewayIp, config.RasPoolPrefix, config.RasFirstClientIp,
                plan.ListenPort, config.ServerCertificateThumbprint, null, null, null, secret)
                { OpenVpnServerCertificateSha256 = serverPin });
        }
        catch
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            try { if (controller is not null) await controller.DisposeAsync().ConfigureAwait(false); }
            finally { driver.Dispose(); }
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(random); }
    }

    public async Task<NativeHostCryptoBinding?> ObserveAsync(object value, string? nativeClientIp, CancellationToken token)
    {
        var holder = Own(value);
        if (nativeClientIp is not null && nativeClientIp != config.RasFirstClientIp) throw Refused();
        if (!holder.Candidate.IsCompleted) return null;
        var candidate = await holder.Candidate.ConfigureAwait(false);
        var ready = ReadAdapter(expectGateway: true, allowPending: holder.Luid is null);
        if (ready is not { } luid) return null;
        if (holder.Luid is { } known && known != luid) throw Refused();
        holder.Luid = luid;
        if (holder.CommunityAdmitted)
        {
            var sample = await holder.Controller.ObserveAsync(token).ConfigureAwait(false);
            HostAudit.Log.OpenVpnPeerObserved(holder.Context.LeaseId.ToString("D"), plan.Tap.InterfaceId.ToString("D"),
                luid, sample.ProcessId, sample.ProcessCreationFiletime, sample.ClientId, sample.KeyId,
                sample.ReceivedBytes, sample.SentBytes);
        }
        var evidence = new OpenVpnPeerEvidence(holder.ProviderInstance, candidate.ProcessId, candidate.ProcessCreationFiletime,
            candidate.ClientId, candidate.KeyId, holder.Context.LeaseId, holder.Context.Organization, holder.Context.Hub,
            holder.Context.PolicyRevision, candidate.PeerCertificateSha256, holder.StageHash, plan.Tap.InterfaceId, luid,
            config.RasFirstClientIp, config.RasGatewayIp);
        return new(holder.Context.LeaseId, config.RasFirstClientIp, config.RasGatewayIp, luid, plan.Tap.InterfaceId,
            "openvpn", "community:" + holder.ProviderInstance.ToString("D"), true, true, clock.GetUtcNow())
            { OpenVpnPeer = evidence };
    }

    public async Task AcknowledgeBootstrapAsync(object value, NativeHostCryptoBinding proof,
        Action verifyEffectiveBootstrap, CancellationToken token)
    {
        var holder = Own(value);
        OpenVpnPeerEvidence.Verify(holder.Context, proof, null, config.RasFirstClientIp, holder.StageHash);
        verifyEffectiveBootstrap();
        if (!holder.CommunityAdmitted)
        {
            _ = await holder.Controller.AcknowledgeBootstrapAsync(plan.Tap.InterfaceId, proof.InterfaceLuid,
                verifyEffectiveBootstrap, token).ConfigureAwait(false);
            holder.CommunityAdmitted = true;
        }
    }

    public async Task ConfirmAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        var holder = Own(value);
        await VerifyConfirmationAsync(holder, activeContext, binding, token).ConfigureAwait(false);
        if (HostInterfaceIdentity.EnableOwnedForwarding(binding)) holder.ChangedForwarding = binding;
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
    }

    public async Task RenewAsync(object value, NativeBackendContext activeContext, NativeHostCryptoBinding binding, CancellationToken token)
    {
        var holder = Own(value);
        await VerifyConfirmationAsync(holder, activeContext, binding, token).ConfigureAwait(false);
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
    }

    private async Task VerifyConfirmationAsync(Holder holder, NativeBackendContext context, NativeHostCryptoBinding binding, CancellationToken token)
    {
        if (!holder.CommunityAdmitted || context.LeaseId != holder.Context.LeaseId || context.Protocol != "openvpn")
            throw Refused();
        OpenVpnPeerEvidence.Verify(context, binding, null, config.RasFirstClientIp, holder.StageHash);
        var current = await ObserveAsync(holder, binding.ClientIp, token).ConfigureAwait(false);
        if (current?.OpenVpnPeer != binding.OpenVpnPeer) throw Refused();
        var remaining = context.ExpiresAt - clock.GetUtcNow();
        if (remaining <= TimeSpan.Zero || remaining > TimeSpan.FromSeconds(60)) throw Refused();
        await holder.Controller.RenewAsync(checked((uint)remaining.TotalMilliseconds), token).ConfigureAwait(false);

    }

    public async Task CloseAsync(object value, CancellationToken token)
    {
        var holder = Own(value);
        var errors = new List<Exception>();
        if (holder.ChangedForwarding is { } forwarding)
        {
            try { HostInterfaceIdentity.RestoreOpenVpnForwarding(forwarding); holder.ChangedForwarding = null; }
            catch (Exception error) { errors.Add(error); }
        }
        if (!holder.WorkerStopped)
        {
            try
            {
                try
                {
                    if (holder.Candidate.IsCompletedSuccessfully)
                        await holder.Controller.StopAsync(token).ConfigureAwait(false);
                }
                finally
                {
                    // EOF/termination also tears down the owned Job if admission is pending.
                    await holder.Controller.DisposeAsync().ConfigureAwait(false);
                    holder.WorkerStopped = true;
                }
            }
            catch (Exception error) { errors.Add(error); }
        }
        try { ReadAdapter(expectGateway: false); }
        catch (Exception error) { errors.Add(error); }
        if (errors.Count != 0) throw new AggregateException("Restitution OpenVPN incertaine.", errors);
        holder.Driver.Dispose();
        active = null;
    }

    private string ReadServerLeaf()
    {
        string sha256 = WindowsHostTransport.ReadServerCertificateSha256(config.ServerCertificateThumbprint);
        // Community examines the current account store first. A distinct
        // certificate matching the selector must never shadow the approved one.
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, config.ServerCertificateThumbprint, false);
        try
        {
            if (found.Count > 1 || found.Count == 1 &&
                !string.Equals(found[0].GetCertHashString(HashAlgorithmName.SHA256), sha256, StringComparison.Ordinal))
                throw Refused();
        }
        finally { foreach (var certificate in found) certificate.Dispose(); }
        return sha256;
    }

    private ulong? ReadAdapter(bool expectGateway, bool allowPending = false)
    {
        TapWindows6NativeDevice.VerifyInstalledBinding(plan.Tap);
        var nic = NetworkInterface.GetAllNetworkInterfaces().Single(item =>
            Guid.TryParse(item.Id, out var guid) && guid == plan.Tap.InterfaceId);
        var properties = nic.GetIPProperties();
        var v4 = properties.UnicastAddresses.Where(item => item.Address.AddressFamily ==
            System.Net.Sockets.AddressFamily.InterNetwork).ToArray();
        if (!expectGateway)
        {
            if (v4.Length != 0) throw Refused();
            return HostInterfaceIdentity.ReadLuid(plan.Tap.InterfaceId);
        }
        if (allowPending && v4.Length == 0) return null;
        if (v4.Length != 1 || v4[0].Address.ToString() != config.RasGatewayIp || v4[0].PrefixLength != prefix)
            throw Refused();
        if (allowPending && (v4[0].DuplicateAddressDetectionState == DuplicateAddressDetectionState.Tentative ||
            v4[0].DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred && nic.OperationalStatus != OperationalStatus.Up))
            return null;
        if (nic.OperationalStatus != OperationalStatus.Up ||
            v4[0].DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred)
            throw Refused();
        uint index = checked((uint)(properties.GetIPv4Properties()?.Index ?? 0));
        var luid = HostInterfaceIdentity.ReadLuid(plan.Tap.InterfaceId);
        HostInterfaceIdentity.VerifyOpenVpnPeerRoute(IPAddress.Parse(config.RasFirstClientIp), index, luid, prefix);
        return luid;
    }

    private Holder Own(object value) => value is Holder holder && ReferenceEquals(active, holder) ? holder : throw Refused();

    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        try { if (active is { } holder) await CloseAsync(holder, CancellationToken.None).ConfigureAwait(false); }
        finally { disposed = true; }
    }

    private static UnauthorizedAccessException Refused() => new("Liaison native OpenVPN hors bail.");

    private sealed class Holder(NativeBackendContext context, string stageHash, OpenVpnWorkerChannel controller, FileStream driver)
    {
        internal readonly NativeBackendContext Context = context;
        internal readonly string StageHash = stageHash;
        internal readonly OpenVpnWorkerChannel Controller = controller;
        internal readonly FileStream Driver = driver;
        internal readonly Guid ProviderInstance = Guid.NewGuid();
        internal readonly Task<CommunityWorkerCandidate> Candidate = controller.WaitForCandidateAsync(CancellationToken.None);
        internal ulong? Luid;
        internal bool CommunityAdmitted;
        internal bool WorkerStopped;
        internal NativeHostCryptoBinding? ChangedForwarding;
    }
}
