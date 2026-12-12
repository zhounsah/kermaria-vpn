using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.WireGuard;

public sealed record WireGuardBackendOptions(string LibraryPath, byte[] LibrarySha256, string ServerAddress,
    string ClientPool, ushort ListenPort, string ServerCertificateThumbprint);
public sealed record WireGuardPeerAssignment(string ClientAddress, ushort InitialClientPort = 51820);
public sealed record WireGuardPeerObservation(Guid LeaseId, string ClientAddress, string ConfiguredPeerPublicKeySha256,
    DateTimeOffset ObservedAt, NativeObservation Observation);
public sealed record WireGuardNativeBinding(Guid LeaseId, string ClientIp, string PeerIp, uint InterfaceIndex,
    ulong InterfaceLuid, Guid InterfaceGuid, string Protocol, string CryptoIdentityKind,
    string ActualCryptoIdentity, DateTimeOffset StageCreatedAt, DateTimeOffset LastHandshake,
    bool ProtocolCreatedAfterStage)
{
    public ulong TxBytes { get; init; }
    public ulong RxBytes { get; init; }
}

/// <summary>One peer only. The trusted host supplies already authenticated contexts and admission checks.
/// Native observation does not establish Kerberos, mTLS or a WFP permit.</summary>
public sealed class WireGuardSinglePeerBackend : IAsyncDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly WireGuardBackendOptions options;
    private readonly Action<NativeBackendContext> validateAdmission;
    private readonly IBorrowedNativeNat nat;
    private readonly Func<WireGuardManagedConfiguration, ushort, INativeAuthorization, CancellationToken, Task<INativeSession>> startSession;
    private readonly Func<INativeAuthorization, CancellationToken, Task<WireGuardKeyMaterial>> generateKey;
    private readonly CancellationTokenSource stop = new();
    private readonly Task monitor;
    private Lease? lease;
    private bool disposed;

    public WireGuardSinglePeerBackend(WireGuardBackendOptions options,
        Action<NativeBackendContext> validateAdmission, IBorrowedNativeNat nat)
        : this(options, validateAdmission, nat, WindowsWireGuardListeningEngine.StartWithManagedNetworkAsync, KernelGenerator(options)) { }

    private static Func<INativeAuthorization, CancellationToken, Task<WireGuardKeyMaterial>> KernelGenerator(WireGuardBackendOptions options)
    {
        string path = options.LibraryPath; byte[] hash = (byte[])options.LibrarySha256.Clone();
        return async (auth, ct) =>
        {
            using var pair = await WindowsWireGuardEngine.CreateKeyPairAsync(path, hash, auth, ct).ConfigureAwait(false);
            return new((byte[])pair.PrivateKey.Clone(), (byte[])pair.PublicKey.Clone());
        };
    }

    internal WireGuardSinglePeerBackend(WireGuardBackendOptions options,
        Action<NativeBackendContext> validateAdmission, IBorrowedNativeNat nat,
        Func<WireGuardManagedConfiguration, ushort, INativeAuthorization, CancellationToken, Task<INativeSession>> startSession,
        Func<INativeAuthorization, CancellationToken, Task<WireGuardKeyMaterial>> generateKey)
    {
        this.options = options with { LibrarySha256 = (byte[])options.LibrarySha256.Clone() };
        this.validateAdmission = validateAdmission ?? throw new ArgumentNullException(nameof(validateAdmission));
        this.nat = nat ?? throw new ArgumentNullException(nameof(nat));
        this.startSession = startSession ?? throw new ArgumentNullException(nameof(startSession));
        this.generateKey = generateKey ?? throw new ArgumentNullException(nameof(generateKey));
        var pool = NetworkGrantVerifier.Prefix(options.ClientPool);
        if (!Assignable(pool, ManagedNativeContract.Address(options.ServerAddress)) || options.ListenPort == 0 ||
            options.LibrarySha256.Length != 32 || options.ServerCertificateThumbprint.Length != 40 ||
            !options.ServerCertificateThumbprint.All(Uri.IsHexDigit)) throw new ArgumentException("Configuration passerelle WireGuard invalide.");
        monitor = MonitorAsync();
    }

    public async Task<NativeBackendStage> StageAsync(NativeBackendContext context, WireGuardPeerAssignment assignment, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        byte[]? clientKey = null;
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (lease is not null) throw new InvalidOperationException("Le fournisseur WireGuard initial accepte un seul pair.");
            Validate(context);
            if (context.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(2)) throw new UnauthorizedAccessException("Stage WireGuard limité à deux minutes.");
            var client = ManagedNativeContract.Address(assignment.ClientAddress);
            if (client.ToString() == options.ServerAddress || !Assignable(NetworkGrantVerifier.Prefix(options.ClientPool), client) || assignment.InitialClientPort == 0)
                throw new ArgumentException("Allocation de hub WireGuard invalide.");
            var frozenContext = context with { AllowedPrefixes = (string[])context.AllowedPrefixes.Clone(), DnsServers = (string[])context.DnsServers.Clone() };
            var keyAuthorization = new Callback(() => Validate(frozenContext));
            using var server = await generateKey(keyAuthorization, ct).ConfigureAwait(false);
            using var generated = await generateKey(keyAuthorization, ct).ConfigureAwait(false);
            clientKey = (byte[])generated.PrivateKey.Clone();
            byte[] peer = generated.PublicKey;
            var candidate = new Lease(this, frozenContext, client.ToString(), Convert.ToHexString(SHA256.HashData(peer)));
            candidate.Authorization.Check();
            candidate.Session = await startSession(new WireGuardManagedConfiguration
            {
                LibraryPath = options.LibraryPath, LibrarySha256 = options.LibrarySha256,
                PrivateKey = server.PrivateKey, PeerPublicKey = peer,
                Endpoint = new IPEndPoint(ManagedNativeContract.Address(context.TransportClientIp), assignment.InitialClientPort),
                LocalAddress = IPAddress.Parse(options.ServerAddress), LocalPrefixLength = 32,
                AllowedIps = [new(client, 32)], PersistentKeepaliveSeconds = 0
            }, options.ListenPort, candidate.Authorization, ct).ConfigureAwait(false);
            lease = candidate;
            var result = new NativeBackendStage(options.ServerAddress, options.ClientPool, client.ToString(), options.ListenPort,
                options.ServerCertificateThumbprint, null, null, Convert.ToBase64String(server.PublicKey), clientKey);
            clientKey = null; // ownership passes to the authenticated local broker; caller must clear after delivery.
            return result;
        }
        finally
        {
            if (clientKey is not null) CryptographicOperations.ZeroMemory(clientKey);
            gate.Release();
        }
    }

    public async Task<NativeBackendReply> QueryNativeAsync(Guid leaseId, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = Current(leaseId);
            var observation = await ReadPeerAsync(current, ct).ConfigureAwait(false);
            uint error = ConvertInterfaceIndexToLuid(observation.InterfaceIndex, out ulong luid);
            if (error != 0 || luid == 0) throw new InvalidOperationException("LUID WireGuard indisponible.");
            return new(observation.Negotiated, observation.Negotiated ? "native-observed-requires-control-confirmation" : "awaiting-native", null,
                current.ClientAddress, options.ServerAddress, luid);
        }
        finally { gate.Release(); }
    }

    /// <summary>Returns the driver's peer counters. The configured key digest is not a user identity;
    /// counters and a handshake do not prove application traffic delivery.</summary>
    public async Task<WireGuardPeerObservation> ObservePeerAsync(Guid leaseId, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = Current(leaseId);
            var observation = await ReadPeerAsync(current, ct).ConfigureAwait(false);
            return new(current.Context.LeaseId, current.ClientAddress, current.PeerPublicKeySha256,
                DateTimeOffset.UtcNow, observation);
        }
        finally { gate.Release(); }
    }

    private async Task<NativeObservation> ReadPeerAsync(Lease current, CancellationToken ct)
    {
        current.Authorization.Check();
        var observation = await current.Session!.ObserveAsync(ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        current.Authorization.Check();
        if (observation.Protocol != NativeProtocolIds.WireGuard || observation.LocalAddress != options.ServerAddress ||
            observation.InterfaceIndex == 0)
            throw new InvalidDataException("Observation du pair ou interface WireGuard incohérente.");
        return observation;
    }

    public async Task RenewAsync(NativeBackendContext context, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = Current(context.LeaseId); current.Authorization.Check(); Validate(context);
            var previous = current.Context;
            if (context.Organization != previous.Organization || context.ClientId != previous.ClientId || context.Hub != previous.Hub ||
                context.Protocol != previous.Protocol || context.MachineId != previous.MachineId || context.SubjectSid != previous.SubjectSid ||
                context.ClientCertificateSha256 != previous.ClientCertificateSha256 || context.TransportClientIp != previous.TransportClientIp ||
                context.PolicyRevision != previous.PolicyRevision || !context.AllowedPrefixes.SequenceEqual(previous.AllowedPrefixes) ||
                !context.DnsServers.SequenceEqual(previous.DnsServers)) throw new UnauthorizedAccessException("Renouvellement WireGuard hors contexte initial.");
            current.Update(context);
        }
        finally { gate.Release(); }
    }

    public async Task<WireGuardNativeBinding> ObserveBindingAsync(Guid leaseId, string nativeClientIp, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = Current(leaseId); current.Authorization.Check();
            if (nativeClientIp != current.ClientAddress) throw new UnauthorizedAccessException("Adresse différente de l'allocation du holder.");
            var observation = await ReadPeerAsync(current, ct).ConfigureAwait(false);
            if (!observation.Negotiated || observation.Protocol != "wireguard" || observation.LocalAddress != options.ServerAddress ||
                observation.InterfaceIndex == 0 || observation.LastHandshake is not { } handshake || handshake < current.CreatedAt)
                throw new InvalidOperationException("Handshake WireGuard postérieur au stage non confirmé.");
            var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
                n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties()?.Index == observation.InterfaceIndex &&
                n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == options.ServerAddress)).ToArray();
            if (interfaces.Length != 1 || !Guid.TryParse(interfaces[0].Id, out var guid) || guid == Guid.Empty ||
                ConvertInterfaceIndexToLuid(observation.InterfaceIndex, out ulong luid) != 0 || luid == 0)
                throw new InvalidOperationException("Identité de carte WireGuard non corrélée.");
            // Session owns the just-created native adapter handle; this is not an IP-only join.
            return new(current.Context.LeaseId, current.ClientAddress, options.ServerAddress, observation.InterfaceIndex,
                luid, guid, "wireguard", "wireguard-public-key-sha256", current.PeerPublicKeySha256, current.CreatedAt, handshake, true)
            {
                TxBytes = observation.TxBytes,
                RxBytes = observation.RxBytes
            };
        }
        finally { gate.Release(); }
    }

    public async Task<WireGuardNativeBinding> ConfirmAsync(NativeBackendContext activeContext, string nativeClientIp, CancellationToken ct)
    {
        // An active 60-second context may be shorter than its 115-second stage.
        // Confirm observes the created peer first; identity/policy still must match in Renew.
        var binding = await ObserveBindingAsync(activeContext.LeaseId, nativeClientIp, ct).ConfigureAwait(false);
        await RenewAsync(activeContext, ct).ConfigureAwait(false);
        return binding;
    }

    public async Task StopAsync(Guid leaseId, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (lease is not { } current) return;
            if (current.Context.LeaseId != leaseId) throw new UnauthorizedAccessException("Bail WireGuard différent.");
            current.Failure ??= "teardown-requested";
            await current.Session!.DisposeAsync().ConfigureAwait(false);
            lease = null;
        }
        finally { gate.Release(); }
    }
    private Lease Current(Guid id) => lease is { } value && value.Context.LeaseId == id && value.Failure is null
        ? value : throw new InvalidOperationException("Session WireGuard absente ou fermée.");
    private void Validate(NativeBackendContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Protocol != "wireguard" || context.LeaseId == Guid.Empty || context.MachineId == Guid.Empty ||
            !ManagedNativeContract.Hash(context.ClientCertificateSha256) || !ManagedNativeContract.Sid(context.SubjectSid) ||
            !ManagedNativeContract.Id(context.Organization) || !ManagedNativeContract.Id(context.ClientId) || !ManagedNativeContract.Id(context.Hub) ||
            context.PolicyRevision <= 0 || context.ExpiresAt.Offset != TimeSpan.Zero || context.ExpiresAt <= DateTimeOffset.UtcNow ||
            context.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(3))
            throw new UnauthorizedAccessException("Contexte WireGuard non admissible.");
        _ = ManagedNativeContract.Address(context.TransportClientIp);
        ManagedNativeContract.ValidateBackendRights(context, options.ClientPool);
        validateAdmission(context); nat.EnsurePresent();
    }
    private static bool Assignable(IPNetwork pool, IPAddress address)
    {
        if (!pool.Contains(address)) return false;
        if (pool.PrefixLength >= 31) return true;
        uint value = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
        uint first = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(pool.BaseAddress.GetAddressBytes());
        uint last = first | (uint.MaxValue >> pool.PrefixLength);
        return value != first && value != last;
    }
    private async Task MonitorAsync()
    {
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), stop.Token).ConfigureAwait(false);
                await gate.WaitAsync(stop.Token).ConfigureAwait(false);
                try
                {
                    if (lease is not { Failure: null } current) continue;
                    try { await ReadPeerAsync(current, stop.Token).ConfigureAwait(false); }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        current.Failure = e.GetType().Name;
                        try { await current.Session!.DisposeAsync().ConfigureAwait(false); lease = null; }
                        catch { /* retain ownership and refuse subsequent stages; Stop/Dispose must retry cleanup */ }
                    }
                }
                finally { gate.Release(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel(); await monitor.ConfigureAwait(false); await gate.WaitAsync().ConfigureAwait(false);
        try { if (lease?.Session is { } session) await session.DisposeAsync().ConfigureAwait(false); lease = null; disposed = true; }
        finally { gate.Release(); }
    }
    private sealed class Lease
    {
        internal NativeBackendContext Context { get; private set; }
        internal readonly string ClientAddress;
        internal readonly string PeerPublicKeySha256;
        internal readonly DateTimeOffset CreatedAt = DateTimeOffset.UtcNow;
        internal INativeSession? Session;
        internal string? Failure;
        internal readonly INativeAuthorization Authorization;
        private long started;
        private TimeSpan lifetime;
        internal Lease(WireGuardSinglePeerBackend owner, NativeBackendContext context, string clientAddress, string peerPublicKeySha256)
        { ClientAddress = clientAddress; PeerPublicKeySha256 = peerPublicKeySha256; Context = context; Update(context); Authorization = new Callback(() => { if (Failure is not null || Stopwatch.GetElapsedTime(started) >= lifetime) throw new UnauthorizedAccessException("Bail WireGuard expiré."); owner.Validate(Context); }); }
        internal void Update(NativeBackendContext context)
        { Context = context with { AllowedPrefixes = (string[])context.AllowedPrefixes.Clone(), DnsServers = (string[])context.DnsServers.Clone() }; lifetime = context.ExpiresAt - DateTimeOffset.UtcNow; started = Stopwatch.GetTimestamp(); }
    }
    private sealed class Callback(Action check) : INativeAuthorization { public void Check() => check(); }
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);
}

internal sealed class WireGuardKeyMaterial(byte[] privateKey, byte[] publicKey) : IDisposable
{
    internal byte[] PrivateKey { get; } = privateKey.Length == 32 ? privateKey : throw new CryptographicException("Clé privée invalide.");
    internal byte[] PublicKey { get; } = publicKey.Length == 32 ? publicKey : throw new CryptographicException("Clé publique invalide.");
    public void Dispose() { CryptographicOperations.ZeroMemory(PrivateKey); CryptographicOperations.ZeroMemory(PublicKey); }
}
