using System.ComponentModel;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>WireGuardNT backend. The caller supplies the signed-grant authorization and network callback.</summary>
public static class WindowsWireGuardEngine
{
    public static Task<WireGuardKernelKeyPair> CreateKeyPairAsync(string libraryPath, byte[] librarySha256,
        INativeAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        cancellationToken.ThrowIfCancellationRequested(); authorization.Check();
        if (!Path.IsPathFullyQualified(libraryPath) || librarySha256 is not { Length: 32 }) throw new ArgumentException("Bibliotheque WireGuard invalide");
        // No Curve25519 implementation here: the official driver derives its
        // public key from OS-generated secret bytes on a DOWN, addressless adapter.
        byte[] input = new byte[80], output = new byte[80];
        SecureWireGuardLibrary? library = null; Api? api = null; IntPtr adapter = IntPtr.Zero;
        try
        {
            library = SecureWireGuardLibrary.Load(libraryPath, Convert.ToHexString(librarySha256)); api = new Api(library);
            authorization.Check(); cancellationToken.ThrowIfCancellationRequested();
            Guid guid = Guid.NewGuid(); adapter = api.Create("Kermaria keygen " + guid.ToString("N"), "Kermaria VPN", ref guid);
            if (adapter == IntPtr.Zero) throw NativeError("Creation de la carte de derivation impossible");
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(input, 2 | 8);
            RandomNumberGenerator.Fill(input.AsSpan(6, 32));
            authorization.Check(); cancellationToken.ThrowIfCancellationRequested();
            if (!api.SetConfiguration(adapter, input, 80)) throw NativeError("Derivation WireGuard impossible");
            uint size = 80;
            if (!api.GetConfiguration(adapter, output, ref size) || size != 80 ||
                (System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(output) & 1) == 0 ||
                System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(72)) != 0 ||
                !output.AsSpan(38, 32).ContainsAnyExcept((byte)0))
                throw new InvalidDataException("Cle publique WireGuard non prouvee par le pilote");
            authorization.Check(); cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new WireGuardKernelKeyPair(input.AsSpan(6, 32).ToArray(), output.AsSpan(38, 32).ToArray()));
        }
        finally
        {
            try { if (adapter != IntPtr.Zero && api is not null) api.Close(adapter); }
            finally { library?.Dispose(); CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(output); }
        }
    }

    public static Task<INativeSession> StartAsync(WireGuardConfiguration configuration,
        INativeAuthorization authorization, CancellationToken cancellationToken)
        => StartCoreAsync(configuration, authorization, 0, cancellationToken);

    internal static Task<INativeSession> StartCoreAsync(WireGuardConfiguration configuration,
        INativeAuthorization authorization, ushort listenPort, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(authorization);
        cancellationToken.ThrowIfCancellationRequested();
        authorization.Check();
        configuration.Validate();
        // Freeze the input used by the native configuration and the expected-peer check.
        // The caller keeps ownership of its own key arrays.
        configuration = Snapshot(configuration);
        var peer = (byte[])configuration.PeerPublicKey.Clone();
        SecureWireGuardLibrary? library = null;
        IntPtr adapter = IntPtr.Zero;
        IDisposable? network = null;
        Api? api = null;
        try
        {
            configuration.Validate();
            library = SecureWireGuardLibrary.Load(configuration.LibraryPath, Convert.ToHexString(configuration.LibrarySha256));
            api = new Api(library);
            authorization.Check();
            cancellationToken.ThrowIfCancellationRequested();
            Guid guid = Guid.NewGuid();
            adapter = api.Create("Kermaria VPN " + guid.ToString("N"), "Kermaria VPN", ref guid);
            if (adapter == IntPtr.Zero) throw NativeError("Création de la carte WireGuard impossible");
            authorization.Check();
            cancellationToken.ThrowIfCancellationRequested();
            using (var payload = new WireGuardConfigurationBuffer(configuration, listenPort))
            {
                if (!api.SetConfiguration(adapter, payload.Bytes, checked((uint)payload.Bytes.Length)))
                    throw NativeError("Configuration WireGuard impossible");
            }
            api.GetLuid(adapter, out ulong luid);
            uint error = ConvertInterfaceLuidToIndex(ref luid, out uint index);
            if (error != 0 || index == 0) throw new Win32Exception((int)error, "Index d'interface indisponible");
            authorization.Check();
            cancellationToken.ThrowIfCancellationRequested();
            network = configuration.ConfigureNetwork(index) ?? throw new InvalidOperationException("Le callback réseau doit fournir un objet de retour arrière.");
            authorization.Check();
            cancellationToken.ThrowIfCancellationRequested();
            if (!api.SetState(adapter, 1)) throw NativeError("Activation de la carte WireGuard impossible");
            var session = new Session(library, api, adapter, network, authorization, index, configuration.LocalAddress.ToString(), peer, configuration.AllowedIps);
            library = null; adapter = IntPtr.Zero; network = null;
            return Task.FromResult<INativeSession>(session);
        }
        catch
        {
            if (adapter != IntPtr.Zero && api is not null) { api.SetState(adapter, 0); }
            try { network?.Dispose(); }
            finally
            {
                try { if (adapter != IntPtr.Zero && api is not null) api.Close(adapter); }
                finally { library?.Dispose(); CryptographicOperations.ZeroMemory(peer); }
            }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(configuration.PrivateKey);
            if (configuration.PresharedKey is not null) CryptographicOperations.ZeroMemory(configuration.PresharedKey);
        }
    }

    private static WireGuardConfiguration Snapshot(WireGuardConfiguration value) => new()
    {
        LibraryPath = value.LibraryPath,
        LibrarySha256 = (byte[])value.LibrarySha256.Clone(),
        PrivateKey = (byte[])value.PrivateKey.Clone(),
        PeerPublicKey = (byte[])value.PeerPublicKey.Clone(),
        PresharedKey = value.PresharedKey is null ? null : (byte[])value.PresharedKey.Clone(),
        Endpoint = new System.Net.IPEndPoint(new System.Net.IPAddress(value.Endpoint.Address.GetAddressBytes()), value.Endpoint.Port),
        LocalAddress = new System.Net.IPAddress(value.LocalAddress.GetAddressBytes()),
        LocalPrefixLength = value.LocalPrefixLength,
        AllowedIps = value.AllowedIps.Select(p => new WireGuardAllowedIp(new System.Net.IPAddress(p.Network.GetAddressBytes()), p.PrefixLength)).ToArray(),
        PersistentKeepaliveSeconds = value.PersistentKeepaliveSeconds,
        ConfigureNetwork = value.ConfigureNetwork
    };

    private static Win32Exception NativeError(string message) => new(Marshal.GetLastPInvokeError(), message);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
    private delegate IntPtr CreateAdapter(string name, string tunnelType, ref Guid guid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void CloseAdapter(IntPtr adapter);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void GetAdapterLuid(IntPtr adapter, out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool SetAdapterState(IntPtr adapter, int state);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool SetConfig(IntPtr adapter, byte[] config, uint bytes);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private delegate bool GetConfig(IntPtr adapter, [Out] byte[] config, ref uint bytes);

    private sealed class Api
    {
        public readonly CreateAdapter Create;
        public readonly CloseAdapter Close;
        public readonly GetAdapterLuid GetLuid;
        public readonly SetAdapterState SetState;
        public readonly SetConfig SetConfiguration;
        public readonly GetConfig GetConfiguration;
        public Api(SecureWireGuardLibrary library)
        {
            Create = Marshal.GetDelegateForFunctionPointer<CreateAdapter>(library.GetExport("WireGuardCreateAdapter"));
            Close = Marshal.GetDelegateForFunctionPointer<CloseAdapter>(library.GetExport("WireGuardCloseAdapter"));
            GetLuid = Marshal.GetDelegateForFunctionPointer<GetAdapterLuid>(library.GetExport("WireGuardGetAdapterLUID"));
            SetState = Marshal.GetDelegateForFunctionPointer<SetAdapterState>(library.GetExport("WireGuardSetAdapterState"));
            SetConfiguration = Marshal.GetDelegateForFunctionPointer<SetConfig>(library.GetExport("WireGuardSetConfiguration"));
            GetConfiguration = Marshal.GetDelegateForFunctionPointer<GetConfig>(library.GetExport("WireGuardGetConfiguration"));
        }
    }

    private sealed class Session(SecureWireGuardLibrary library, Api api, IntPtr adapter, IDisposable network,
        INativeAuthorization authorization, uint index, string address, byte[] expectedPeer,
        IReadOnlyList<WireGuardAllowedIp> expectedAllowedIps) : INativeSession
    {
        private readonly object gate = new();
        private bool disposed;
        private ExceptionDispatchInfo? cleanupFailure;

        public Task<NativeObservation> ObserveAsync(CancellationToken cancellationToken)
        {
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                cancellationToken.ThrowIfCancellationRequested();
                authorization.Check();
                if (network is IWireGuardNetworkLease managedNetwork) managedNetwork.Verify();
                byte[] bytes = new byte[216 + 256 * 24];
                try
                {
                    uint size = (uint)bytes.Length;
                    if (!api.GetConfiguration(adapter, bytes, ref size)) throw NativeError("Lecture de la configuration WireGuard impossible");
                    if (size > bytes.Length) throw new InvalidDataException("Réponse WireGuard trop longue.");
                    var observation = WireGuardObservationParser.ParseConfigured(bytes.AsSpan(0, checked((int)size)), expectedPeer,
                        index, address, DateTimeOffset.UtcNow, TimeSpan.FromMinutes(3), expectedAllowedIps);
                    if (network is IWireGuardNetworkLease managedNetworkAfterRead) managedNetworkAfterRead.Verify();
                    authorization.Check();
                    return Task.FromResult(observation);
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
        }
        public ValueTask DisposeAsync()
        {
            lock (gate)
            {
                if (disposed)
                {
                    cleanupFailure?.Throw();
                    return ValueTask.CompletedTask;
                }
                disposed = true;
                try
                {
                    try
                    {
                        bool down = api.SetState(adapter, 0);
                        int error = down ? 0 : Marshal.GetLastPInvokeError();
                        try { network.Dispose(); }
                        finally { api.Close(adapter); }
                        if (!down) throw new Win32Exception(error, "Désactivation de la carte WireGuard impossible.");
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(expectedPeer);
                        library.Dispose();
                    }
                }
                catch (Exception error)
                {
                    // The native handle is gone. A retry cannot attest to cleanup
                    // or use the old interface identity to delete more resources.
                    cleanupFailure = ExceptionDispatchInfo.Capture(error);
                    throw;
                }
                return ValueTask.CompletedTask;
            }
        }
    }
}
