using System.ComponentModel;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Agent;

/// <summary>Accès isolé à Wintun 0.14.1, au niveau IP (aucune trame Ethernet).</summary>
/// <remarks>
/// L'empreinte SHA-256 doit provenir d'une distribution authentifiée et d'une configuration protégée.
/// La création d'un adaptateur peut installer un pilote et sa fermeture peut supprimer cet adaptateur.
/// L'appelant doit autoriser ces opérations et protéger le répertoire et ses parents contre les modifications.
/// Ce type ne configure aucune adresse, route, interface ou politique réseau.
/// </remarks>
public sealed class WintunDevice : IDisposable, IAsyncDisposable
{
    // Official wintun.net 0.14.1 AMD64 binary; do not accept a caller-supplied hash alone.
    public const string OfficialAmd64Sha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
    private const uint MinCapacity = 0x20000, MaxCapacity = 0x4000000;
    private const int MaxPacket = 0xffff, NoMoreItems = 259, BufferOverflow = 111;
    private readonly object gate = new();
    private readonly CancellationTokenSource lifetime = new();
    private FileStream? pinnedFile;
    private EventWaitHandle? readEvent;
    private IntPtr library, adapter, session;
    private Guid? createdInterface;
    private bool createdAdapter;
    private string? createdDeviceInstance;
    internal string? CreatedPnpInstance => createdDeviceInstance;
    internal Action<string>? LifecycleTrace { get; set; }
    private void Trace(string stage) { try { LifecycleTrace?.Invoke(stage); } catch { } }
    private CreateAdapter? createAdapter;
    private OpenAdapter? openAdapter;
    private CloseAdapter? closeAdapter;
    private GetAdapterLuid? getAdapterLuid;
    private StartSession? startSession;
    private EndSession? endSession;
    private GetReadWaitEvent? getReadWaitEvent;
    private ReceivePacket? receivePacket;
    private ReleasePacket? releasePacket;
    private AllocatePacket? allocatePacket;
    private SendPacket? sendPacket;

    private WintunDevice() { }

    /// <summary>Charge exclusivement la DLL du chemin absolu si son empreinte est celle attendue.</summary>
    public static WintunDevice Load(string absoluteDllPath, string expectedSha256)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64) throw new PlatformNotSupportedException("Wintun AMD64 requis.");
        ArgumentException.ThrowIfNullOrWhiteSpace(absoluteDllPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedSha256);
        if (!Path.IsPathFullyQualified(absoluteDllPath) || absoluteDllPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFileName(absoluteDllPath), "wintun.dll", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Un chemin local absolu vers wintun.dll est requis.", nameof(absoluteDllPath));
        byte[] expected;
        try { expected = Convert.FromHexString(expectedSha256); }
        catch (FormatException e) { throw new ArgumentException("Empreinte SHA-256 hexadécimale invalide.", nameof(expectedSha256), e); }
        if (expected.Length != 32) throw new ArgumentException("Une empreinte SHA-256 de 32 octets est requise.", nameof(expectedSha256));
        if (!CryptographicOperations.FixedTimeEquals(expected, Convert.FromHexString(OfficialAmd64Sha256)))
            throw new InvalidDataException("La DLL Wintun ne correspond pas à la distribution officielle AMD64 approuvée.");

        var result = new WintunDevice();
        try
        {
            // Refuse les partages en écriture et suppression pendant toute la durée de vie du module.
            result.pinnedFile = new FileStream(absoluteDllPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] actual = SHA256.HashData(result.pinnedFile);
            if (!CryptographicOperations.FixedTimeEquals(expected, actual))
                throw new InvalidDataException("Empreinte SHA-256 Wintun incorrecte.");
            // Recherche des dépendances uniquement dans System32, jamais dans le répertoire courant.
            result.library = LoadLibraryExW(absoluteDllPath, IntPtr.Zero, 0x00000800);
            if (result.library == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            result.createAdapter = result.Resolve<CreateAdapter>("WintunCreateAdapter");
            result.openAdapter = result.Resolve<OpenAdapter>("WintunOpenAdapter");
            result.closeAdapter = result.Resolve<CloseAdapter>("WintunCloseAdapter");
            result.getAdapterLuid = result.Resolve<GetAdapterLuid>("WintunGetAdapterLUID");
            result.startSession = result.Resolve<StartSession>("WintunStartSession");
            result.endSession = result.Resolve<EndSession>("WintunEndSession");
            result.getReadWaitEvent = result.Resolve<GetReadWaitEvent>("WintunGetReadWaitEvent");
            result.receivePacket = result.Resolve<ReceivePacket>("WintunReceivePacket");
            result.releasePacket = result.Resolve<ReleasePacket>("WintunReleaseReceivePacket");
            result.allocatePacket = result.Resolve<AllocatePacket>("WintunAllocateSendPacket");
            result.sendPacket = result.Resolve<SendPacket>("WintunSendPacket");
            return result;
        }
        catch { result.Dispose(); throw; }
    }

    /// <summary>Crée ou ouvre un adaptateur ; la création peut installer un pilote.</summary>
    public void Open(string name, bool create, string? tunnelType = null, Guid? requestedGuid = null)
    {
        ValidateName(name, nameof(name));
        if (create) ValidateName(tunnelType, nameof(tunnelType));
        else if (tunnelType is not null || requestedGuid is not null) throw new ArgumentException("Les options de création exigent create=true.");
        lock (gate)
        {
            ThrowIfDisposed();
            if (adapter != IntPtr.Zero) throw new InvalidOperationException("Un adaptateur est déjà ouvert.");
            IntPtr guid = IntPtr.Zero;
            try
            {
                if (requestedGuid.HasValue) { guid = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>()); Marshal.StructureToPtr(requestedGuid.Value, guid, false); }
                adapter = create ? createAdapter!(name, tunnelType!, guid) : openAdapter!(name);
                if (adapter == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (create)
                {
                    createdAdapter = true;
                    createdInterface = GetInterfaceGuid();
                    createdDeviceInstance = FindPresentPnpInstance(createdInterface.Value);
                }
            }
            finally { if (guid != IntPtr.Zero) Marshal.FreeHGlobal(guid); }
        }
    }

    public void Start(uint capacity = 0x400000)
    {
        if (capacity < MinCapacity || capacity > MaxCapacity || (capacity & (capacity - 1)) != 0)
            throw new ArgumentOutOfRangeException(nameof(capacity));
        lock (gate)
        {
            ThrowIfDisposed();
            if (adapter == IntPtr.Zero || session != IntPtr.Zero) throw new InvalidOperationException("Un adaptateur ouvert sans session est requis.");
            session = startSession!(adapter, capacity);
            if (session == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    internal Guid GetInterfaceGuid()
    {
        lock (gate)
        {
            ThrowIfDisposed();
            if (adapter == IntPtr.Zero) throw new InvalidOperationException("Adaptateur Wintun absent.");
            getAdapterLuid!(adapter, out ulong luid);
            uint result = ConvertInterfaceLuidToGuid(ref luid, out Guid id);
            if (result != 0 || id == Guid.Empty) throw new Win32Exception((int)result);
            return id;
        }
    }

    /// <summary>Identifie exactement l'interface Windows ouverte par Wintun.</summary>
    public uint GetInterfaceIndex()
    {
        lock (gate)
        {
            ThrowIfDisposed();
            if (adapter == IntPtr.Zero) throw new InvalidOperationException("Adaptateur Wintun absent.");
            getAdapterLuid!(adapter, out ulong luid);
            uint result = ConvertInterfaceLuidToIndex(ref luid, out uint index);
            if (result != 0 || index == 0) throw new Win32Exception((int)result);
            return index;
        }
    }

    /// <summary>Retourne null lorsque l'anneau est vide ; la copie reste propriété de l'appelant.</summary>
    public byte[]? TryReadPacket()
    {
        lock (gate)
        {
            EnsureSession();
            IntPtr packet = receivePacket!(session, out uint size);
            if (packet == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == NoMoreItems) return null;
                throw new Win32Exception(error);
            }
            try
            {
                if (size == 0 || size > MaxPacket) throw new InvalidDataException("Taille de paquet Wintun invalide.");
                byte[] result = new byte[size];
                Marshal.Copy(packet, result, 0, result.Length);
                return result;
            }
            finally { releasePacket!(session, packet); }
        }
    }

    /// <summary>Attend le prochain paquet sans sonder l'anneau ; l'annulation et la fermeture interrompent l'attente.</summary>
    public async ValueTask<byte[]> ReadPacketAsync(CancellationToken cancellationToken)
    {
        CancellationTokenSource? stop = null;
        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task pending;
                lock (gate)
                {
                    EnsureSession();
                    byte[]? packet = TryReadPacket();
                    if (packet is not null) return packet;
                    readEvent ??= DuplicateReadEvent();
                    stop ??= CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lifetime.Token);
                    // L'enregistrement est créé sous gate avant que Dispose puisse fermer l'événement.
                    // RegisterWaitForSingleObject conserve le SafeHandle jusqu'à son désenregistrement.
                    pending = WintunEventWait.WaitAsync(readEvent, stop.Token);
                }
                try { await pending.ConfigureAwait(false); }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && lifetime.IsCancellationRequested)
                { throw new ObjectDisposedException(nameof(WintunDevice)); }
            }
        }
        finally { stop?.Dispose(); }
    }

    // Appelé sous gate, une seule fois par session et seulement si l'anneau est vide.
    private EventWaitHandle DuplicateReadEvent()
    {
        IntPtr source = getReadWaitEvent!(session);
        if (source == IntPtr.Zero) throw new InvalidOperationException("Événement de lecture Wintun absent.");
        var wait = new EventWaitHandle(false, EventResetMode.AutoReset);
        IntPtr process = GetCurrentProcess();
        if (!DuplicateHandle(process, source, process, out IntPtr duplicate, 0, false, 2))
        {
            int error = Marshal.GetLastWin32Error();
            wait.Dispose();
            throw new Win32Exception(error);
        }
        var previous = wait.SafeWaitHandle;
        wait.SafeWaitHandle = new SafeWaitHandle(duplicate, ownsHandle: true);
        previous.Dispose();
        return wait;
    }

    /// <summary>Retourne false si l'anneau d'envoi est plein ; le paquet est injecté dans l'adaptateur.</summary>
    public bool TryWritePacket(byte[] packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.Length == 0 || packet.Length > MaxPacket || (packet[0] >> 4 is not (4 or 6)))
            throw new ArgumentException("Un paquet IPv4 ou IPv6 non vide est requis.", nameof(packet));
        lock (gate)
        {
            EnsureSession();
            IntPtr buffer = allocatePacket!(session, (uint)packet.Length);
            if (buffer == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == BufferOverflow) return false;
                throw new Win32Exception(error);
            }
            Marshal.Copy(packet, 0, buffer, packet.Length);
            sendPacket!(session, buffer);
            return true;
        }
    }

    private static void ValidateName(string? value, string parameter)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 127 || value.Contains('\0'))
            throw new ArgumentException("Nom d'adaptateur ou de type invalide.", parameter);
    }
    private T Resolve<T>(string name) where T : Delegate
    {
        IntPtr address = GetProcAddress(library, name);
        if (address == IntPtr.Zero) throw new EntryPointNotFoundException(name);
        return Marshal.GetDelegateForFunctionPointer<T>(address);
    }
    private void ThrowIfDisposed() { ObjectDisposedException.ThrowIf(library == IntPtr.Zero, this); }
    private void EnsureSession() { ThrowIfDisposed(); if (session == IntPtr.Zero) throw new InvalidOperationException("Session Wintun absente."); }

    ~WintunDevice() { try { Dispose(); } catch { /* Un finaliseur ne doit pas arrêter le processus. */ } }

    // Closing a newly created adapter initiates PnP removal. The OS inventory
    // can still contain it after WintunCloseAdapter returns. Reconnection must
    // observe retirement before trying the same explicitly owned identity.
    public async ValueTask DisposeAsync()
    {
        Guid? owned;
        bool created;
        string? instance;
        lock (gate) { owned = createdInterface; created = createdAdapter; instance = createdDeviceInstance; }
        try
        {
            Trace("dispose_async_begin");
            Dispose();
            Trace("native_dispose_returned");
            if (created && (owned is null || instance is null)) throw new WintunCleanupUnconfirmedException("Identité de l'adaptateur créé inconnue ; retrait non confirmé");
            if (owned is { } id)
                // IP Helper may retain a Down row after the real devnode has
                // disappeared. Check the exact PnP instance captured at create.
                await WaitForOwnedRemovalAsync(id, expected => {
                    if (expected != id) throw new WintunCleanupUnconfirmedException("Identité de retrait incohérente");
                    return NativePnpDevicePresent(instance!);
                },
                    TimeSpan.FromSeconds(30), CancellationToken.None).ConfigureAwait(false);
            Trace("retirement_confirmed");
        }
        catch (WintunCleanupUnconfirmedException) { throw; }
        catch (Exception error) { throw new WintunCleanupUnconfirmedException("Nettoyage Wintun non confirmé", error); }
    }

    internal static bool NativePnpDevicePresent(string instance)
    {
        if (string.IsNullOrWhiteSpace(instance) || instance.Length > 1024 || instance.Contains('\0'))
            throw new ArgumentException("Identité PnP invalide", nameof(instance));
        uint result = CM_Locate_DevNodeW(out _, instance, 0); // NORMAL, never PHANTOM
        return result switch {
            0 => true,
            0x0d => false, // CR_NO_SUCH_DEVNODE
            _ => throw new WintunCleanupUnconfirmedException($"Observation PnP impossible ({result})")
        };
    }

    internal static string FindPresentPnpInstance(Guid interfaceId)
    {
        if (interfaceId == Guid.Empty) throw new ArgumentException("Identité d'interface absente", nameof(interfaceId));
        var netClass = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        IntPtr devices = SetupDiGetClassDevsW(ref netClass, null, IntPtr.Zero, 2); // PRESENT
        if (devices == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        string? found = null;
        try
        {
            for (uint i = 0; ; i++)
            {
                var info = new DeviceInfoData { Size = (uint)Marshal.SizeOf<DeviceInfoData>() };
                if (!SetupDiEnumDeviceInfo(devices, i, ref info))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 259) break;
                    throw new Win32Exception(error);
                }
                IntPtr handle = SetupDiOpenDevRegKey(devices, ref info, 1, 0, 2, 0x20019);
                if (handle == new IntPtr(-1))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error is 2 or 3 || error == unchecked((int)0xe0000204)) continue; // no driver key
                    throw new Win32Exception(error); // unknown device cannot be ruled out as a duplicate
                }
                using var safe = new SafeRegistryHandle(handle, ownsHandle: true);
                using var key = RegistryKey.FromHandle(safe);
                if (key.GetValue("NetCfgInstanceId") is not string value || !Guid.TryParse(value, out var candidate) || candidate != interfaceId) continue;
                var name = new StringBuilder(1024);
                if (!SetupDiGetDeviceInstanceIdW(devices, ref info, name, (uint)name.Capacity, out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (found is not null) throw new WintunCleanupUnconfirmedException("Attribution PnP ambiguë");
                found = name.ToString();
            }
            if (found is null || !NativePnpDevicePresent(found))
                throw new WintunCleanupUnconfirmedException("Attribution PnP de l'adaptateur créé absente");
            return found;
        }
        finally { SetupDiDestroyDeviceInfoList(devices); }
    }

    internal static bool NativeInterfacePresent(Guid id)
    {
        if (id == Guid.Empty) throw new ArgumentException("Identité d'interface absente", nameof(id));
        uint result = ConvertInterfaceGuidToLuid(ref id, out ulong luid);
        if (result == 0 && luid != 0)
        {
            var row = new MibIfRow2Lookup { Luid = luid };
            // State-only lookup. A full NetworkInterface snapshot also requests
            // NDIS statistics, which can block while the adapter is retiring.
            uint state = GetIfEntry2Ex(2, ref row); // MibIfEntryNormalWithoutStatistics
            if (state == 2) return false; // ERROR_FILE_NOT_FOUND: LUID retired
            if (state != 0) throw new Win32Exception((int)state);
            if (row.InterfaceGuid != id) throw new WintunCleanupUnconfirmedException("Identité d'interface native incohérente");
            return row.OperStatus != OperationalStatus.NotPresent;
        }
        // Both pointers are provided and the GUID was captured from the owned
        // adapter. ERROR_INVALID_PARAMETER with a null result is the native
        // lookup's absent-GUID result; every other failure stays uncertain.
        if (result == 87 && luid == 0) return false;
        throw new Win32Exception((int)result);
    }

    internal static async Task RunWithCleanupAsync(Func<Task> run, Func<ValueTask> cleanup)
    {
        Exception? primary = null;
        try { await run().ConfigureAwait(false); }
        catch (Exception error) { primary = error; }
        try { await cleanup().ConfigureAwait(false); }
        catch (Exception error)
        {
            if (primary is not null) throw new AggregateException("Session et nettoyage Wintun échoués", primary, error);
            throw new WintunCleanupUnconfirmedException("Nettoyage Wintun non confirmé", error);
        }
        if (primary is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(primary).Throw();
    }

    internal static async Task WaitForOwnedRemovalAsync(Guid owned, Func<Guid, bool> present,
        TimeSpan timeout, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(present);
        if (owned == Guid.Empty || timeout <= TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(timeout));
        var elapsed = Stopwatch.StartNew();
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            if (elapsed.Elapsed >= timeout) throw new WintunCleanupUnconfirmedException("Retrait de l'interface Wintun possédée non confirmé");
            // Native enumeration cannot be interrupted; a late observation is
            // refused, even when it eventually reports absence.
            bool exists = present(owned);
            stop.ThrowIfCancellationRequested();
            if (elapsed.Elapsed >= timeout) throw new WintunCleanupUnconfirmedException("Observation du retrait Wintun trop tardive");
            if (!exists) return;
            await Task.Delay(TimeSpan.FromMilliseconds(Math.Max(1, Math.Min(100, (timeout - elapsed.Elapsed).TotalMilliseconds))), stop)
                .ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            Trace("lifetime_cancel_begin");
            lifetime.Cancel();
            Trace("lifetime_cancel_returned");
            try { if (session != IntPtr.Zero) { Trace("end_session_begin"); endSession!(session); session = IntPtr.Zero; Trace("end_session_returned"); } }
            finally
            {
                // Les enregistrements actifs conservent leur référence au SafeHandle jusqu'au nettoyage.
                Trace("read_event_close_begin"); readEvent?.Dispose(); readEvent = null; Trace("read_event_close_returned");
                try { if (adapter != IntPtr.Zero) { Trace("close_adapter_begin"); closeAdapter!(adapter); adapter = IntPtr.Zero; Trace("close_adapter_returned"); } }
                finally
                {
                    if (library != IntPtr.Zero) { Trace("free_library_begin"); FreeLibrary(library); library = IntPtr.Zero; Trace("free_library_returned"); }
                    pinnedFile?.Dispose(); pinnedFile = null;
                }
            }
        }
        GC.SuppressFinalize(this);
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)] private delegate IntPtr CreateAdapter(string name, string tunnelType, IntPtr guid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)] private delegate IntPtr OpenAdapter(string name);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void CloseAdapter(IntPtr adapter);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void GetAdapterLuid(IntPtr adapter, out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate IntPtr StartSession(IntPtr adapter, uint capacity);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void EndSession(IntPtr session);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate IntPtr GetReadWaitEvent(IntPtr session);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate IntPtr ReceivePacket(IntPtr session, out uint size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void ReleasePacket(IntPtr session, IntPtr packet);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate IntPtr AllocatePacket(IntPtr session, uint size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void SendPacket(IntPtr session, IntPtr packet);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr LoadLibraryExW(string fileName, IntPtr file, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)] private static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr source, IntPtr targetProcess, out IntPtr target, uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);
    [DllImport("iphlpapi.dll", SetLastError = false)] private static extern uint ConvertInterfaceLuidToGuid(ref ulong luid, out Guid id);
    [DllImport("iphlpapi.dll", SetLastError = false)] private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);
    [DllImport("iphlpapi.dll", SetLastError = false)] private static extern uint ConvertInterfaceGuidToLuid(ref Guid id, out ulong luid);
    // MIB_IF_ROW2, Windows x64 ABI. Reserve the full native row even though only
    // identity and operational state are consumed. Wintun.Load requires x64.
    [StructLayout(LayoutKind.Explicit, Size = 1352)]
    private struct MibIfRow2Lookup
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(12)] public Guid InterfaceGuid;
        [FieldOffset(1156)] public OperationalStatus OperStatus;
    }
    [DllImport("iphlpapi.dll", SetLastError = false)] private static extern uint GetIfEntry2Ex(int level, ref MibIfRow2Lookup row);
    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfoData { public uint Size; public Guid ClassGuid; public uint DevInst; public UIntPtr Reserved; }
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr SetupDiGetClassDevsW(ref Guid classGuid, string? enumerator, IntPtr parent, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetupDiEnumDeviceInfo(IntPtr devices, uint index, ref DeviceInfoData info);
    [DllImport("setupapi.dll", SetLastError = true)] private static extern IntPtr SetupDiOpenDevRegKey(IntPtr devices, ref DeviceInfoData info, uint scope, uint profile, uint keyType, uint access);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetupDiGetDeviceInstanceIdW(IntPtr devices, ref DeviceInfoData info, StringBuilder name, uint capacity, out uint needed);
    [DllImport("setupapi.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetupDiDestroyDeviceInfoList(IntPtr devices);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern uint CM_Locate_DevNodeW(out uint devInst, string instance, uint flags);
}

internal sealed class WintunCleanupUnconfirmedException(string message, Exception? inner = null)
    : InvalidOperationException(message, inner);

// L'enregistrement ne prend jamais possession du handle Wintun : l'appelant fournit un duplicata.
internal static class WintunEventWait
{
    internal static async Task WaitAsync(WaitHandle handle, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle registration = ThreadPool.RegisterWaitForSingleObject(handle,
            static (state, _) => ((TaskCompletionSource)state!).TrySetResult(), completion, Timeout.Infinite, true);
        try
        {
            using var cancellation = cancellationToken.Register(static state =>
            {
                var (source, token) = ((TaskCompletionSource, CancellationToken))state!;
                source.TrySetCanceled(token);
            }, (completion, cancellationToken));
            await completion.Task.ConfigureAwait(false);
        }
        finally { registration.Unregister(null); }
    }
}
