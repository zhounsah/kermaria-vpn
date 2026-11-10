using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Net;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeVpn.Ras;

internal readonly record struct NativeDialResult(uint Error, nint Handle);
internal readonly record struct NativeDialStatus(uint Error, uint State, uint ConnectionError,
    IPAddress? LocalEndpoint = null, IPAddress? RemoteEndpoint = null);

// La mémoire native et le délégué restent enracinés jusqu'à la confirmation
// explicite que le handle n'est plus valable.
internal interface IRasDialDriver
{
    Task<NativeDialResult> StartAsync(RasConfiguration configuration);
    NativeDialStatus Status(nint handle);
    bool TryProjection(nint handle, RasVpnProtocol protocol, out RasProjection projection);
    uint HangUp(nint handle);
    void ReleaseAfterConfirmedTeardown();
}

internal sealed unsafe class RasNativeAdapter : IRasDialDriver
{
    private readonly ManualResetEventSlim release = new(false);
    private readonly TaskCompletionSource<NativeDialResult> started = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private RASDIALFUNC? callback;
    private RASDIALPARAMSW* parameters;
    private RASDIALEXTENSIONS* extensions;
    private int noticeError;
    private int noticeCount;
    private int noticeState;
    internal string NoticeDiagnostic => $"callbacks={Volatile.Read(ref noticeCount)};last_state={Volatile.Read(ref noticeState)};last_error={Volatile.Read(ref noticeError)}";
    private Thread? thread;
    internal string ProjectionDiagnostic { get; private set; } = "not_read";
    internal string StatusDiagnostic { get; private set; } = "not_read";

    internal static bool HasExistingConnection(string entryName, Guid entryId)
    {
        uint bytes = 0, count = 0;
        uint result = PInvoke.RasEnumConnections(null, &bytes, &count);
        if (result == 0 && count == 0) return false;
        if (result != 603 || bytes < sizeof(RASCONNW) || bytes > 1024 * 1024)
            throw new InvalidOperationException($"Énumération RAS impossible ({result}).");
        byte* buffer = (byte*)NativeMemory.AllocZeroed(bytes);
        try
        {
            var entries = (RASCONNW*)buffer;
            entries[0].dwSize = (uint)sizeof(RASCONNW);
            uint capacity = bytes;
            result = PInvoke.RasEnumConnections(entries, &bytes, &count);
            if (result != 0 || bytes > capacity || count > capacity / sizeof(RASCONNW))
                throw new InvalidOperationException($"Énumération RAS incohérente ({result}).");
            for (int i = 0; i < count; i++)
            {
                var chars = entries[i].szEntryName.AsSpan();
                int end = chars.IndexOf('\0');
                if (end < 0) throw new InvalidOperationException("Nom RAS non terminé.");
                if (chars[..end].Equals(entryName, StringComparison.OrdinalIgnoreCase) || entries[i].guidEntry == entryId)
                    return true;
            }
            return false;
        }
        finally { NativeMemory.Free(buffer); }
    }

    public Task<NativeDialResult> StartAsync(RasConfiguration configuration)
    {
        if (thread is not null) throw new InvalidOperationException("Une seule tentative par adaptateur.");
        thread = new Thread(() => DialThread(configuration)) { IsBackground = true, Name = "Kermaria RAS" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return started.Task;
    }

    private void DialThread(RasConfiguration c)
    {
        try
        {
            parameters = (RASDIALPARAMSW*)NativeMemory.AllocZeroed((nuint)sizeof(RASDIALPARAMSW));
            extensions = (RASDIALEXTENSIONS*)NativeMemory.AllocZeroed((nuint)sizeof(RASDIALEXTENSIONS));
            parameters->dwSize = (uint)sizeof(RASDIALPARAMSW);
            extensions->dwSize = (uint)sizeof(RASDIALEXTENSIONS);
            if (c.EntryName.Length >= parameters->szEntryName.AsSpan().Length) throw new ArgumentException("Nom RAS trop long.");
            c.EntryName.AsSpan().CopyTo(parameters->szEntryName.AsSpan());
            if (c.Authentication == RasAuthentication.LabMschapV2)
            {
                if (c.UserName is null || c.Password is null || c.UserName.Length >= parameters->szUserName.AsSpan().Length ||
                    (c.Domain?.Length ?? 0) >= parameters->szDomain.AsSpan().Length || c.Password.Length >= parameters->szPassword.AsSpan().Length)
                    throw new ArgumentException("Identifiants RAS invalides.");
                c.UserName.AsSpan().CopyTo(parameters->szUserName.AsSpan());
                c.Domain.AsSpan().CopyTo(parameters->szDomain.AsSpan());
                nint secret = Marshal.SecureStringToGlobalAllocUnicode(c.Password);
                try { new ReadOnlySpan<char>((void*)secret, c.Password.Length).CopyTo(parameters->szPassword.AsSpan()); }
                finally { Marshal.ZeroFreeGlobalAllocUnicode(secret); }
            }
            callback = (_, state, error) => { Interlocked.Increment(ref noticeCount); Interlocked.Exchange(ref noticeState, (int)state); if (error != 0) Interlocked.CompareExchange(ref noticeError, (int)error, 0); };
            HRASCONN handle = default;
            uint status;
            try
            {
                fixed (char* path = c.PhonebookPath)
                    status = PInvoke.RasDial(extensions, new PCWSTR(path), parameters, 0,
                        (void*)Marshal.GetFunctionPointerForDelegate(callback), &handle);
            }
            finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(parameters->szPassword.AsSpan())); }
            started.TrySetResult(new(status, (nint)handle.Value));
            // RasDial effectue les rappels dans le contexte du thread appelant.
            PumpNotifications();
        }
        catch (Exception e) { started.TrySetException(e); }
        finally
        {
            if (parameters != null)
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(parameters, sizeof(RASDIALPARAMSW)));
                NativeMemory.Free(parameters);
                parameters = null;
            }
            if (extensions != null)
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(extensions, sizeof(RASDIALEXTENSIONS)));
                NativeMemory.Free(extensions);
                extensions = null;
            }
            GC.KeepAlive(callback);
            callback = null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Message
    {
        internal nint Window;
        internal uint Id;
        internal nuint WParam;
        internal nint LParam;
        internal uint Time;
        internal int X, Y;
        internal uint Private;
    }
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern uint MsgWaitForMultipleObjectsEx(uint count, nint[] handles, uint milliseconds, uint mask, uint flags);
    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PeekMessageW(out Message message, nint window, uint minimum, uint maximum, uint remove);
    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TranslateMessage(ref Message message);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint DispatchMessageW(ref Message message);
    private void PumpNotifications()
    {
        // RasDial captures this calling thread for asynchronous notification.
        // Keep its message/COM queue running without allowing an interactive auth fallback.
        nint[] handles = [release.WaitHandle.SafeWaitHandle.DangerousGetHandle()];
        while (!release.IsSet)
        {
            uint wait = MsgWaitForMultipleObjectsEx(1, handles, 1000, 0x04FF, 0x0006);
            if (wait == 0) break;
            if (wait == uint.MaxValue) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            while (PeekMessageW(out var message, 0, 0, 0, 1))
            {
                TranslateMessage(ref message);
                DispatchMessageW(ref message);
            }
        }
    }

    public NativeDialStatus Status(nint handle)
    {
        var status = new RASCONNSTATUSW { dwSize = (uint)sizeof(RASCONNSTATUSW) };
        uint result = PInvoke.RasGetConnectStatus(new HRASCONN((void*)handle), &status);
        StatusDiagnostic = $"api={result};state={(uint)status.rasconnstate};error={status.dwError};local_type={status.localEndPoint.dwType};remote_type={status.remoteEndPoint.dwType}";
        uint callbackError = (uint)Volatile.Read(ref noticeError);
        return new(result, (uint)status.rasconnstate, status.dwError != 0 ? status.dwError : callbackError,
            Endpoint(status.localEndPoint), Endpoint(status.remoteEndPoint));
    }

    private static IPAddress? Endpoint(RASTUNNELENDPOINT endpoint)
    {
        if (endpoint.dwType != 1) return null;
        var ip = endpoint.Anonymous.ipv4.S_un.S_un_b;
        if (ip.s_b1 == 0) return null;
        return new IPAddress(new byte[] { ip.s_b1, ip.s_b2, ip.s_b3, ip.s_b4 });
    }

    public bool TryProjection(nint handle, RasVpnProtocol protocol, out RasProjection projection)
    {
        if (protocol == RasVpnProtocol.L2tp) return TryPppProjection(handle, out projection);
        // Windows Server 2025 reports 116 bytes for the 601 projection while
        // the current SDK describes a 108-byte common prefix. Accept bounded
        // OS extensions, and decode only the SDK-defined prefix we actually own.
        const uint capacity = 4096;
        byte* memory = (byte*)NativeMemory.AllocZeroed(capacity);
        try
        {
            var header = (RAS_PROJECTION_INFO*)memory;
            header->version = RASAPIVERSION.RASAPIVERSION_601;
            header->type = protocol == RasVpnProtocol.Ikev2 ? RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2 : RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP;
            uint bytes = capacity;
            uint result = PInvoke.RasGetProjectionInfoEx(new HRASCONN((void*)handle), header, &bytes);
            var raw = *header;
            ProjectionDiagnostic = $"api={result};bytes={bytes};known_prefix={sizeof(RAS_PROJECTION_INFO)};version={(uint)raw.version};type={(uint)raw.type}";
            if (raw.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2)
                ProjectionDiagnostic += $";auth={raw.Anonymous.ikev2.dwAuthenticationProtocol};cipher={raw.Anonymous.ikev2.dwEncryptionMethod};ipv4_error={raw.Anonymous.ikev2.dwIPv4NegotiationError}";
            if (result == 0 && bytes >= sizeof(RAS_PROJECTION_INFO) && bytes <= capacity && RasProjectionReader.HasExpectedAuthentication(raw, protocol))
                return RasProjectionReader.TryDecode(raw, (uint)sizeof(RAS_PROJECTION_INFO), protocol, out projection);
            projection = default;
            return false;
        }
        finally { CryptographicOperations.ZeroMemory(new Span<byte>(memory, (int)capacity)); NativeMemory.Free(memory); }
    }

    private bool TryPppProjection(nint handle, out RasProjection projection)
    {
        var ip = new RASPPPIPW { dwSize = (uint)sizeof(RASPPPIPW) };
        var lcp = new RASPPPLCPW { dwSize = (uint)sizeof(RASPPPLCPW) };
        uint ipBytes = (uint)sizeof(RASPPPIPW), lcpBytes = (uint)sizeof(RASPPPLCPW);
        uint ipError = PInvoke.RasGetProjectionInfo(new HRASCONN((void*)handle), RASPROJECTION.RASP_PppIp, &ip, &ipBytes);
        uint lcpError = PInvoke.RasGetProjectionInfo(new HRASCONN((void*)handle), RASPROJECTION.RASP_PppLcp, &lcp, &lcpBytes);
        ProjectionDiagnostic = $"ppp_ip_api={ipError};ppp_error={ip.dwError};lcp_api={lcpError};lcp_error={lcp.dwError};auth={lcp.dwAuthenticationProtocol};auth_data={lcp.dwAuthenticationData};server_auth={lcp.dwServerAuthenticationProtocol};server_auth_data={lcp.dwServerAuthenticationData};ip_bytes={ipBytes};lcp_bytes={lcpBytes};bundled={(bool)lcp.fBundled}";
        projection = default;
        if (ipError != 0 || lcpError != 0 || ip.dwError != 0 || lcp.dwError != 0 || ipBytes != sizeof(RASPPPIPW) || lcpBytes != sizeof(RASPPPLCPW) || lcp.fBundled || lcp.fMultilink ||
            !RasProjectionReader.HasExpectedPppAuthentication((uint)lcp.dwAuthenticationProtocol, (uint)lcp.dwAuthenticationData, (uint)lcp.dwServerAuthenticationProtocol, (uint)lcp.dwServerAuthenticationData))
            return false;
        var chars = ip.szIpAddress.AsSpan(); int end = chars.IndexOf('\0');
        if (end < 1 || !IPAddress.TryParse(new string(chars[..end]), out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return false;
        var b = address.GetAddressBytes();
        if (!(b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168)) return false;
        projection = new RasProjection(RasVpnProtocol.L2tp, address);
        return true;
    }

    public uint HangUp(nint handle) => PInvoke.RasHangUp(new HRASCONN((void*)handle));
    public void ReleaseAfterConfirmedTeardown() => release.Set();
}
