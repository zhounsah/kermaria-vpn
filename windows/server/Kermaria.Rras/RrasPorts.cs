using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Rras;

// The device type and condition are untrusted diagnostics, not a tunnel or identity.
public sealed record ReportedRrasPort(string DeviceType, uint RawCondition, ObservedTunnel Tunnel);
public sealed record PortSnapshot(SessionReadStatus Status, IReadOnlyList<ReportedRrasPort> Ports, uint? ErrorCode);

public sealed class WindowsRrasPortReader
{
    private const uint MaximumPorts = 4096;
    private const uint PreferredBytes = 4 * 1024 * 1024;
    private static PortSnapshot Unavailable(uint? error = null) => new(SessionReadStatus.Unavailable, Array.Empty<ReportedRrasPort>(), error);

    // All local ports (including available ports); this does not enumerate sessions.
    public PortSnapshot Read() => OperatingSystem.IsWindowsVersionAtLeast(5) ? ReadWindows() : Unavailable();

    [SupportedOSPlatform("windows5.0")]
    private static unsafe PortSnapshot ReadWindows()
    {
        nint server = 0;
        byte* buffer = null;
        try
        {
            uint error = PInvoke.MprAdminServerConnect(default(PWSTR), &server);
            if (error != 0) return Unavailable(error);
            if (server == 0) return Unavailable();
            uint count = 0, total = 0, resume = 0;
            error = PInvoke.MprAdminPortEnum(server, 0, new HANDLE((nint)(-1)), &buffer, PreferredBytes, &count, &total, &resume);
            if (error != 0) return Unavailable(error);
            if (!PortDecoder.ValidPage(error, count, total, resume, buffer != null)) return Unavailable();
            var result = new List<ReportedRrasPort>((int)count);
            var seen = new HashSet<nint>();
            for (int i = 0; i < count; i++)
            {
                var item = ((RAS_PORT_0*)buffer)[i];
                if (!PortDecoder.TryAdd(item, seen, result)) return Unavailable();
            }
            return new(SessionReadStatus.Available, result.AsReadOnly(), null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException or OverflowException or MarshalDirectiveException)
        { return Unavailable(); }
        finally
        {
            if (buffer != null) PInvoke.MprAdminBufferFree(buffer);
            if (server != 0) PInvoke.MprAdminServerDisconnect(server);
        }
    }
}

internal static class PortDecoder
{
    internal static bool ValidPage(uint error, uint count, uint total, uint resume, bool bufferPresent) =>
        error == 0 && count <= 4096 && count == total && resume == 0 && (count == 0 || bufferPresent);

    internal static bool TryAdd(RAS_PORT_0 item, HashSet<nint> handles, List<ReportedRrasPort> ports)
    {
        nint handle = item.hPort;
        if (handle == 0 || handle == -1 || handles.Contains(handle)) return false;
        if (!ReadText(item.wszPortName.AsSpan(), out _) || !ReadText(item.wszMediaName.AsSpan(), out _) ||
            !ReadText(item.wszDeviceName.AsSpan(), out _) || !ReadText(item.wszDeviceType.AsSpan(), out string type)) return false;
        handles.Add(handle);
        ports.Add(new(type, unchecked((uint)item.dwPortCondition), ObservedTunnel.Unknown));
        return true;
    }
    private static bool ReadText(ReadOnlySpan<char> chars, out string value)
    {
        int end = chars.IndexOf('\0');
        value = string.Empty;
        if (end < 0) return false;
        foreach (char c in chars[..end]) if (char.IsControl(c) || char.IsSurrogate(c)) return false;
        value = new string(chars[..end]);
        return true;
    }
}
