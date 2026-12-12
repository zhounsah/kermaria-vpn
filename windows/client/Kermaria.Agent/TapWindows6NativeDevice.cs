
using System.ComponentModel;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Agent;

internal sealed record TapWindows6Binding(Guid InterfaceId, string PnpInstanceId, string MacHex)
{
    internal void Validate()
    {
        if (InterfaceId == Guid.Empty || string.IsNullOrWhiteSpace(PnpInstanceId) ||
            PnpInstanceId.Length > 256 || !PnpInstanceId.StartsWith(@"ROOT\", StringComparison.OrdinalIgnoreCase) ||
            PnpInstanceId.Contains("..", StringComparison.Ordinal) || PnpInstanceId.Contains('/') ||
            string.IsNullOrEmpty(MacHex) || MacHex.Length != 12 || !MacHex.All(Uri.IsHexDigit))
            throw new InvalidDataException("TAP Windows adapter binding invalid.");
        var mac = Convert.FromHexString(MacHex);
        if ((mac[0] & 1) != 0 || mac.All(x => x == 0))
            throw new InvalidDataException("TAP MAC must be unicast and nonzero.");
    }
}

/// <summary>
/// Opens ONLY an already installed TAP-Windows6 adapter whose PnP identity,
/// MAC, and exact Microsoft-signed driver binary were approved beforehand.
/// No driver installation, PnP changes or Windows security policy changes.
/// </summary>
internal sealed class TapWindows6NativeDevice : IAsyncDisposable
{
    internal sealed record Adapter(TapWindows6Binding Binding, int InterfaceIndex)
    {
        internal Guid InterfaceGuid => Binding.InterfaceId;
        internal string PnpId => Binding.PnpInstanceId;
    }
    internal const string ApprovedDriverSha256 =
        "581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1";
    private const uint GenericReadWrite = 0xC0000000;
    private const uint OpenExisting = 3, Overlapped = 0x40000000;
    private const uint GetMacIoctl = 0x00220004, MediaStatusIoctl = 0x00220018;
    private const string NetworkClass = @"SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}";
    [DllImport("iphlpapi.dll")]
    private static extern uint ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);
    internal ulong Luid { get; }
    private readonly FileStream stream;
    private readonly FileStream driverPin;
    private readonly TapWindows6Binding binding;
    private int closed;
    internal Stream Frames => stream;
    internal TapWindows6Binding Binding => binding;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code,
        IntPtr input, int inputLength, IntPtr output, int outputLength,
        out int returned, ref NativeOverlapped request);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetOverlappedResult(SafeFileHandle handle,
        ref NativeOverlapped request, out int returned, [MarshalAs(UnmanagedType.Bool)] bool wait);

    private static int Control(SafeFileHandle handle, uint code, byte[]? input, byte[] output)
    {
        using var completed = new EventWaitHandle(false, EventResetMode.ManualReset);
        // Suppress IOCP notification for this event-based request. FileStream
        // uses IOCP for frame I/O on the same device handle.
        var request = new NativeOverlapped {
            EventHandle = new IntPtr(completed.SafeWaitHandle.DangerousGetHandle().ToInt64() | 1)
        };
        GCHandle inputPin = default, outputPin = default;
        try
        {
            if (input is not null) inputPin = GCHandle.Alloc(input, GCHandleType.Pinned);
            outputPin = GCHandle.Alloc(output, GCHandleType.Pinned);
            if (!DeviceIoControl(handle, code,
                inputPin.IsAllocated ? inputPin.AddrOfPinnedObject() : IntPtr.Zero, input?.Length ?? 0,
                outputPin.AddrOfPinnedObject(), output.Length, out int returned, ref request))
            {
                int error = Marshal.GetLastWin32Error();
                if (error != 997) throw new Win32Exception(error, "TAP control request failed.");
                if (!GetOverlappedResult(handle, ref request, out returned, wait: true))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "TAP control request failed.");
            }
            return returned;
        }
        finally
        {
            if (outputPin.IsAllocated) outputPin.Free();
            if (inputPin.IsAllocated) inputPin.Free();
        }
    }

    private TapWindows6NativeDevice(TapWindows6Binding binding, FileStream stream, FileStream driverPin)
    {
        this.binding = binding;
        var guid = binding.InterfaceId;
        if (ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0 || luid == 0)
            throw new InvalidDataException("TAP interface LUID unavailable.");
        Luid = luid;
        this.stream = stream;
        this.driverPin = driverPin;
    }

    internal static void VerifyInstalledBinding(TapWindows6Binding approved)
    {
        approved.Validate();
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var cls = Registry.LocalMachine.OpenSubKey(NetworkClass) ??
            throw new IOException("Windows network class unavailable.");
        int matches = 0;
        foreach (string subkey in cls.GetSubKeyNames().Where(name =>
            name.Length == 4 && name.All(char.IsAsciiDigit)))
        {
            using var item = cls.OpenSubKey(subkey);
            if (item?.GetValue("NetCfgInstanceId") is not string id ||
                !Guid.TryParse(id, out var guid) || guid != approved.InterfaceId)
                continue;
            if (!string.Equals(item.GetValue("ComponentId") as string, @"root\tap0901", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("TAP PnP metadata differs from approval.");
            using var pnp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + approved.PnpInstanceId);
            if (!string.Equals(pnp?.GetValue("Service") as string, "tap0901", StringComparison.OrdinalIgnoreCase) ||
                pnp?.GetValue("HardwareID") is not string[] hardware ||
                !hardware.Any(x => x.Contains("tap0901", StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Not a TAP-Windows6 driver instance.");
            matches++;
        }
        // The network-class key contains no PnpInstanceID on the official TAP driver.
        // Require the exact Windows PnP mapping through a separate read-only WMI query.
        int wmiMatches = 0;
        using (var query = new ManagementObjectSearcher("SELECT GUID,PNPDeviceID,ServiceName FROM Win32_NetworkAdapter"))
        using (var adapters = query.Get())
        {
            foreach (ManagementObject item in adapters)
            {
                using (item)
                {
                    if (!Guid.TryParse(item["GUID"] as string, out var guid) || guid != approved.InterfaceId)
                        continue;
                    if (!string.Equals(item["PNPDeviceID"] as string, approved.PnpInstanceId, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(item["ServiceName"] as string, "tap0901", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Windows TAP PnP mapping differs from the approved identity.");
                    wmiMatches++;
                }
            }
        }
        if (wmiMatches != 1) throw new InvalidDataException("Windows TAP PnP mapping absent or ambiguous.");
        var nic = NetworkInterface.GetAllNetworkInterfaces()
            .Where(x => Guid.TryParse(x.Id, out var guid) && guid == approved.InterfaceId).ToArray();
        if (matches != 1 || nic.Length != 1 ||
            !string.Equals(Convert.ToHexString(nic[0].GetPhysicalAddress().GetAddressBytes()),
                approved.MacHex, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("TAP adapter identity absent or ambiguous.");
    }

    internal static IReadOnlyList<Adapter> Discover()
    {
        if (!OperatingSystem.IsWindows()) return [];
        var interfaces = NetworkInterface.GetAllNetworkInterfaces();
        var found = new List<Adapter>();
        using var query = new ManagementObjectSearcher(
            "SELECT GUID,PNPDeviceID,InterfaceIndex FROM Win32_NetworkAdapter WHERE ServiceName = 'tap0901'");
        using var adapters = query.Get();
        foreach (ManagementObject item in adapters)
        {
            using (item)
            {
                if (!Guid.TryParse(item["GUID"] as string, out var id) || id == Guid.Empty ||
                    item["PNPDeviceID"] is not string pnp || item["InterfaceIndex"] is not uint index ||
                    index == 0 || index > int.MaxValue)
                    continue;
                var matches = interfaces.Where(nic => Guid.TryParse(nic.Id, out var guid) && guid == id).ToArray();
                if (matches.Length != 1) continue;
                var binding = new TapWindows6Binding(id, pnp,
                    Convert.ToHexString(matches[0].GetPhysicalAddress().GetAddressBytes()));
                try { binding.Validate(); }
                catch (InvalidDataException) { continue; }
                found.Add(new(binding, (int)index));
            }
        }
        return found.GroupBy(adapter => adapter.InterfaceGuid)
            .Where(group => group.Count() == 1).Select(group => group.Single()).ToArray();
    }

    internal static FileStream PinApprovedDriver()
    {
        string path = Path.Combine(Environment.SystemDirectory, "drivers", "tap0901.sys");
        var driver = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(driver), Convert.FromHexString(ApprovedDriverSha256)))
                throw new InvalidDataException("TAP binary hash differs from signed reference.");
            return driver;
        }
        catch { driver.Dispose(); throw; }
    }

    internal static TapWindows6NativeDevice OpenApproved(TapWindows6Binding approved)
    {
        VerifyInstalledBinding(approved);
        var driver = PinApprovedDriver();
        try
        {
            string devicePath = @"\\.\Global\" + approved.InterfaceId.ToString("B").ToUpperInvariant() + ".tap";
            SafeFileHandle handle = CreateFileW(devicePath, GenericReadWrite, 0,
                IntPtr.Zero, OpenExisting, Overlapped, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int code = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(code, "Approved TAP device is not available.");
            }
            // A device read/write is one frame. Managed buffering can merge
            // consecutive packets or defer a short packet indefinitely.
            var stream = new FileStream(handle, FileAccess.ReadWrite, bufferSize: 1, isAsync: true);
            try
            {
                VerifyInstalledBinding(approved);
                byte[] mac = new byte[6];
                if (Control(stream.SafeFileHandle, GetMacIoctl, null, mac) != mac.Length ||
                    !CryptographicOperations.FixedTimeEquals(mac, Convert.FromHexString(approved.MacHex)))
                    throw new InvalidDataException("Opened TAP MAC differs from PnP approval.");
                return new(approved, stream, driver);
            }
            catch { stream.Dispose(); throw; }
        }
        catch { driver.Dispose(); throw; }
    }

    internal void SetMediaConnected(bool connected)
    {
        if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(TapWindows6NativeDevice));
        byte[] status = BitConverter.GetBytes(connected ? 1 : 0);
        // TAP-Windows6 takes a four-byte ULONG and reports one output byte.
        byte[] output = new byte[1];
        if (Control(stream.SafeFileHandle, MediaStatusIoctl, status, output) != output.Length ||
            output[0] != status[0])
            throw new IOException("TAP media state could not be confirmed.");
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        // The official TAP cleanup path drops media when the handle closes.
        // In particular, disposal after a failed admission must not hide it.
        try { await stream.DisposeAsync().ConfigureAwait(false); }
        finally { await driverPin.DisposeAsync().ConfigureAwait(false); }
    }
}
