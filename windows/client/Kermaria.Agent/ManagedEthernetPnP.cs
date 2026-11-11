using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Agent;

internal static partial class ManagedEthernetPnP
{
    private const uint NoSuchDevNode = 0x0D;
    private const uint LocatePhantom = 0x01;
    private const uint DifRemove = 0x05;
    private static readonly Guid NetworkClass = new("4d36e972-e325-11ce-bfc1-08002be10318");

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfo
    {
        public int Size;
        public Guid ClassGuid;
        public uint DevInst;
        public nuint Reserved;
    }

    private sealed class DeviceInfoSet : SafeHandleMinusOneIsInvalid
    {
        public DeviceInfoSet() : base(ownsHandle: true) { }

        protected override bool ReleaseHandle() => SetupDiDestroyDeviceInfoList(handle);
    }

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Locate_DevNodeW(out uint node, string id, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_Child(out uint child, uint node, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern DeviceInfoSet SetupDiCreateDeviceInfoList(ref Guid classGuid, IntPtr parent);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiOpenDeviceInfoW(DeviceInfoSet devices, string instance, IntPtr parent, uint flags, ref DeviceInfo data);
    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiCallClassInstaller(uint operation, DeviceInfoSet devices, ref DeviceInfo data);
    [DllImport("setupapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr devices);

    internal static bool ValidRootInstance(string value)
    {
        var parts = value.Split('\\');
        return parts is ["ROOT", { Length: > 0 and <= 48 } enumerator, { Length: > 0 and <= 64 } instance] &&
            enumerator.All(character => char.IsAsciiLetterOrDigit(character) || character == '_') &&
            instance.All(character => char.IsAsciiLetterOrDigit(character) || character is '{' or '}' or '-' or '_');
    }

    internal static bool IsAbsent(string instance)
    {
        RequireInstance(instance);
        return CM_Locate_DevNodeW(out _, instance, LocatePhantom) switch
        {
            0 => false,
            NoSuchDevNode => true,
            _ => throw new IOException("Absence du nœud PnP impossible à vérifier.")
        };
    }

    internal static void RemoveLeaf(string instance)
    {
        RequireInstance(instance);
        if (CM_Locate_DevNodeW(out uint node, instance, 0) != 0 || CM_Get_Child(out _, node, 0) != NoSuchDevNode)
            throw new InvalidOperationException("Le miniport à retirer n’est pas un nœud PnP feuille présent.");

        var classGuid = NetworkClass;
        using var devices = SetupDiCreateDeviceInfoList(ref classGuid, IntPtr.Zero);
        if (devices.IsInvalid)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var data = new DeviceInfo { Size = Marshal.SizeOf<DeviceInfo>() };
        if (!SetupDiOpenDeviceInfoW(devices, instance, IntPtr.Zero, 0, ref data))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (data.ClassGuid != NetworkClass || data.DevInst != node || CM_Get_Child(out _, node, 0) != NoSuchDevNode)
            throw new InvalidOperationException("La cible PnP a changé avant le retrait.");
        if (!SetupDiCallClassInstaller(DifRemove, devices, ref data))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    private static void RequireInstance(string instance)
    {
        if (!ValidRootInstance(instance))
            throw new InvalidDataException("Identité PnP racine invalide.");
    }
}
