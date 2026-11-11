using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Agent;

internal sealed record ManagedEthernetPackage(string PublishedInf, string InfSha256, string SysSha256, string CatSha256)
{
    internal bool Valid() => PublishedInf is { Length: >= 8 and <= 16 } &&
        PublishedInf.StartsWith("oem", StringComparison.OrdinalIgnoreCase) &&
        PublishedInf.EndsWith(".inf", StringComparison.OrdinalIgnoreCase) &&
        PublishedInf[3..^4].All(char.IsAsciiDigit) &&
        IsHash(InfSha256) && IsHash(SysSha256) && IsHash(CatSha256);

    private static bool IsHash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
}

internal static partial class ManagedEthernetPnP
{
    private const string HardwareId = @"ROOT\KERMARIAVPNLAB";
    private const string PackageName = "KermariaVpnLabManagedDataTrial";
    private const uint HardwareIdProperty = 1, RegisterDevice = 0x19, CompatibleDrivers = 2;
    private const uint SingleInf = 0x00010000, QuietInstall = 0x00800000, IncludeExcludedDrivers = 0x00000800;
    private const uint GlobalScope = 1, DeviceRegistry = 1, NoFinishInstallUi = 2;
    private const int NoMoreItems = 259;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct InstallParameters
    {
        public int Size;
        public uint Flags, FlagsEx;
        public IntPtr Parent, FileCallback, FileContext, FileQueue;
        public nuint ClassInstallReserved;
        public uint Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DriverPath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DriverInfo
    {
        public int Size;
        public uint Type;
        public nuint Reserved;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Manufacturer;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Provider;
        public System.Runtime.InteropServices.ComTypes.FILETIME DriverDate;
        public ulong DriverVersion;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiCreateDeviceInfoW(DeviceInfoSet devices, string instance, ref Guid classGuid,
        string description, IntPtr parent, uint flags, ref DeviceInfo data);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiSetDeviceRegistryPropertyW(DeviceInfoSet devices, ref DeviceInfo data,
        uint property, byte[] buffer, uint size);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr SetupDiCreateDevRegKeyW(DeviceInfoSet devices, ref DeviceInfo data,
        uint scope, uint profile, uint keyType, IntPtr inf, string? section);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInstallParamsW(DeviceInfoSet devices, ref DeviceInfo data, ref InstallParameters parameters);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiSetDeviceInstallParamsW(DeviceInfoSet devices, ref DeviceInfo data, ref InstallParameters parameters);
    [DllImport("setupapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiBuildDriverInfoList(DeviceInfoSet devices, ref DeviceInfo data, uint driverType);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDriverInfoW(DeviceInfoSet devices, ref DeviceInfo data, uint driverType,
        uint member, ref DriverInfo driver);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupGetInfDriverStoreLocationW(string inf, IntPtr alternatePlatform, string? locale,
        StringBuilder stored, uint size, out uint required);
    [DllImport("newdev.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DiInstallDevice(IntPtr parent, DeviceInfoSet devices, ref DeviceInfo data,
        ref DriverInfo driver, uint flags, [MarshalAs(UnmanagedType.Bool)] out bool reboot);

    internal static string ManagedInstance(Guid id) => HardwareId + @"\" + id.ToString("N").ToUpperInvariant();

    internal static void Create(Guid id, string instanceHex, string macHex, ManagedEthernetPackage package, CancellationToken stop)
    {
        if (id == Guid.Empty)
            throw new InvalidDataException("Création Ethernet LAB_ONLY invalide.");
        WithPinnedPackage(package, published => CreateFromPublished(ManagedInstance(id), instanceHex, macHex, published, stop));
    }

    private static void CreateFromPublished(string instance, string instanceHex, string macHex, string published, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        if (!IsAbsent(instance))
            throw new InvalidOperationException("Le nœud Ethernet attendu existe déjà.");

        var classGuid = NetworkClass;
        using var devices = SetupDiCreateDeviceInfoList(ref classGuid, IntPtr.Zero);
        Check(!devices.IsInvalid);
        var data = new DeviceInfo { Size = Marshal.SizeOf<DeviceInfo>() };
        Check(SetupDiCreateDeviceInfoW(devices, instance, ref classGuid, "Kermaria VPN Ethernet LAB_ONLY", IntPtr.Zero, 0, ref data));
        byte[] hardware = Encoding.Unicode.GetBytes(HardwareId + "\0\0");
        Check(SetupDiSetDeviceRegistryPropertyW(devices, ref data, HardwareIdProperty, hardware, (uint)hardware.Length));
        Check(SetupDiCallClassInstaller(RegisterDevice, devices, ref data));

        // After registration, leave uncertain failures visible for diagnosis rather than taking over or deleting a node on retry.
        using (var keyHandle = new SafeRegistryHandle(SetupDiCreateDevRegKeyW(devices, ref data,
            GlobalScope, 0, DeviceRegistry, IntPtr.Zero, null), ownsHandle: true))
        {
            Check(!keyHandle.IsInvalid);
            using var key = RegistryKey.FromHandle(keyHandle);
            if (key.GetValue("KermariaInstanceIdV1") is not null || key.GetValue("KermariaIdentityV1") is not null)
                throw new InvalidDataException("Identité Ethernet déjà initialisée avant l’installation.");
            key.SetValue("KermariaInstanceIdV1", Convert.FromHexString(instanceHex), RegistryValueKind.Binary);
            key.SetValue("KermariaIdentityV1", Convert.FromHexString(macHex), RegistryValueKind.Binary);
            key.Flush();
        }

        stop.ThrowIfCancellationRequested();
        var parameters = new InstallParameters { Size = Marshal.SizeOf<InstallParameters>(), DriverPath = "" };
        Check(SetupDiGetDeviceInstallParamsW(devices, ref data, ref parameters));
        parameters.Flags |= SingleInf | QuietInstall;
        parameters.FlagsEx |= IncludeExcludedDrivers;
        parameters.DriverPath = published;
        Check(SetupDiSetDeviceInstallParamsW(devices, ref data, ref parameters));
        Check(SetupDiBuildDriverInfoList(devices, ref data, CompatibleDrivers));
        var driver = NewDriverInfo();
        Check(SetupDiEnumDriverInfoW(devices, ref data, CompatibleDrivers, 0, ref driver));
        var extra = NewDriverInfo();
        if (SetupDiEnumDriverInfoW(devices, ref data, CompatibleDrivers, 1, ref extra) || Marshal.GetLastWin32Error() != NoMoreItems)
            throw new InvalidDataException("Le paquet ne sélectionne pas exactement un pilote compatible.");
        Check(DiInstallDevice(IntPtr.Zero, devices, ref data, ref driver, NoFinishInstallUi, out bool reboot));
        if (reboot)
            throw new IOException("Windows exige un redémarrage avant de confirmer le miniport.");
    }

    internal static void VerifyPackage(ManagedEthernetPackage package) => WithPinnedPackage(package, _ => { });

    private static void WithPinnedPackage(ManagedEthernetPackage package, Action<string> use)
    {
        if (!package.Valid())
            throw new InvalidDataException("Paquet Ethernet LAB_ONLY invalide.");
        string published = PublishedPath(package);
        using var inf = PinFile(published, package.InfSha256);
        string stored = DriverStoreInf(published);
        string directory = Path.GetDirectoryName(stored)!;
        using var originalInf = PinFile(stored, package.InfSha256);
        using var sys = PinFile(Path.Combine(directory, PackageName + ".sys"), package.SysSha256);
        using var cat = PinFile(Path.Combine(directory, PackageName + ".cat"), package.CatSha256);
        use(published);
    }

    private static string PublishedPath(ManagedEthernetPackage package) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", package.PublishedInf);

    private static string DriverStoreInf(string published)
    {
        var path = new StringBuilder(260);
        Check(SetupGetInfDriverStoreLocationW(published, IntPtr.Zero, null, path, (uint)path.Capacity, out _));
        string stored = Path.GetFullPath(path.ToString());
        string repository = Path.Combine(Environment.SystemDirectory, "DriverStore", "FileRepository") + Path.DirectorySeparatorChar;
        if (!stored.StartsWith(repository, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetFileName(stored).Equals(PackageName + ".inf", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Paquet Ethernet inattendu dans le magasin Windows.");
        return stored;
    }

    private static DriverInfo NewDriverInfo() =>
        new() { Size = Marshal.SizeOf<DriverInfo>(), Description = "", Manufacturer = "", Provider = "" };

    private static void Check(bool success)
    {
        if (!success)
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    private static FileStream PinFile(string path, string expectedSha256)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Fichier du pilote redirigé.");
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(expectedSha256)))
                throw new InvalidDataException("Empreinte du paquet Ethernet inattendue.");
            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }
}
