using System.Security;
using Microsoft.Win32;

namespace Kermaria.NetworkAccess;

/// <summary>Read-only observation of the 64-bit Community installer registration.</summary>
public static class OpenVpnCommunityInventory
{
    public const string ImageObserved = "openvpn_community_payload_observed";
    public const string NotRegistered = "openvpn_community_not_registered";
    public const string InvalidRegistration = "openvpn_community_registration_unusable";
    public const string Unavailable = "openvpn_community_inventory_unavailable";

    public static string Read()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitOperatingSystem)
            return Unavailable;
        try
        {
            using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = registry.OpenSubKey(@"Software\OpenVPN", writable: false);
            var value = key?.GetValue("exe_path", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return value switch
            {
                null => NotRegistered,
                string path => ObservePath(path),
                _ => InvalidRegistration
            };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SecurityException)
        {
            return Unavailable;
        }
    }

    private static string ObservePath(string path)
    {
        if (path.Length is < 4 or > 1024 || !char.IsAsciiLetter(path[0]) ||
            !path.AsSpan(1, 2).SequenceEqual(":\\") ||
            !string.Equals(Path.GetFileName(path), "openvpn.exe", StringComparison.OrdinalIgnoreCase) ||
            path[3..].Split('\\').Any(segment =>
                segment.Length == 0 || segment.EndsWith(' ') || segment.EndsWith('.') ||
                segment.Any(c => c < 32 || "<>:\"/|?*".Contains(c))))
            return InvalidRegistration;
        try
        {
            if (new DriveInfo(path[..3]).DriveType != DriveType.Fixed)
                return InvalidRegistration;
            for (string? parent = Path.GetDirectoryName(path); parent is not null;
                parent = Path.GetDirectoryName(parent))
            {
                if ((File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0)
                    return InvalidRegistration;
            }
            var attributes = File.GetAttributes(path);
            return (attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0
                ? ImageObserved : InvalidRegistration;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or ArgumentException)
        {
            return InvalidRegistration;
        }
    }
}
