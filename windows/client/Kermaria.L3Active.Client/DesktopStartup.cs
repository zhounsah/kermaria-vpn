using System.Security;
using Microsoft.Win32;

namespace Kermaria.L3Active.Client;

internal static class DesktopStartup
{
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string ValueName = "Kermaria VPN";
    static string? CommandLine => Environment.ProcessPath is { } path ? $"\"{path}\" --tray" : null;

    internal static bool IsEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey);
        return CommandLine is { } command && string.Equals(key?.GetValue(ValueName) as string, command, StringComparison.OrdinalIgnoreCase);
    }

    internal static void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled && CommandLine is { } command) key.SetValue(ValueName, command, RegistryValueKind.String);
        else key.DeleteValue(ValueName, throwOnMissingValue: false);
    }

    internal static bool IsPreferenceError(Exception error) => error is UnauthorizedAccessException or SecurityException or System.IO.IOException;
}
