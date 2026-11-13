using Microsoft.Win32;
using System.Runtime.Versioning;

namespace Kermaria.Update;

internal static class MiniportInstanceId
{
    [SupportedOSPlatform("windows")]
    internal static string? Read(RegistryKey? adapterClassKey)
    {
        if (adapterClassKey is null) return null;
        string? current = adapterClassKey.GetValue("DeviceInstanceID") as string;
        string? legacy = adapterClassKey.GetValue("PnpInstanceID") as string;
        if (current is not null && legacy is not null &&
            !string.Equals(current, legacy, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Identifiants PnP contradictoires");
        string? value = current ?? legacy;
        if (value is null) return null;
        if (value.Length is 0 or > 256 || value.Contains("..", StringComparison.Ordinal) ||
            value.StartsWith('\\') || value.EndsWith('\\'))
            throw new InvalidDataException("Identifiant PnP invalide");
        return value;
    }
}
