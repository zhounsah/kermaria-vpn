using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

internal static class EthernetConnectionReset
{
    private static readonly string[] ConnectionKey = ["Software", "Kermaria", "VPN", "EthernetConnections"];
    internal sealed record SavedValue(string Name, string Data);
    internal sealed record Snapshot(string UserSid, SavedValue[] Values);

    internal static RegistryKey? Open(string userSid)
    {
        if (userSid.Length == 0) return null;
        var sid = new SecurityIdentifier(userSid);
        if (sid.Value != userSid) throw new InvalidDataException("Invalid installer account.");
        if (sid.AccountDomainSid is null) return null;

        RegistryKey? current = OpenChild(Registry.Users, sid.Value, writable: false)
            ?? throw new InvalidDataException("The installer user registry hive is unavailable.");
        try
        {
            for (int index = 0; index < ConnectionKey.Length; index++)
            {
                var child = OpenChild(current, ConnectionKey[index], writable: index == ConnectionKey.Length - 1);
                current.Dispose();
                current = child;
                if (current is null) return null;
            }
            var connections = current;
            current = null;
            return connections;
        }
        finally { current?.Dispose(); }
    }

    private static RegistryKey? OpenChild(RegistryKey parent, string name, bool writable)
    {
        const uint openLink = 8, read = 0x20019, setValue = 2, registryLink = 6;
        // Resolve each component without following a link supplied by the user hive.
        int status = RegOpenKeyEx(parent.Handle, name, openLink, read | (writable ? setValue : 0), out var handle);
        if (status == 2) { handle.Dispose(); return null; }
        if (status != 0) { handle.Dispose(); throw new Win32Exception(status); }
        try
        {
            uint size = 0;
            status = RegQueryValueEx(handle, "SymbolicLinkValue", IntPtr.Zero, out uint type, IntPtr.Zero, ref size);
            if (status == 0 && type == registryLink)
                throw new InvalidDataException("Redirected saved connections registry key refused.");
            if (status != 0 && status != 2) throw new Win32Exception(status);
            return RegistryKey.FromHandle(handle);
        }
        catch { handle.Dispose(); throw; }
    }

    internal static SavedValue[] Read(RegistryKey? key)
    {
        if (key is null) return [];
        var values = key.GetValueNames().Where(name => Guid.TryParseExact(name, "N", out _))
            .Select(name => (Name: name, Value: key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)))
            .Where(entry => entry.Value is string { Length: > 0 and <= 8192 } && key.GetValueKind(entry.Name) == RegistryValueKind.String)
            .Select(entry => new SavedValue(entry.Name, (string)entry.Value!)).ToArray();
        Validate(values);
        return values;
    }

    internal static void Remove(RegistryKey key, SavedValue[] values)
    {
        foreach (var value in values)
        {
            if (key.GetValue(value.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string existing ||
                existing != value.Data || key.GetValueKind(value.Name) != RegistryValueKind.String)
                throw new InvalidDataException("A saved connection changed during the reset.");
            key.DeleteValue(value.Name);
        }
    }

    internal static Snapshot ReadSnapshot(string path, string userSid)
    {
        StorageSecurity.Verify(path, confidential: true);
        if (new FileInfo(path).Length is < 1 or > 4_000_000)
            throw new InvalidDataException("Invalid saved connections backup size.");
        var snapshot = JsonSerializer.Deserialize<Snapshot>(File.ReadAllBytes(path));
        if (snapshot is null || snapshot.UserSid != userSid)
            throw new InvalidDataException("Invalid saved connections backup account.");
        Validate(snapshot.Values);
        return snapshot;
    }

    internal static void Restore(Snapshot snapshot)
    {
        using var key = Open(snapshot.UserSid) ?? throw new InvalidDataException("The saved connections key is unavailable for rollback.");
        foreach (var value in snapshot.Values)
        {
            // Keep any changes saved by the user since the snapshot was taken.
            if (key.GetValue(value.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is null)
                key.SetValue(value.Name, value.Data, RegistryValueKind.String);
        }
    }

    private static void Validate(SavedValue[]? values)
    {
        if (values is not { Length: <= 64 } || values.Any(value => value is null ||
            !Guid.TryParseExact(value.Name, "N", out _) || value.Data is not { Length: > 0 and <= 8192 }) ||
            values.Select(value => value.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
            throw new InvalidDataException("Invalid saved connections backup.");
    }

    [DllImport("advapi32.dll", EntryPoint = "RegOpenKeyExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyEx(SafeRegistryHandle key, string subKey, uint options, uint access, out SafeRegistryHandle result);

    [DllImport("advapi32.dll", EntryPoint = "RegQueryValueExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegQueryValueEx(SafeRegistryHandle key, string name, IntPtr reserved, out uint type, IntPtr data, ref uint size);
}
