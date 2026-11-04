using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Kermaria.Agent;

// Local elevated administrator approval is the authority for this LAB_ONLY import.
internal static class MachineManifestLab
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterEventSource(string? server, string source);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ReportEvent(IntPtr source, ushort type, ushort category, uint id, IntPtr sid, ushort count, uint size, string[] strings, IntPtr data);
    [DllImport("advapi32.dll")]
    private static extern bool DeregisterEventSource(IntPtr source);

    internal static void Audit(string operation, string sid, string organization, string decision, long? revision = null, string? profileId = null)
    {
        var source = RegisterEventSource(null, "Application");
        if (source == IntPtr.Zero) throw new IOException("Audit indisponible");
        try
        {
            var text = JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", operation, sid, organization, profileId, revision, decision });
            if (!ReportEvent(source, 4, 0, 0, IntPtr.Zero, 1, 0, [text], IntPtr.Zero))
                throw new IOException("Audit indisponible");
        }
        finally { DeregisterEventSource(source); }
    }
    internal static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVpnLab");
    internal static string ProfilePath => Path.Combine(DirectoryPath, "profiles.json");

    internal static void CheckTransition(PilotProfileFile incoming, PilotProfileFile? existing, string expectedOrganization)
    {
        if (incoming.Version != 2 || incoming.Revision <= 0 || string.IsNullOrWhiteSpace(expectedOrganization) ||
            incoming.Organization != expectedOrganization)
            throw new InvalidDataException("Organisation ou version de manifeste refusée");
        if (existing is not null && (existing.Version != 2 || existing.Organization != expectedOrganization || incoming.Revision <= existing.Revision))
            throw new InvalidDataException("Ancien manifeste, rejeu ou organisation différente");
    }

    internal static void EnsureDirectory()
    {
        var directory = new DirectoryInfo(DirectoryPath);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var kind in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(kind, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        directory.Create(security);
        PilotProfilesLab.CheckDirectory(directory);
    }

    internal static void Import(string source, string expectedOrganization)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Administrateur local élevé requis");
        byte[] bytes;
        using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length is <= 0 or > 65536) throw new InvalidDataException("Manifeste trop volumineux");
            bytes = new byte[checked((int)input.Length)]; input.ReadExactly(bytes);
        }
        using var parsedInput = new MemoryStream(bytes, writable: false);
        var (manifest, _) = PilotProfilesLab.Parse(parsedInput);
        CheckTransition(manifest, null, expectedOrganization);

        var directory = new DirectoryInfo(DirectoryPath);
        EnsureDirectory();
        using var gate = new FileStream(Path.Combine(directory.FullName, "import.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (File.Exists(ProfilePath))
        {
            var previous = PilotProfilesLab.LoadVersioned(ProfilePath).Document;
            CheckTransition(manifest, previous, expectedOrganization);
        }
        string temporary = Path.Combine(directory.FullName, ".import-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { output.Write(bytes); output.Flush(flushToDisk: true); }
            // Validate the inherited file ACL and the exact bytes through the service loader before publication.
            _ = PilotProfilesLab.LoadVersioned(temporary);
            Audit("manifest_import", identity.User?.Value ?? throw new UnauthorizedAccessException("Identité absente"), expectedOrganization, "requested", manifest.Revision);
            File.Move(temporary, ProfilePath, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
