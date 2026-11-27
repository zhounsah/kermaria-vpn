using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Windows;

internal static class WindowsBootIdentity
{
    [SupportedOSPlatform("windows")]
    internal static Guid Current()
    {
        // The firmware boot identifier can persist across a Windows restart.
        // Identify the OS start by the latest Kernel-General startup event.
        try
        {
            var query = new EventLogQuery("System", PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]") { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            using var record = reader.ReadEvent();
            if (record is null || record.Id != 12 || record.ProviderName != "Microsoft-Windows-Kernel-General" ||
                record.RecordId is not > 0 || record.TimeCreated is null)
                throw new InvalidDataException("Événement natif du démarrage indisponible");
            return FromEvent(record.RecordId.Value, record.TimeCreated.Value.ToUniversalTime(), Environment.MachineName);
        }
        catch (EventLogException error) { throw new InvalidDataException("Journal natif du démarrage indisponible", error); }
    }

    internal static Guid FromEvent(long recordId, DateTime startUtc, string machine)
    {
        if (recordId <= 0 || startUtc.Kind != DateTimeKind.Utc || startUtc == DateTime.MinValue || string.IsNullOrWhiteSpace(machine))
            throw new InvalidDataException("Événement natif du démarrage invalide");
        string identity = string.Join("\n", "kernel-general-12-v2", machine.ToUpperInvariant(),
            recordId.ToString(CultureInfo.InvariantCulture), startUtc.Ticks.ToString(CultureInfo.InvariantCulture));
        return new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(identity)).AsSpan(0, 16));
    }
}
