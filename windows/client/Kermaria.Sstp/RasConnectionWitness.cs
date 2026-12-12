using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Sstp;

// The RAS LUID is the Windows logon session, not an interface LUID.
// The correlation GUID can join event observations; it is not an admission.
internal sealed record RasConnectionWitness(nint Handle, Guid EntryId, Guid CorrelationId,
    ulong LogonLuid, string EntryName, string PhonebookPath)
{
    public override string ToString() => "RasConnectionWitness";
}

internal static class RasConnectionWitnessReader
{
    private const uint BufferTooSmall = 603;
    private const uint MaximumRows = 256;

    internal static unsafe IReadOnlyList<RasConnectionWitness>? Read()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 0, 1)) return null;
        return ReadNative(Enumerate);
    }

    internal unsafe delegate uint Enumerator(RASCONNW* rows, uint* bytes, uint* count);

    private static unsafe uint Enumerate(RASCONNW* rows, uint* bytes, uint* count) =>
        PInvoke.RasEnumConnections(rows, bytes, count);

    internal static unsafe IReadOnlyList<RasConnectionWitness>? ReadNative(Enumerator enumerate)
    {
        uint needed = 0, reported = 0;
        uint result = enumerate(null, &needed, &reported);
        if (result == 0 && reported == 0) return [];
        uint rowSize = (uint)sizeof(RASCONNW);
        if (result != BufferTooSmall || needed < rowSize || needed > MaximumRows * rowSize)
            return null;
        var rows = new RASCONNW[checked((int)((needed + rowSize - 1) / rowSize))];
        rows[0].dwSize = rowSize;
        uint bytes = checked((uint)rows.Length * rowSize);
        fixed (RASCONNW* data = rows)
            result = enumerate(data, &bytes, &reported);
        // Some callers can connect concurrently. Refuse an incomplete page.
        if (result != 0 || reported > rows.Length || bytes > rows.Length * rowSize || bytes < reported * rowSize)
            return null;
        var handles = new HashSet<nint>();
        var correlations = new HashSet<Guid>();
        var observations = new List<RasConnectionWitness>((int)reported);
        foreach (var row in rows.AsSpan(0, (int)reported))
        {
            var witness = Decode(row);
            if (witness is null || !handles.Add(witness.Handle) || !correlations.Add(witness.CorrelationId))
                return null;
            observations.Add(witness);
        }
        return observations.AsReadOnly();
    }

    internal static unsafe RasConnectionWitness? Decode(RASCONNW row)
    {
        var handle = (nint)row.hrasconn.Value;
        var luid = ((ulong)(uint)row.luid.HighPart << 32) | row.luid.LowPart;
        if (row.dwSize != sizeof(RASCONNW) || handle == 0 || handle == -1 || luid == 0 ||
            row.guidEntry == Guid.Empty || row.guidCorrelationId == Guid.Empty)
            return null;
        var entry = Text(row.szEntryName.AsSpan());
        var path = Text(row.szPhonebook.AsSpan());
        if (entry is null || path is null || !Path.IsPathFullyQualified(path))
            return null;
        return new(handle, row.guidEntry, row.guidCorrelationId, luid, entry, path);
    }

    /// Corroborates the exact new RAS handle and logon after a protected dial.
    /// The caller still has to prove exclusive ownership and the actual interface.
    internal static RasConnectionWitness? MatchFresh(
        IReadOnlyList<RasConnectionWitness>? before, IReadOnlyList<RasConnectionWitness>? after,
        nint handle, Guid entryId, ulong expectedLogon, string entryName, string phonebook)
    {
        if (before is null || before.Any(row => row.Handle == handle || row.EntryId == entryId))
            return null;
        var witness = MatchExact(after, handle, entryId, expectedLogon, entryName, phonebook);
        return witness is not null && !before.Any(row => row.CorrelationId == witness.CorrelationId) ? witness : null;
    }

    internal static RasConnectionWitness? MatchExact(
        IReadOnlyList<RasConnectionWitness>? rows, nint handle, Guid entryId, ulong expectedLogon,
        string entryName, string phonebook)
    {
        if (rows is null || handle == 0 || entryId == Guid.Empty || expectedLogon == 0)
            return null;
        var matches = rows.Where(row => row.Handle == handle || row.EntryId == entryId).ToArray();
        if (matches.Length != 1) return null;
        var witness = matches[0];
        return witness.Handle == handle && witness.EntryId == entryId && witness.LogonLuid == expectedLogon &&
            string.Equals(witness.EntryName, entryName, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(witness.PhonebookPath, phonebook, StringComparison.OrdinalIgnoreCase) ? witness : null;
    }

    private static string? Text(ReadOnlySpan<char> field)
    {
        int length = field.IndexOf('\0');
        if (length <= 0) return null;
        foreach (char character in field[..length])
            if (char.IsControl(character) || char.IsSurrogate(character)) return null;
        return field[..length].ToString();
    }
}
