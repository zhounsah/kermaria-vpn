using Kermaria.Sstp;
using Windows.Win32.NetworkManagement.Rras;

internal static partial class Program
{
    internal static unsafe void RasWitnessFixtures()
    {
        var entryId = Guid.NewGuid();
        var correlation = Guid.NewGuid();
        const string entry = "Fixture";
        const string book = @"C:\fixture\test.pbk";
        var row = new RASCONNW
        {
            dwSize = (uint)sizeof(RASCONNW),
            hrasconn = new HRASCONN((void*)73),
            guidEntry = entryId,
            guidCorrelationId = correlation
        };
        row.luid.LowPart = 48;
        entry.AsSpan().CopyTo(row.szEntryName.AsSpan());
        book.AsSpan().CopyTo(row.szPhonebook.AsSpan());

        Test("ras-witness-exact-logon-and-entry", () =>
        {
            var witness = RasConnectionWitnessReader.Decode(row);
            Check(witness is not null);
            Check(RasConnectionWitnessReader.MatchFresh([], [witness!], 73, entryId, 48, entry, book) == witness);
            Check(RasConnectionWitnessReader.MatchFresh([], [witness!], 73, entryId, 37, entry, book) is null);
            Check(RasConnectionWitnessReader.MatchFresh([witness!], [witness!], 73, entryId, 48, entry, book) is null);
            Check(RasConnectionWitnessReader.MatchFresh([], [witness!], 73, entryId, 48, entry, @"C:\foreign\test.pbk") is null);
            Check(witness!.ToString() == "RasConnectionWitness");
        });

        Test("ras-witness-duplicate-and-buffer-drift", () =>
        {
            uint Enumerate(RASCONNW* rows, uint* bytes, uint* count)
            {
                if (rows == null) { *bytes = (uint)sizeof(RASCONNW) * 2; return 603; }
                rows[0] = row;
                rows[1] = row;
                *count = 2;
                return 0;
            }
            Check(RasConnectionWitnessReader.ReadNative(Enumerate) is null);
            uint Growing(RASCONNW* rows, uint* bytes, uint* count)
            {
                *bytes = rows == null ? (uint)sizeof(RASCONNW) : (uint)sizeof(RASCONNW) * 2;
                return 603;
            }
            Check(RasConnectionWitnessReader.ReadNative(Growing) is null);
        });
    }
}
