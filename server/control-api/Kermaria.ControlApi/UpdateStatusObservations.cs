// Observations are historical reports, not proof of the current machine state.
internal static class UpdateStatusObservations
{
    internal static object Results(UpdateMachineJournal? journal, string organization)
    {
        if (journal is null) return new { status = "unavailable" };
        try {
            var entries = journal.Read(organization).Where(e => e.Kind == "result").ToArray();
            foreach (var entry in entries)
                _ = UpdateMachineResultContract.Parse(Convert.FromBase64String(entry.ResultBase64!), entry.EventId!);
            return new { status = "available", count = entries.Length,
                lastReceivedAt = entries.Length == 0 ? (DateTimeOffset?)null : entries.Max(e => e.At), source = "machine_reports" };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or FormatException)
        { return new { status = "unavailable" }; }
    }

    internal static object Inventory(MachineInventoryStore? inventory, string organization)
    {
        if (inventory is null) return new { status = "unavailable" };
        try {
            var entries = inventory.Read(organization);
            return new { status = "available", count = entries.Length,
                lastReceivedAt = entries.Length == 0 ? (DateTimeOffset?)null : entries.Max(e => e.ReceivedAt), source = "machine_reports" };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        { return new { status = "unavailable" }; }
    }
}
