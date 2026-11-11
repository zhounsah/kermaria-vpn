namespace Kermaria.ServiceProtocol;

public sealed record ManagedAdapterRow(string Name, string Kind, string State, string[] Addresses, string[] Profiles, string? Session = null);

public sealed record ManagedAdapterInventory(string State, DateTimeOffset? ObservedAt,
    ManagedAdapterRow[] Adapters, string? ErrorCode = null);
