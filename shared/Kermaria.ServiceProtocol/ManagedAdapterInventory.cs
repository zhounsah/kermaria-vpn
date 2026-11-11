namespace Kermaria.ServiceProtocol;

public sealed record ManagedAdapterRow(string Name, string Kind, string State, string[] Addresses, string[] Profiles, string? Session = null);

public sealed record ManagedAdapterInventory(string State, DateTimeOffset? ObservedAt,
    ManagedAdapterRow[] Adapters, string? ErrorCode = null, bool CanSuspend = false, DateTimeOffset? OverrideUntil = null);

public sealed record ManagedOverrideInput(string Secret, string Reason, int? DurationSeconds = null);
public sealed record ManagedOverrideReply(string State, DateTimeOffset? Until = null, DateTimeOffset? RetryAt = null);
