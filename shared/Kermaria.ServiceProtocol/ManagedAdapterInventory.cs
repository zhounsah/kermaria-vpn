namespace Kermaria.ServiceProtocol;

public sealed record ManagedAdapterRow(string Name, string Kind, string State, string[] Addresses, string[] Profiles, string? Session = null);

public sealed record ManagedAdapterInventory(string State, DateTimeOffset? ObservedAt,
    ManagedAdapterRow[] Adapters, string? ErrorCode = null, bool CanSuspend = false, DateTimeOffset? OverrideUntil = null,
    long? AssignmentRevision = null, ManagedProfileAssignment[]? Assignments = null, ManagedAssignmentChoice[]? AssignmentCards = null,
    long? OverrideProfileRevision = null, ManagedOverrideProfile[]? OverrideProfiles = null, ManagedAssignmentChoice[]? OverrideCards = null);
public sealed record ManagedOverrideProfile(Guid Id, string Name, string Kind, Guid AdapterId, bool CanChooseAlternate, bool CanChangeNetwork);

public sealed record ManagedAssignmentChoice(Guid AdapterId, string Name, string Kind, bool Present);
public sealed record ManagedProfileAssignment(Guid ProfileId, string Name, string Kind, Guid AdapterId, Guid? SessionId);
public sealed record ManagedAssignmentInput(Guid ProfileId, Guid ExpectedAdapterId, Guid AdapterId, long Revision, bool DisconnectBeforeApply, Guid? ExpectedSessionId = null);

public sealed record ManagedOverrideInput(string Secret, string Reason, int? DurationSeconds = null, Guid? ProfileId = null, long? Revision = null, Guid? AdapterId = null, string[]? Routes = null, string[]? DnsServers = null);
public sealed record ManagedOverrideReply(string State, DateTimeOffset? Until = null, DateTimeOffset? RetryAt = null);
