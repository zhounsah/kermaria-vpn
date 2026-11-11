using System.Collections.Immutable;
using System.Text.Json.Serialization;

namespace Kermaria.ManagedAdapters;

public enum AdapterKind { L2 = 1, L3 }
public enum AddressMode { Dhcp = 1, Static, Assigned }
public enum TrafficMode { AllowedNetworks = 1, FullTunnel }
public enum EnrollmentStatus { Pending = 1, Enrolled, Revoked }
public enum ApplicationStatus { Requested = 1, Pending, Applied, Failed }
public enum AdapterStatus { Unavailable = 1, Missing, Present }
public enum ManagedSessionPhase { Connecting = 1, Connected, Stopping, Faulted }
public enum OperationKind { ApplyConfiguration = 1, Connect, Disconnect }
public enum OperationStatus { Requested = 1, Pending, Applied, Failed }
public enum OverrideAction { SuspendConnection = 1, UseProvisionedProfile, AssignCompatibleAdapter, ChangeNetworkSettings, ChangeTrafficMode }

public sealed record MachineScope(string OrganizationId, string MachineId, Guid EnrollmentId);
public sealed record Enrollment(int Version, MachineScope Scope, long Generation, EnrollmentStatus Status);
public sealed record ManagedAdapter(Guid Id, long Generation, string Name, AdapterKind Kind,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? MacHex = null);
public sealed record NetworkSettings(AddressMode AddressMode, ImmutableArray<string> Addresses,
    ImmutableArray<string> Routes, ImmutableArray<string> DnsServers);
public sealed record MachineProfile(Guid Id, string Name, AdapterKind Kind, Guid AdapterId, string AccessProfileId,
    NetworkSettings Network, ImmutableArray<TrafficMode> AllowedTrafficModes, TrafficMode DefaultTrafficMode);
public sealed record ManagedPermissions(bool UseVpn, bool SelectTrafficMode, bool ManageAdapters,
    bool ManageProfilesAndAssignments, bool ManageAlwaysOn);
public sealed record OverridePolicy(int DefaultDurationSeconds, int MaximumDurationSeconds,
    ImmutableArray<OverrideAction> AllowedActions, long PasswordRevision, long? RecoveryCodeRevision);

public sealed record DesiredConfiguration(int Version, MachineScope Scope, long Revision,
    ImmutableArray<ManagedAdapter> Adapters, ImmutableArray<MachineProfile> Profiles, Guid? AlwaysOnProfileId,
    ManagedPermissions Permissions, OverridePolicy? OverridePolicy);

public sealed record AdapterObservation(Guid AdapterId, long AdapterGeneration, AdapterStatus Status,
    Guid? WindowsInterfaceId, string? WindowsName, ImmutableArray<string> Addresses);
public sealed record ObservedState(int Version, MachineScope Scope, long DesiredRevision, long? AppliedRevision,
    ApplicationStatus Status, DateTimeOffset ObservedAt, ImmutableArray<AdapterObservation> Adapters, string? ErrorCode,
    ImmutableArray<ManagedSessionObservation>? Sessions = null, ImmutableDictionary<Guid, TrafficMode>? SelectedTrafficModes = null,
    DateTimeOffset? OverrideUntil = null, ImmutableDictionary<Guid, Guid>? SelectedAdapters = null, Guid? TemporarySessionId = null);

public sealed record SessionTarget(Guid AdapterId, long AdapterGeneration, Guid ProfileId);
public sealed record ManagedSessionObservation(Guid Id, SessionTarget Target, ManagedSessionPhase Phase, TrafficMode? Mode = null);
public sealed record ManagedOperation(int Version, MachineScope Scope, Guid Id, long ConfigurationRevision,
    OperationKind Kind, SessionTarget? Target, Guid? ExpectedSessionId, bool DisconnectBeforeApply,
    DateTimeOffset ExpiresAt);
public sealed record OperationResult(int Version, MachineScope Scope, Guid OperationId, long ConfigurationRevision,
    OperationStatus Status, DateTimeOffset ReportedAt, string? ErrorCode);

public enum RevisionDecision { NewRevision, Duplicate }
