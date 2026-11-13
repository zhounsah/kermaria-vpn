using System.Collections.Immutable;
using System.Net;

namespace Kermaria.ManagedAdapters;

public static class ManagedValidation
{
    public const int Version = 1;
    private const int MaxAdapters = 32;
    private const int MaxProfiles = 128;

    public static void Validate(DesiredConfiguration configuration, MachineScope expectedScope)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ValidateScope(configuration.Version, configuration.Scope, expectedScope);
        Require(configuration.Revision > 0 && configuration.Permissions is not null, "Configuration invalide.");
        ValidateList(configuration.Adapters, MaxAdapters);
        ValidateList(configuration.Profiles, MaxProfiles);

        var adapters = new Dictionary<Guid, ManagedAdapter>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var assignedMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var adapter in configuration.Adapters)
        {
            Require(adapter is not null && adapter.Id != Guid.Empty &&
                adapter.Generation > 0 && adapter.Generation <= configuration.Revision &&
                Enum.IsDefined(adapter.Kind) && ValidName(adapter.Name), "Carte administrée invalide.");
            Require(adapters.TryAdd(adapter.Id, adapter) && names.Add(adapter.Name), "Carte administrée dupliquée.");
            Require(ValidMac(adapter.MacHex) && (adapter.MacHex is null || assignedMacs.Add(adapter.MacHex)),
                "Adresse MAC invalide ou dupliquee.");
        }

        var profileIds = new HashSet<Guid>();
        foreach (var profile in configuration.Profiles)
        {
            Require(profile is not null && profile.Id != Guid.Empty && profileIds.Add(profile.Id) &&
                ValidName(profile.Name) && ValidIdentifier(profile.AccessProfileId) &&
                adapters.TryGetValue(profile.AdapterId, out var adapter) && adapter.Kind == profile.Kind,
                "Profil machine invalide ou carte incompatible.");
            ValidateNetwork(profile.Network, profile.Kind);
            ValidateChoices(profile.AllowedTrafficModes, 2);
            Require(profile.AllowedTrafficModes.Contains(profile.DefaultTrafficMode), "Mode de trafic par défaut interdit.");
        }

        Require(configuration.AlwaysOnProfileId is not Guid bootProfile || profileIds.Contains(bootProfile),
            "Profil de démarrage machine introuvable.");
        if (configuration.OverridePolicy is { } policy)
            ValidateOverride(policy);
    }

    public static void ValidateResourceCandidates(ImmutableArray<ManagedAdapter> adapters, long revision)
    {
        ValidateList(adapters, MaxAdapters * 2);
        var ids = new HashSet<Guid>();
        foreach (var adapter in adapters)
            Require(adapter is not null && adapter.Id != Guid.Empty && ids.Add(adapter.Id) &&
                adapter.Generation > 0 && adapter.Generation <= revision && Enum.IsDefined(adapter.Kind) &&
                ValidName(adapter.Name) && ValidMac(adapter.MacHex), "Ressource native en attente invalide.");
    }

    public static RevisionDecision CompareRevision(DesiredConfiguration? previous,
        DesiredConfiguration candidate, MachineScope expectedScope)
    {
        Validate(candidate, expectedScope);
        if (previous is null)
            return RevisionDecision.NewRevision;

        Validate(previous, expectedScope);
        Require(candidate.Revision >= previous.Revision, "Révision centrale périmée.");
        if (candidate.Revision == previous.Revision)
        {
            Require(ManagedJson.WriteConfiguration(previous, expectedScope).AsSpan()
                .SequenceEqual(ManagedJson.WriteConfiguration(candidate, expectedScope)),
                "Contenu divergent à la même révision.");
            return RevisionDecision.Duplicate;
        }

        var prior = previous.Adapters.ToDictionary(adapter => adapter.Id);
        foreach (var adapter in candidate.Adapters)
        {
            if (prior.TryGetValue(adapter.Id, out var old))
                Require(old.Kind == adapter.Kind && old.Generation == adapter.Generation && old.MacHex == adapter.MacHex,
                    "Type ou génération d’une carte existante modifiés.");
            else
                Require(adapter.Generation > previous.Revision, "Génération de nouvelle carte périmée.");
        }

        return RevisionDecision.NewRevision;
    }

    public static void Validate(OverrideMaterial material, DesiredConfiguration desired)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(desired);
        ValidateScope(material.Version, material.Scope, desired.Scope);
        var policy = desired.OverridePolicy ?? throw new InvalidDataException("Dérogation non autorisée.");
        Require(material.ConfigurationRevision == desired.Revision &&
            material.Password is { Kind: OverrideCredentialKind.Password } password && password.IsWellFormed() &&
            password.Revision == policy.PasswordRevision &&
            (material.Recovery is null || material.Recovery.Kind == OverrideCredentialKind.RecoveryCode &&
                material.Recovery.IsWellFormed() && material.Recovery.Revision == policy.RecoveryCodeRevision),
            "Vérificateurs incompatibles avec la politique reçue.");
    }

    public static void Validate(Enrollment enrollment, MachineScope expectedScope)
    {
        ArgumentNullException.ThrowIfNull(enrollment);
        ValidateScope(enrollment.Version, enrollment.Scope, expectedScope);
        Require(enrollment.Generation > 0 && Enum.IsDefined(enrollment.Status), "Enrôlement invalide.");
    }

    public static void Validate(ObservedState state, MachineScope expectedScope)
    {
        ArgumentNullException.ThrowIfNull(state);
        ValidateScope(state.Version, state.Scope, expectedScope);
        Require(state.DesiredRevision > 0 && state.ObservedAt != default &&
            (state.AppliedRevision is null || state.AppliedRevision > 0 && state.AppliedRevision <= state.DesiredRevision) &&
            Enum.IsDefined(state.Status) &&
            (state.Status != ApplicationStatus.Applied || state.AppliedRevision == state.DesiredRevision),
            "Révisions ou état d’application incohérents.");
        ValidateResult(state.Status == ApplicationStatus.Failed, state.ErrorCode);
        Require(state.OverrideUntil is null || state.OverrideUntil > state.ObservedAt, "Expiration de dérogation observée invalide.");
        ValidateList(state.Adapters, MaxAdapters * 2);
        if (state.TemporarySessionId is Guid temporary)
            Require(temporary != Guid.Empty && state.AppliedRevision is not null &&
                state.Sessions is { IsDefault: false } observed && observed.Any(session => session?.Id == temporary),
                "Session temporaire observée invalide.");
        if (state.SelectedAdapters is { } assignments)
            Require(assignments.Count <= MaxProfiles && state.AppliedRevision is not null &&
                assignments.All(choice => choice.Key != Guid.Empty && choice.Value != Guid.Empty),
                "Affectations locales observées invalides.");
        if (state.Sessions is { } sessions)
        {
            ValidateList(sessions, MaxAdapters);
            var ids = new HashSet<Guid>();
            var adapters = new HashSet<Guid>();
            foreach (var session in sessions)
                Require(session?.Target is { } target && session.Id != Guid.Empty && ids.Add(session.Id) &&
                    target.ProfileId != Guid.Empty && target.AdapterId != Guid.Empty && adapters.Add(target.AdapterId) &&
                    target.AdapterGeneration is > 0 && target.AdapterGeneration <= state.DesiredRevision &&
                    Enum.IsDefined(session.Phase) && (session.Mode is null || Enum.IsDefined(session.Mode.Value)), "Observation de session invalide.");
        }
        if (state.SelectedTrafficModes is { } modes)
            Require(modes.Count <= MaxProfiles && modes.All(choice => choice.Key != Guid.Empty && Enum.IsDefined(choice.Value)),
                "Choix de trafic observé invalide.");

        var adapterIds = new HashSet<Guid>();
        var windowsIds = new HashSet<Guid>();
        foreach (var observation in state.Adapters)
        {
            Require(observation is not null && observation.AdapterId != Guid.Empty && adapterIds.Add(observation.AdapterId) &&
                observation.AdapterGeneration > 0 && observation.AdapterGeneration <= state.DesiredRevision &&
                Enum.IsDefined(observation.Status), "Observation de carte invalide.");
            ValidateAddresses(observation.Addresses, 16, withPrefix: true);
            if (observation.Status == AdapterStatus.Present)
                Require(observation.WindowsInterfaceId is Guid id && id != Guid.Empty && windowsIds.Add(id) &&
                    ValidName(observation.WindowsName),
                    "Interface Windows absente ou dupliquée.");
            else
                Require(observation.WindowsInterfaceId is null && observation.WindowsName is null && observation.Addresses.IsEmpty,
                    "Une interface non observée ne fournit aucune adresse.");
        }
    }

    public static void Validate(ManagedOperation operation, DesiredConfiguration desired, MachineScope expectedScope,
        DateTimeOffset now, bool allowDelegatedTarget = false, bool allowTemporaryDisconnect = false)
    {
        ArgumentNullException.ThrowIfNull(operation);
        Validate(desired, expectedScope);
        ValidateScope(operation.Version, operation.Scope, expectedScope);
        Require(operation.Id != Guid.Empty && operation.ConfigurationRevision == desired.Revision &&
            operation.ExpiresAt > now && Enum.IsDefined(operation.Kind), "Ordre invalide, périmé ou expiré.");

        if (operation.Kind == OperationKind.ApplyConfiguration)
        {
            Require(operation.Target is null && operation.ExpectedSessionId is null, "Cible inattendue pour l’application.");
            return;
        }

        var target = operation.Target ?? throw new InvalidDataException("Cible d’opération manquante.");
        Require((!operation.DisconnectBeforeApply || operation.Kind == OperationKind.Connect &&
                desired.Profiles.Any(profile => profile.Id == target.ProfileId && profile.Kind == AdapterKind.L2 && profile.Network.AddressMode == AddressMode.Dhcp)) &&
            desired.Profiles.Any(profile => profile.Id == target.ProfileId &&
                (profile.AdapterId == target.AdapterId || allowDelegatedTarget && desired.Permissions.ManageProfilesAndAssignments ||
                    allowTemporaryDisconnect && operation.Kind == OperationKind.Disconnect && CanUseAlternateAdapter(desired)) &&
                desired.Adapters.Any(adapter => adapter.Id == target.AdapterId &&
                    adapter.Generation == target.AdapterGeneration && adapter.Kind == profile.Kind)),
            "Affectation ou génération de carte périmée.");
        Require(operation.Kind == OperationKind.Disconnect
            ? operation.ExpectedSessionId is Guid session && session != Guid.Empty
            : operation.ExpectedSessionId is null, "Identité de session invalide.");
    }

    internal static bool CanUseAlternateAdapter(DesiredConfiguration configuration) =>
        configuration.OverridePolicy is { } policy &&
        policy.AllowedActions.Contains(OverrideAction.UseProvisionedProfile) &&
        policy.AllowedActions.Contains(OverrideAction.AssignCompatibleAdapter);

    internal static bool MatchesTemporaryTarget(DesiredConfiguration configuration, SessionTarget target) =>
        configuration.Profiles.Any(profile => profile.Id == target.ProfileId &&
            (profile.AdapterId == target.AdapterId || CanUseAlternateAdapter(configuration)) &&
            configuration.Adapters.Any(adapter => adapter.Id == target.AdapterId && adapter.Generation == target.AdapterGeneration &&
                adapter.Kind == profile.Kind));

    public static void Validate(OperationResult result, ManagedOperation operation)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(operation);
        ValidateScope(result.Version, result.Scope, operation.Scope);
        Require(result.OperationId != Guid.Empty && result.OperationId == operation.Id &&
            result.ConfigurationRevision > 0 && result.ConfigurationRevision == operation.ConfigurationRevision &&
            result.ReportedAt != default && Enum.IsDefined(result.Status) && result.Status != OperationStatus.Requested,
            "Résultat d’exécution invalide ou lié à un autre ordre.");
        ValidateResult(result.Status == OperationStatus.Failed, result.ErrorCode);
    }

    private static void ValidateNetwork(NetworkSettings network, AdapterKind kind)
    {
        Require(network is not null && Enum.IsDefined(network.AddressMode), "Paramètres réseau invalides.");
        ValidateAddresses(network.Addresses, 16, withPrefix: true);
        ValidateAddresses(network.DnsServers, 16, withPrefix: false);
        ValidateList(network.Routes, 128);

        var routes = new HashSet<IPNetwork>();
        foreach (var route in network.Routes)
        {
            Require(route is { Length: <= 64 } && !route.Contains('%') &&
                IPNetwork.TryParse(route, out var prefix) && ValidIp(prefix.BaseAddress, allowUnspecified: true) &&
                routes.Add(prefix), "Préfixe de route invalide ou dupliqué.");
        }

        switch (kind, network.AddressMode)
        {
            case (AdapterKind.L2, AddressMode.Dhcp):
                Require(network.Addresses.IsEmpty && network.Routes.IsEmpty && network.DnsServers.IsEmpty,
                    "Le mode DHCP ne reçoit aucun paramètre statique.");
                break;
            case (AdapterKind.L2, AddressMode.Static):
                Require(!network.Addresses.IsEmpty, "Au moins une adresse est requise.");
                Require(network.Addresses.All(value =>
                {
                    var parts = value.Split('/');
                    return parts.Length == 2 && IPAddress.TryParse(parts[0], out var ip) &&
                        ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        int.TryParse(parts[1], System.Globalization.NumberStyles.None,
                            System.Globalization.CultureInfo.InvariantCulture, out int length) &&
                        length is >= 1 and <= 32;
                }) &&
                    network.Routes.All(value => IPNetwork.Parse(value).BaseAddress.AddressFamily ==
                        System.Net.Sockets.AddressFamily.InterNetwork) &&
                    network.DnsServers.All(value => IPAddress.Parse(value).AddressFamily ==
                        System.Net.Sockets.AddressFamily.InterNetwork),
                    "Le miniport Ethernet gere prend uniquement en charge IPv4 et un prefixe /1 a /32.");
                break;
            case (AdapterKind.L3, AddressMode.Assigned):
                Require(!network.Addresses.IsEmpty, "Au moins une adresse est requise.");
                break;
            default:
                throw new InvalidDataException("Mode d’adressage incompatible avec la carte.");
        }
    }

    private static void ValidateAddresses(ImmutableArray<string> values, int maximum, bool withPrefix)
    {
        ValidateList(values, maximum);
        var addresses = new HashSet<IPAddress>();
        foreach (var value in values)
        {
            Require(value is { Length: > 0 and <= 64 } && !value.Contains('%'), "Adresse IP invalide.");
            var parts = value.Split('/');
            Require(parts.Length == (withPrefix ? 2 : 1) &&
                IPAddress.TryParse(parts[0], out var address) && ValidIp(address) &&
                (parts[0].Contains(':') || parts[0] == address.ToString()) && addresses.Add(address),
                "Adresse IP invalide ou dupliquée.");
            if (withPrefix)
                Require(int.TryParse(parts[1], System.Globalization.NumberStyles.None, null, out var bits) &&
                    bits >= 0 && bits <= (parts[0].Contains(':') ? 128 : 32), "Longueur du préfixe invalide.");
        }
    }

    private static bool ValidIp(IPAddress address, bool allowUnspecified = false)
    {
        if (address.IsIPv4MappedToIPv6 || address.IsIPv6Multicast ||
            address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            address.GetAddressBytes()[0] is >= 224 and <= 239)
            return false;
        return allowUnspecified || !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any) &&
            !address.Equals(IPAddress.Broadcast);
    }

    private static void ValidateOverride(OverridePolicy policy)
    {
        ValidateChoices(policy.AllowedActions, Enum.GetValues<OverrideAction>().Length);
        Require(!policy.AllowedActions.IsEmpty && policy.DefaultDurationSeconds > 0 &&
            policy.MaximumDurationSeconds >= policy.DefaultDurationSeconds && policy.PasswordRevision > 0 &&
            (policy.RecoveryCodeRevision is null or > 0), "Politique de dérogation invalide.");
    }

    private static void ValidateScope(int version, MachineScope scope, MachineScope expected)
    {
        Require(version == Version && scope is not null && scope == expected &&
            scope.EnrollmentId != Guid.Empty && ValidIdentifier(scope.OrganizationId) && ValidIdentifier(scope.MachineId),
            "Version ou périmètre du poste invalide.");
    }

    private static void ValidateResult(bool failed, string? errorCode) =>
        Require(failed ? ValidIdentifier(errorCode) : errorCode is null, "Code d’erreur incohérent.");

    private static void ValidateChoices<T>(ImmutableArray<T> values, int maximum) where T : struct, Enum
    {
        ValidateList(values, maximum);
        Require(values.All(value => Enum.IsDefined(value)) && values.Distinct().Count() == values.Length,
            "Valeur de politique inconnue ou dupliquée.");
    }

    private static void ValidateList<T>(ImmutableArray<T> items, int maximum) =>
        Require(!items.IsDefault && items.Length <= maximum, "Liste absente ou trop longue.");

    // A chosen MAC is canonical uppercase hex. The U/L bit is not forced.
    // Only unicast, nonzero values may identify a VPN adapter.
    private static bool ValidMac(string? value)
    {
        if (value is null) return true;
        if (value.Length != 12 || !value.All(c => char.IsAsciiDigit(c) || c is >= 'A' and <= 'F'))
            return false;
        var address = Convert.FromHexString(value);
        return (address[0] & 1) == 0 && address.Any(b => b != 0);
    }
    private static bool ValidName(string? name) => name is { Length: > 0 and <= 128 } &&
        name == name.Trim() && !name.Any(char.IsControl);

    private static bool ValidIdentifier(string? value) => value is { Length: > 0 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-');

    private static void Require([System.Diagnostics.CodeAnalysis.DoesNotReturnIf(false)] bool condition, string error)
    {
        if (!condition)
            throw new InvalidDataException(error);
    }
}
