using System.IO;
using System.Text.Json;
using Kermaria.ServiceProtocol;
namespace Kermaria.L3Active.Client;
internal sealed record Profile(string Id, string DisplayName, string Protocol = VpnProtocols.Kermaria);
internal sealed record ClientProfile(string Id, string Name, string? Server, string? Organization, string? ConfiguredAddress, string[]? DnsServers,string? Authentication=null, string Protocol=VpnProtocols.Kermaria, string? Hub=null, bool EthernetDhcp=false, string? ProfileHash=null);
internal sealed record AuthenticationMethod(string Method, bool Available, string? Detail);
internal sealed record PresentationPolicy(bool AllowAdvanced, string? ForcedProfileId, bool AllowDisconnect, bool AllowProfileChanges);
internal sealed record ClientInfo(string? ProductVersion, string? DeviceName, string EnrollmentState, string? CertificateSubject, DateTimeOffset? CertificateExpiresAt, string UpdaterState, ClientProfile[] Profiles, AuthenticationMethod[] AuthenticationMethods,string? CertificateIssuer=null,Kermaria.ServiceProtocol.ClientServicesHealth? ServicesHealth=null, VpnProtocolInfo[]? Protocols=null, PresentationPolicy? PresentationPolicy=null, string? DetailedState=null);
internal sealed record EthernetAdapter(Guid InterfaceGuid, int InterfaceIndex, string PnpId, string? Kind = null)
{
    public string Label => $"Carte Ethernet {InterfaceIndex}";
}
internal sealed record Response(int Version, string Mode, string State, string Result, Profile[]? Profiles, ClientInfo? Info = null, string? Transport = null, ManagedAdapterInventory? ManagedAdapters = null, ManagedOverrideReply? Override = null, EthernetAdapter[]? EthernetAdapters = null, CommercialProfileImportReview? ImportReview = null, string? ImportError = null, DirectServerIdentity? DirectServer = null, DateTimeOffset? ConnectedAt = null, VpnSessionSnapshot? Session = null);
internal static class ActiveProtocol
{
    internal static string StaleProfileMessageForDisplay() => ClientLanguage.Text(
        "La dernière tentative utilisait une ancienne version de ce profil VPN. Si ce n’est pas déjà fait, demandez un nouvel export officiel à votre administrateur et importez-le avant de réessayer.",
        "The last attempt used an outdated version of this VPN profile. If you have not already done so, ask your administrator for a new official export and import it before trying again.");

    internal static string? StaleProfileMessage(Response? reply, string? selectedProfileId)
    {
        if (string.IsNullOrEmpty(selectedProfileId) || reply is not
            { Result: "accepted", State: "Faulted", Session: { State: "Faulted", Observation: null, DisconnectReason: "profile_outdated" } session } ||
            !string.Equals(session.ProfileId, selectedProfileId, StringComparison.Ordinal)) return null;
        return StaleProfileMessageForDisplay();
    }

    internal static string Request(string operation, string challenge, string? profileId, string? protocol = null, ManagedOverrideInput? localOverride = null, ManagedAssignmentInput? assignment = null, ManagedTrafficModeInput? traffic = null, Kermaria.ManagedAdapters.ManagedEnrollmentBundle? enrollment = null, int? layer = null, string? username = null, byte[]? protectedPassword = null, Guid? ethernetAdapter = null, string? expectedProfileHash = null, CommercialProfileImportInput? profileImport = null, DirectEthernetConnection? direct = null)
    {
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit) || operation is not ("ReviewDirectEthernetServer" or "ConnectDirectEthernet" or "ReviewCommercialProfile" or "ImportCommercialProfile" or "EnrollManagedMachine" or "ListProfiles" or "Status" or "SessionStatus" or "Connect" or "Disconnect" or "ClientInfo" or "ManagedAdapters" or "EthernetAdapters" or "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride" or "AssignManagedAdapter" or "SelectManagedTrafficMode")) throw new InvalidDataException("Requête invalide");
        if (operation is "ReviewDirectEthernetServer" or "ConnectDirectEthernet")
        {
            bool connecting = operation == "ConnectDirectEthernet";
            if (direct is null || profileId is not null || protocol is not null || localOverride is not null ||
                assignment is not null || traffic is not null || enrollment is not null || layer is not null ||
                ethernetAdapter is not null || expectedProfileHash is not null || profileImport is not null ||
                (connecting ? string.IsNullOrWhiteSpace(username) || protectedPassword is not { Length: > 0 and <= 2048 } :
                    username is not null || protectedPassword is not null))
                throw new InvalidDataException("Demande directe invalide.");
            direct.Validate(connecting);
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation,
                Direct = direct, Credentials = connecting ? new { Username = username, ProtectedPassword = protectedPassword } : null },
                new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
        }
        if (direct is not null) throw new InvalidDataException("Connexion directe inattendue.");
        if (operation != "Connect" && (layer is not null || username is not null || protectedPassword is not null || ethernetAdapter is not null || expectedProfileHash is not null)) throw new InvalidDataException("Paramètres de connexion inattendus");
        if (operation is "ReviewCommercialProfile" or "ImportCommercialProfile")
        {
            if (profileImport is null || profileId is not null || protocol is not null || localOverride is not null || assignment is not null || traffic is not null || enrollment is not null)
                throw new InvalidDataException("Demande d’import invalide.");
            profileImport.Validate(operation);
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, ProfileImport = profileImport },
                new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
        }
        if (profileImport is not null) throw new InvalidDataException("Import inattendu.");
        if (operation == "EnrollManagedMachine")
        {
            if (enrollment is null || profileId is not null || protocol is not null || localOverride is not null || assignment is not null || traffic is not null)
                throw new InvalidDataException("Demande d’enrôlement invalide.");
            enrollment.Validate(DateTimeOffset.UtcNow);
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, Enrollment = enrollment });
        }
        if (enrollment is not null) throw new InvalidDataException("Enrôlement inattendu.");
        if (operation == "SelectManagedTrafficMode")
        {
            if (traffic is null || assignment is not null || localOverride is not null || profileId is not null || protocol is not null)
                throw new InvalidDataException("Choix de trafic invalide.");
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, Traffic = traffic });
        }
        if (traffic is not null)
            throw new InvalidDataException("Choix de trafic inattendu.");
        if (operation == "AssignManagedAdapter")
        {
            if (assignment is null || localOverride is not null || profileId is not null || protocol is not null)
                throw new InvalidDataException("Demande d’affectation invalide.");
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, Assignment = assignment });
        }
        if (assignment is not null)
            throw new InvalidDataException("Affectation inattendue.");
        if (operation is "SuspendManagedConnection" or "ConnectManagedOverrideProfile")
        {
            if (localOverride is null || profileId is not null || protocol is not null)
                throw new InvalidDataException("Demande de suspension invalide");
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, Override = localOverride });
        }
        if (localOverride is not null) throw new InvalidDataException("Dérogation inattendue");
        if (operation == "Connect")
        {
            if (!ValidId(profileId) || (protocol is not null && !VpnProtocols.Known(protocol))) throw new InvalidDataException("Profil invalide");
            if (expectedProfileHash is not null && !ValidHash(expectedProfileHash)) throw new InvalidDataException("Empreinte de profil invalide");
            if (layer is not (null or 2 or 3) || (username is null) != (protectedPassword is null) || (layer == 2) != (ethernetAdapter is not null) || ethernetAdapter == Guid.Empty) throw new InvalidDataException("Identifiants ou adaptateur invalides");
            if (layer is not null || username is not null || expectedProfileHash is not null)
                return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, ProfileId = profileId, Protocol = protocol, Layer = layer, Credentials = username is null ? null : new { Username = username, ProtectedPassword = protectedPassword }, EthernetAdapter = ethernetAdapter, ExpectedProfileHash = expectedProfileHash }, new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
            if (protocol is not null)
                return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, ProfileId = profileId, Protocol = protocol });
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, ProfileId = profileId });
        }
        if (protocol is not null) throw new InvalidDataException("Protocole réservé à la connexion");
        return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation });
    }
    static bool ValidId(string? id) => id is { Length: > 0 and <= 64 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    internal static bool ValidHash(string? hash) => hash is { Length: 64 } && hash.All(Uri.IsHexDigit);
    internal static bool ValidEndpointReview(CommercialProfileImportReview review)
    {
        if (review.Endpoints is null) return review.HttpProxy is null && review.WssEndpoint is null;
        if (review.WssEndpoint is { } wss &&
            (!wss.IsAbsoluteUri || wss.Scheme != "wss" || wss.UserInfo.Length != 0 || wss.Fragment.Length != 0 ||
             wss.Query.Length != 0 || wss.AbsolutePath != "/kermaria/data/v1" ||
             !string.Equals(wss.IdnHost, review.Server, StringComparison.OrdinalIgnoreCase) ||
             review.Endpoints.Length == 0 || wss.Port != review.Endpoints[0]?.Port))
            return false;
        return review.Endpoints.Length is >= 1 and <= 8 &&
            (review.HttpProxy is not null || review.WssEndpoint is not null || review.Endpoints.Length > 1 || review.Endpoints[0]?.AdditionalServerCertificateSha256 is not null) &&
            review.Endpoints.All(endpoint => endpoint is not null && endpoint.Port != 0 &&
                System.Net.IPAddress.TryParse(endpoint.Address, out var address) &&
                address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && address.ToString() == endpoint.Address &&
                ValidHash(endpoint.ServerCertificateSha256) && ValidAdditionalPins(endpoint)) &&
            review.Endpoints.Select(endpoint => (System.Net.IPAddress.Parse(endpoint.Address), endpoint.Port)).Distinct().Count() == review.Endpoints.Length &&
            string.Equals(review.Endpoints[0].ServerCertificateSha256, review.ServerCertificateSha256, StringComparison.OrdinalIgnoreCase);
    }
    private static bool ValidAdditionalPins(CommercialProfileEndpointReview endpoint)
    {
        var pins = endpoint.AdditionalServerCertificateSha256;
        return pins is null || pins.Length is >= 1 and <= 3 && pins.All(ValidHash) &&
            !pins.Contains(endpoint.ServerCertificateSha256, StringComparer.OrdinalIgnoreCase) &&
            pins.Distinct(StringComparer.OrdinalIgnoreCase).Count() == pins.Length;
    }
    private static bool ValidImportRefusal(string operation, string? error) => error switch
    {
        "invalid_profile" or "revocation_required" or "configuration_changed" or
        "import_unavailable" or "review_expired" or "profile_exists" => true,
        "endpoint_review_required" or "endpoint_pin_set_review_required" or "http_proxy_review_required" or
        "http_proxy_conflict" or "wss_review_required" or "password_grant_review_required" =>
            operation == "ReviewCommercialProfile",
        "password_grant_key_not_confirmed" => operation == "ImportCommercialProfile",
        _ => false
    };

    internal static Response Parse(string json, string operation)
    {
        var result = JsonSerializer.Deserialize<Response>(json);
        if (result is null || result.Version != 1 || result.Mode != "ACTIVE_CANDIDATE" || result.State is not ("Idle" or "Connecting" or "Connected" or "Disconnecting" or "Faulted")) throw new InvalidDataException("Réponse invalide");
        if (result.Result is "policy_unavailable" or "policy_profile_required" or "policy_disconnect_denied" or "policy_profile_changes_denied" or "policy_advanced_denied")
        {
            if (result.Result != "policy_unavailable" && operation is ("ClientInfo" or "Status" or "SessionStatus" or "ListProfiles" or "ManagedAdapters" or "EthernetAdapters") ||
                result is { Profiles: not null } or { Info: not null } or { Transport: not null } or { ConnectedAt: not null } or
                    { ManagedAdapters: not null } or { Override: not null } or { EthernetAdapters: not null } or
                    { ImportReview: not null } or { ImportError: not null } or { DirectServer: not null } or { Session: not null })
                throw new InvalidDataException("Refus de politique inattendu.");
            return result;
        }
        if (result.Result is not ("direct_server_untrusted" or "direct_server_unavailable" or "import_reviewed" or "profile_imported" or "import_refused" or "already_configured" or "accepted" or "conflict" or "profile_changed" or "invalid_protocol" or "protocol_mismatch" or "unsupported_protocol" or "assigned" or "assignment_refused" or "disconnect_required" or "mode_selected" or "mode_refused")) throw new InvalidDataException("Résultat invalide");
        if (result.ConnectedAt is { } started && (result.State != "Connected" || started <= DateTimeOffset.UnixEpoch))
            throw new InvalidDataException("Début de session invalide.");
        if (result.Info?.PresentationPolicy?.ForcedProfileId is { } forced && !ValidId(forced))
            throw new InvalidDataException("Profil imposé invalide.");
        if (result.Info?.DetailedState is { } detail && (operation != "ClientInfo" || result.State != "Faulted" || detail != "Reconnecting"))
            throw new InvalidDataException("Reconnexion non attestée.");
        if (result.Session is { } session && (operation != "SessionStatus" || result.Result != "accepted" ||
            session.Schema != VpnSessionContract.Schema || session.AttemptId == Guid.Empty ||
            session.Observation is { } observation && (session.State != "Connected" ||
                !VpnProtocols.TransportMatches(observation.Protocol, observation.Transport) ||
                observation.InterfaceIndex == 0 || !Guid.TryParse(observation.InterfaceId, out _) ||
                observation.Routes is null || observation.DnsServers is null)))
            throw new InvalidDataException("Observation de session invalide.");
        bool directReview = operation == "ReviewDirectEthernetServer";
        if ((result.DirectServer is not null) != (directReview && result.Result == "accepted") ||
            (!directReview && result.Result is "direct_server_untrusted" or "direct_server_unavailable") ||
            (result.DirectServer is { } identity && (!ValidText(identity.Server, 253) || identity.Port == 0 ||
                !ValidText(identity.Subject, 2048) || !ValidHash(identity.CertificateSha256) ||
                (identity.Fallback is { } fallback && (!ValidText(fallback.Server, 253) || fallback.Port == 0 ||
                    !ValidText(fallback.Subject, 2048) || !ValidHash(fallback.CertificateSha256) ||
                    (identity.Port == fallback.Port && string.Equals(identity.Server.TrimEnd('.'),
                        fallback.Server.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)))))))
            throw new InvalidDataException("Identité du serveur inattendue ou invalide.");
        if (operation is "ReviewCommercialProfile" or "ImportCommercialProfile")
        {
            if (result.Result == "import_reviewed")
            {
                var review = result.ImportReview;
                if (operation != "ReviewCommercialProfile" || result.ImportError is not null || review is null ||
                    !ValidHash(review.Token) || !ValidHash(review.RootSha256) || !ValidHash(review.ServerCertificateSha256) || !ValidHash(review.ProfileHash) || !ValidEndpointReview(review) ||
                    review.PasswordGrantKeySha256 is { } grantKey && (!ValidHash(grantKey) || review.EthernetDhcp || review.Authentication != "DirectoryPassword") ||
                    !ValidId(review.ProfileId) || !ValidId(review.Organization) || !ValidId(review.Hub) || !ValidText(review.Name, 100) ||
                    !ValidText(review.Server, 253) || !ValidText(review.RootSubject, 2048) || !CommercialProfileImportInput.ValidCrlUrl(review.CrlUrl) ||
                    review.ClientCertificateAuthority is { } clientAuthority &&
                        (!ValidText(clientAuthority.Subject, 2048) || !ValidHash(clientAuthority.IssuerSha256) ||
                         string.Equals(clientAuthority.IssuerSha256, review.RootSha256, StringComparison.OrdinalIgnoreCase) ||
                         !CommercialProfileImportInput.ValidCrlUrl(clientAuthority.CrlUrl)) ||
                    review.HttpProxy is { } proxy && !proxy.IsValid() ||
                    review.Authentication is not ("DirectoryPassword" or "CommercialCertificate") || review.ExpiresAt <= DateTimeOffset.UtcNow || review.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(3))
                    throw new InvalidDataException("Revue d’import invalide.");
            }
            else if (result.ImportReview is not null || result.Result == "profile_imported" && (operation != "ImportCommercialProfile" || result.ImportError is not null) ||
                result.Result == "import_refused" && !ValidImportRefusal(operation, result.ImportError) ||
                result.Result is not ("profile_imported" or "import_refused")) throw new InvalidDataException("Résultat d’import invalide.");
        }
        else if (result.ImportReview is not null || result.ImportError is not null || result.Result is "import_reviewed" or "profile_imported" or "import_refused")
            throw new InvalidDataException("Import inattendu.");
        if (result.Result == "profile_changed" && operation != "Connect") throw new InvalidDataException("Changement de profil inattendu");
        if (result.Info?.Profiles?.Any(profile => profile?.ProfileHash is not null && !ValidHash(profile.ProfileHash)) == true) throw new InvalidDataException("Empreinte de profil invalide");
        if (result.Result == "already_configured" && operation != "EnrollManagedMachine") throw new InvalidDataException("Résultat d’enrôlement inattendu.");
        if (result.Transport is { } transport && (result.State != "Connected" ||
            !(VpnProtocols.TransportMatches(VpnProtocols.Kermaria, transport) || VpnProtocols.TransportMatches(transport, transport))))
            throw new InvalidDataException("Transport observé invalide");
        if (operation == "ListProfiles" && (result.Profiles is null || result.Profiles.Length > 128 || result.Profiles.Any(p => p is null || !ValidId(p.Id) || !VpnProtocols.Known(p.Protocol) || string.IsNullOrWhiteSpace(p.DisplayName) || p.DisplayName.Length > 100 || p.DisplayName.Any(char.IsControl)) || result.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != result.Profiles.Length)) throw new InvalidDataException("Liste de profils invalide");
        if (operation == "ClientInfo" && (result.Result != "accepted" || result.Info is not { Profiles: not null, AuthenticationMethods: not null } info || info.EnrollmentState is not ("configured" or "unconfigured" or "unavailable") || info.UpdaterState is not ("Running" or "Stopped" or "NotInstalled" or "Unavailable") || info.Profiles.Length > 128 || info.Profiles.Any(p => p is null || !ValidId(p.Id) || !VpnProtocols.Known(p.Protocol) || string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 100 || p.Name.Any(char.IsControl) || p.DnsServers is null) || info.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != info.Profiles.Length || info.AuthenticationMethods.Length > 128 || info.AuthenticationMethods.Any(m => m is null || string.IsNullOrWhiteSpace(m.Method)))) throw new InvalidDataException("Informations client invalides");
        if(result.Info?.ServicesHealth is {} health &&
            (health.Services is null||health.Services.Length!=5||health.Services.Any(s=>s is null||!Kermaria.ServiceProtocol.ServiceNames.Valid(s.Name)||s.ScmState is not ("Running" or "Stopped" or "Start Pending" or "Stop Pending" or "Paused" or "Pause Pending" or "Continue Pending" or "NotInstalled" or "Unavailable"))||health.Services.Select(s=>s.Name).Distinct(StringComparer.Ordinal).Count()!=5||health.TunnelState!=result.State||health.DataPlaneState!="NotMeasured"))throw new InvalidDataException("État des services incohérent");
        // Service and UI ship the same shared catalogue; reject any version drift.
        if (result.Info?.Protocols is { } protocols && !protocols.SequenceEqual(VpnProtocols.Catalog()))
            throw new InvalidDataException("Catalogue des protocoles invalide");
        if ((operation == "AssignManagedAdapter") != (result.Result is "assigned" or "assignment_refused" or "disconnect_required"))
            throw new InvalidDataException("Résultat d’affectation inattendu.");
        if ((operation == "SelectManagedTrafficMode") != (result.Result is "mode_selected" or "mode_refused"))
            throw new InvalidDataException("Résultat de choix de trafic inattendu.");
        if ((operation == "ManagedAdapters" || result.ManagedAdapters is not null) && (result.Result != "accepted" || !ValidInventory(result.ManagedAdapters)))
            throw new InvalidDataException("Inventaire des adaptateurs invalide");
        if (operation == "EthernetAdapters" && (result.EthernetAdapters is null || result.EthernetAdapters.Length > 128 ||
            result.EthernetAdapters.Any(a => a is null || a.InterfaceGuid == Guid.Empty || a.InterfaceIndex <= 0 || string.IsNullOrWhiteSpace(a.PnpId) || a.PnpId.Length > 256)))
            throw new InvalidDataException("Inventaire Ethernet invalide");
        if (operation is "SuspendManagedConnection" or "ConnectManagedOverrideProfile" or "CancelManagedOverride")
        {
            var reply = result.Override;
            if (result.Result != "accepted" || reply is null ||
                reply.State is not ("suspended" or "profile_connected" or "denied" or "drain_pending" or "restore_pending" or "unavailable") ||
                (reply.State is "suspended" or "profile_connected" or "drain_pending") != (reply.Until is not null) ||
                reply.RetryAt is not null && reply.State != "denied")
                throw new InvalidDataException("Résultat de dérogation invalide");
        }
        return result;
    }
    private static bool ValidInventory(ManagedAdapterInventory? inventory)
    {
        if (inventory is null || inventory.State is not ("available" or "unavailable" or "unconfigured" or "awaiting_configuration") ||
            inventory.Adapters is null || inventory.Adapters.Length > 32)
            return false;
        if (inventory.State != "available")
            return inventory.ObservedAt is null && inventory.Adapters.Length == 0 && inventory.ErrorCode is null && !inventory.CanSuspend && inventory.OverrideUntil is null && ValidAssignments(inventory) && ValidOverrideProfiles(inventory) && ValidTrafficProfiles(inventory) && ValidPendingRetirement(inventory);
        return inventory.ObservedAt is not null && inventory.ObservedAt != default(DateTimeOffset) &&
            (inventory.ErrorCode is null || inventory.ErrorCode is { Length: <= 128 } error &&
                error.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-')) &&
            inventory.Adapters.All(adapter => adapter is not null && ValidText(adapter.Name, 128) &&
                adapter.Kind is "L2" or "L3" && adapter.State is "Present" or "Missing" or "Unavailable" &&
                adapter.Addresses is { Length: <= 16 } && adapter.Addresses.All(value => ValidText(value, 64)) &&
                (adapter.State == "Present" || adapter.Addresses.Length == 0) &&
                adapter.Session is null or "Connecting" or "Connected" or "Stopping" or "Faulted" &&
                adapter.Profiles is { Length: <= 128 } && adapter.Profiles.All(value => ValidText(value, 128))) &&
            inventory.Adapters.Sum(adapter => adapter.Profiles.Length) <= 128 && ValidAssignments(inventory) && ValidOverrideProfiles(inventory) && ValidTrafficProfiles(inventory) && ValidPendingRetirement(inventory);
    }

    private static bool ValidPendingRetirement(ManagedAdapterInventory inventory) =>
        inventory.PendingRetirement is null || inventory.State == "available" && inventory.PendingRetirement.Length <= 64 &&
        inventory.PendingRetirement.All(adapter => adapter is not null && ValidText(adapter.Name, 128) &&
            adapter.Kind is "L2" or "L3" && adapter.State is "Present" or "Missing" or "Unavailable" &&
            adapter.Addresses is { Length: <= 16 } && adapter.Addresses.All(value => ValidText(value, 64)) &&
            (adapter.State == "Present" || adapter.Addresses.Length == 0) && adapter.Profiles is { Length: 0 } && adapter.Session is null);

    private static bool ValidTrafficProfiles(ManagedAdapterInventory inventory) =>
        inventory.TrafficProfiles is null || inventory.State == "available" && inventory.TrafficProfiles.Length <= 128 &&
        inventory.TrafficProfiles.All(profile => profile is not null && profile.ProfileId != Guid.Empty && profile.Revision > 0 &&
            ValidText(profile.Name, 128) && profile.Allowed is { Length: 2 } &&
            profile.Allowed.Contains("AllowedNetworks", StringComparer.Ordinal) && profile.Allowed.Contains("FullTunnel", StringComparer.Ordinal) &&
            profile.Allowed.Contains(profile.Selected, StringComparer.Ordinal)) &&
        inventory.TrafficProfiles.Select(profile => profile.ProfileId).Distinct().Count() == inventory.TrafficProfiles.Length;

    private static bool ValidOverrideProfiles(ManagedAdapterInventory inventory) =>
        inventory.OverrideProfiles is null ? inventory.OverrideProfileRevision is null && inventory.OverrideCards is null :
        inventory.State == "available" && inventory.OverrideProfileRevision is > 0 && inventory.OverrideProfiles.Length <= 128 &&
        inventory.OverrideCards is { Length: <= 32 } cards &&
        cards.All(card => card is not null && card.AdapterId != Guid.Empty && card.Present &&
            card.Kind is "L2" or "L3" && ValidText(card.Name, 128)) &&
        cards.Select(card => card.AdapterId).Distinct().Count() == cards.Length &&
        inventory.OverrideProfiles.All(profile => profile is not null && profile.Id != Guid.Empty &&
            profile.AdapterId != Guid.Empty && profile.Kind is "L2" or "L3" && ValidText(profile.Name, 128) &&
            (profile.AllowedOverrideModes is null || profile.AllowedOverrideModes.Length is > 0 and <= 2 &&
                profile.AllowedOverrideModes.All(mode => mode is "AllowedNetworks" or "FullTunnel") &&
                profile.AllowedOverrideModes.Distinct().Count() == profile.AllowedOverrideModes.Length) &&
            cards.Any(card => card.Kind == profile.Kind && (card.AdapterId == profile.AdapterId || profile.CanChooseAlternate))) &&
        inventory.OverrideProfiles.Select(profile => profile.Id).Distinct().Count() == inventory.OverrideProfiles.Length;

    private static bool ValidAssignments(ManagedAdapterInventory inventory)
    {
        if (inventory.Assignments is null)
            return inventory.AssignmentRevision is null && inventory.AssignmentCards is null;
        if (inventory.State != "available" || inventory.AssignmentRevision is not > 0 ||
            inventory.Assignments.Length > 128 || inventory.AssignmentCards is not { Length: <= 32 } cards ||
            cards.Any(card => card is null || card.AdapterId == Guid.Empty || !ValidText(card.Name, 128) ||
                card.Kind is not ("L2" or "L3")) || cards.Select(card => card.AdapterId).Distinct().Count() != cards.Length)
            return false;
        return inventory.Assignments.All(profile => profile is not null && profile.ProfileId != Guid.Empty && profile.SessionId != Guid.Empty &&
            ValidText(profile.Name, 128) && cards.Any(card => card.AdapterId == profile.AdapterId && card.Kind == profile.Kind)) &&
            inventory.Assignments.Select(profile => profile.ProfileId).Distinct().Count() == inventory.Assignments.Length;
    }

    private static bool ValidText(string? value, int limit) =>
        value is { Length: > 0 } && value.Length <= limit && !value.Any(char.IsControl);

    internal static bool CanConnect(ClientInfo? info, string profileId, string protocol) =>
        VpnProtocols.ImplementedInActiveClient(protocol) && info?.Profiles.Any(p => p.Id == profileId && p.Protocol == protocol) == true;
    internal static string ResultLabel(string result) => result switch
    {
        "direct_server_untrusted" => ClientLanguage.Text("Le certificat ou le protocole du serveur n’a pas pu être vérifié.", "Could not verify the VPN server certificate or protocol."),
        "direct_server_unavailable" => ClientLanguage.Text("Le serveur VPN est inaccessible. Réessayez ou contactez votre administrateur.", "The VPN server is unreachable. Try again or contact your administrator."),
        "profile_changed" => ClientLanguage.Text("La connexion a été modifiée. Sélectionnez de nouveau le profil avant de vous connecter.", "The connection has changed. Select the profile again before connecting."),
        "protocol_mismatch" or "invalid_protocol" => ClientLanguage.Text("Ce profil VPN est indisponible. Demandez à votre administrateur de le vérifier.", "This VPN profile is unavailable. Ask your administrator to check it."),
        "unsupported_protocol" => ClientLanguage.Text("Cette connexion nécessite une autre version du client VPN.", "This connection needs a different VPN client version."),
        "policy_profile_required" => ClientLanguage.Text("Votre organisation impose un autre profil VPN.", "Your organization requires a different VPN profile."),
        "policy_disconnect_denied" => ClientLanguage.Text("Déconnexion interdite par la politique de votre organisation.", "Your organization’s policy prevents disconnecting."),
        "policy_profile_changes_denied" => ClientLanguage.Text("Votre organisation gère les profils de ce poste.", "Your organization manages the profiles on this device."),
        "policy_advanced_denied" => ClientLanguage.Text("Votre organisation restreint cette opération aux administrateurs.", "Your organization restricts this operation to administrators."),
        "policy_unavailable" => ClientLanguage.Text("La politique VPN est indisponible sur ce poste. Contactez votre administrateur.", "The VPN policy is unavailable on this device. Contact your administrator."),
        "conflict" => ClientLanguage.Text("Connexion refusée. Vérifiez les autorisations du profil avec votre administrateur.", "Connection refused. Check your profile permissions with your administrator."),
        _ => ClientLanguage.Text("Le service a refusé la commande. Consultez les diagnostics du service.", "The service refused the request. Check the service diagnostics.")
    };
    internal static string StateLabel(string state) => state switch
    {
        "Idle" => ClientLanguage.Text("Déconnecté", "Disconnected"),
        "Connecting" => ClientLanguage.Text("Connexion en cours", "Connecting"),
        "Connected" => ClientLanguage.Text("Connecté", "Connected"),
        "Reconnecting" => ClientLanguage.Text("Reconnexion en cours", "Reconnecting"),
        "Disconnecting" => ClientLanguage.Text("Déconnexion en cours", "Disconnecting"),
        "Faulted" => ClientLanguage.Text("Échec de la session", "Connection failed"),
        _ => throw new InvalidDataException("État inconnu")
    };
}
