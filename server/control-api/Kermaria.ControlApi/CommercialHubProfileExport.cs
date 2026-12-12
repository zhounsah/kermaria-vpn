using System.Globalization;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.Crl;

public static partial class CommercialPolicyAuthoringApi
{
    private sealed record HubProfileRequest(string Mode, string ServerAddress, string ServerName, string AdapterName,
        ushort? ExternalPort = null, string? RootCertificateDerBase64 = null, string? RevocationListUrl = null,
        string? ClientCertificateDerBase64 = null, string? ClientRevocationListUrl = null, bool DirectoryAccount = false,
        string? DirectoryGroupSid = null, string? ManagedAttachmentRevision = null, ushort? WssListenerPort = null);
    private sealed record HubProfileIdentity(string Name, string Authentication, uint Port, ushort Vlan,
        int[] Mac, string ClientCertificateSha256, int[]? ClientCertificateDer = null, string? ClientAuthoritySha256 = null);

    private sealed class ProfileExportRefused(string reason) : Exception(reason);

    private static ManagedAttachment SelectSavedDirectoryAttachment(ManagedAttachments saved, string identity,
        string? groupSid, string? revision)
    {
        if (groupSid is not null)
        {
            if (saved.Revision != revision || !saved.Attachments.Any(row => row.Kind == "ad_group" && row.IdentityId == groupSid))
                throw new ProfileExportRefused("profile_group_membership_changed");
            return (saved.GroupMembers ?? []).SingleOrDefault(row => row.GroupSid == groupSid && row.IdentityId == identity) ??
                throw new ProfileExportRefused("profile_group_membership_changed");
        }
        return saved.EffectiveAttachments.SingleOrDefault(row => row.Kind == "ad" && row.IdentityId == identity) ??
            throw new ProfileExportRefused("profile_access_not_applied");
    }

    private static HubProfileIdentity SelectManagedDirectoryProfile(string organization, string hub, string mode,
        Policy policy, ManagedAttachment attachment)
    {
        var identity = new ManagedIdentity("ad", attachment.IdentityId);
        uint port = ManagedPort(organization, hub, identity);
        int[] mac = Convert.FromHexString(attachment.SourceMac.Replace(":", "", StringComparison.Ordinal))
            .Select(value => (int)value).ToArray();
        var binding = policy.SubjectBindings.SingleOrDefault(item => item.OrganizationId == organization && item.HubId == hub &&
            item.SubjectSid == identity.IdentityId && item.PortId == port && item.VlanId == attachment.VlanId &&
            item.RequiredGroupSid == attachment.GroupSid && (item.RequiredGroupSid is not null || item.RequireDirectoryFreshness) &&
            item.SignedCertificate is null && item.SourceMac.SequenceEqual(mac));
        if (attachment.Kind != "ad" || binding is null || !binding.AllowedModes.Contains(mode, StringComparer.Ordinal) ||
            !binding.AllowedModes.ToHashSet(StringComparer.Ordinal).SetEquals(attachment.AllowedModes) ||
            policy.RevokedSubjects.Contains(SignedSubjectDigest(organization, identity.IdentityId, "KERMARIA-AD-SUBJECT-V1\0"u8), StringComparer.Ordinal))
            throw new ProfileExportRefused("profile_access_not_applied");
        if (mode == "l2" && !attachment.JoinedEthernet || mode == "l3" &&
            (attachment.NeighborAddress is null || policy.Router?.Interfaces.SingleOrDefault(item => item.HubId == hub &&
                item.VlanId == binding.VlanId)?.Neighbors.Any(neighbor => neighbor.Mac.SequenceEqual(mac) &&
                    neighbor.Address == attachment.NeighborAddress) != true))
            throw new ProfileExportRefused("profile_network_not_supported");
        return new("Active Directory", "DirectoryPassword", binding.PortId, binding.VlanId, binding.SourceMac, "");
    }

    private static HubProfileIdentity SelectProfileIdentity(string root, string organization, string hub, string identity, string mode,
        Policy policy, LocalHubAccountsView accounts, HubIdentitySnapshot identities, CommercialSessionsApi.EngineLocalPolicy observation,
        string? signedClientCertificate)
    {
        if (LocalHubAccounts.ValidSubjectId(identity))
        {
            var account = accounts.Accounts.SingleOrDefault(item => item.SubjectId == identity && item.Enabled);
            var observedGrant = observation.Grants.SingleOrDefault(item => item.SubjectId == identity);
            var binding = policy.SubjectBindings.SingleOrDefault(item => item.OrganizationId == organization && item.HubId == hub &&
                item.SubjectSid == identity && item.AllowedModes.Contains(mode, StringComparer.Ordinal));
            if (account is null || binding is null || observedGrant is null || binding.RequiredGroupSid is not null ||
                binding.SignedCertificate != account.SignedCertificate ||
                !observedGrant.AllowedModes.Contains(mode, StringComparer.Ordinal) ||
                !account.Effective.Any(item => item.Mode == mode && item.Allowed) ||
                policy.RevokedSubjects.Contains(LocalSubjectDigest(organization, identity), StringComparer.Ordinal))
                throw new ProfileExportRefused("profile_access_not_applied");
            if (account.SignedCertificate is { } signed)
            {
                if (signedClientCertificate is not { Length: >= 1 and <= 10924 })
                    throw new ProfileExportRefused("profile_client_certificate_required");
                byte[] leaf = Convert.FromBase64String(signedClientCertificate);
                using var selected = X509CertificateLoader.LoadCertificate(leaf);
                if (leaf.Length > 8192 || selected.HasPrivateKey || !CryptographicOperations.FixedTimeEquals(selected.RawData, leaf) ||
                    CertificateCommonName(selected) != signed.CommonName || policy.RevokedSubjects.Contains(Hash(leaf), StringComparer.Ordinal))
                    throw new ProfileExportRefused("profile_client_certificate_mismatch");
                if (policy.Bindings.Any(item => item.HubId == hub && item.CertificateDer.SequenceEqual(leaf.Select(value => (int)value))))
                    throw new ProfileExportRefused("profile_access_not_applied");
                return new(account.Username, "CommercialCertificate", binding.PortId, binding.VlanId, binding.SourceMac,
                    Hash(leaf), leaf.Select(value => (int)value).ToArray(), signed.AuthoritySha256);
            }
            if (account.AuthenticationType == "radius" && new RadiusHubSettingsStore(root).Read(organization, hub)?.Settings is null)
                throw new ProfileExportRefused("profile_radius_unavailable");
            string certificate = account.AuthenticationType == "certificate_password" ? account.ClientCertificateSha256 ?? "" : "";
            if (account.AuthenticationType == "certificate_password" && !IsPolicyDigest(certificate))
                throw new ProfileExportRefused("profile_client_certificate_unavailable");
            byte[]? der = certificate.Length == 0 ? null :
                new LocalHubAccounts(root).ReadClientCertificateDer(organization, hub, identity, certificate);
            return new(account.Username, "DirectoryPassword", binding.PortId, binding.VlanId, binding.SourceMac, certificate,
                der?.Select(value => (int)value).ToArray());
        }

        var user = identities.Users.SingleOrDefault(item => item.OrganizationId == organization && item.HubId == hub &&
            item.Id == identity && item.Enabled);
        if (user is null ||
            policy.RevokedSubjects.Contains(user.CertificateSha256, StringComparer.OrdinalIgnoreCase))
            throw new ProfileExportRefused("profile_access_not_applied");
        var certificateBinding = policy.Bindings.SingleOrDefault(item => item.OrganizationId == organization && item.HubId == hub &&
            string.Equals(Hash(item.CertificateDer.Select(value => checked((byte)value)).ToArray()), user.CertificateSha256,
                StringComparison.OrdinalIgnoreCase));
        if (certificateBinding is null || !(policy.CertificateModeGrants ?? []).Any(grant => grant.HubId == hub &&
            string.Equals(grant.CertificateSha256, user.CertificateSha256, StringComparison.OrdinalIgnoreCase) &&
            grant.AllowedModes.Contains(mode, StringComparer.Ordinal)))
            throw new ProfileExportRefused("profile_access_not_applied");
        return new(user.DisplayName, "CommercialCertificate", certificateBinding.PortId, certificateBinding.VlanId, certificateBinding.SourceMac,
            user.CertificateSha256.ToLowerInvariant(), certificateBinding.CertificateDer);
    }

    private static string? CertificateCommonName(X509Certificate2 certificate)
    {
        try
        {
            var reader = new AsnReader(certificate.SubjectName.RawData, AsnEncodingRules.DER);
            var name = reader.ReadSequence();
            string? commonName = null;
            while (name.HasData)
            {
                var set = name.ReadSetOf();
                while (set.HasData)
                {
                    var attribute = set.ReadSequence();
                    string oid = attribute.ReadObjectIdentifier();
                    if (oid == "2.5.4.3")
                    {
                        if (commonName is not null) return null;
                        var type = (UniversalTagNumber)attribute.PeekTag().TagValue;
                        if (type is not (UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString)) return null;
                        commonName = attribute.ReadCharacterString(type);
                    }
                    else attribute.ReadEncodedValue();
                    attribute.ThrowIfNotEmpty();
                }
            }
            reader.ThrowIfNotEmpty();
            return commonName;
        }
        catch (AsnContentException) { return null; }
    }

    private static (string PeerMac, string LocalIp, string PeerIp, bool EthernetDhcp) ProfileNetwork(Policy policy,
        string hub, HubProfileIdentity identity, string mode)
    {
        if (mode == "l2")
        {
            if (!(policy.EthernetSegments ?? []).Any(segment => segment.HubId == hub && segment.VlanId == identity.Vlan))
                throw new ProfileExportRefused("profile_network_not_supported");
            return ("", "", "", true);
        }
        var gateway = policy.Router?.Interfaces.SingleOrDefault(item => item.HubId == hub && item.VlanId == identity.Vlan);
        var neighbor = gateway?.Neighbors.SingleOrDefault(item => item.Mac.SequenceEqual(identity.Mac));
        if (gateway is null || neighbor is null || gateway.Prefix != 30)
            throw new ProfileExportRefused("profile_network_not_supported");
        return (Convert.ToHexString(gateway.Mac.Select(value => checked((byte)value)).ToArray()), neighbor.Address, gateway.Address, false);
    }

    private static byte[] VerifyProfileServerRoot(X509Certificate2 server, string serverName, byte[]? suppliedRoot)
    {
        if (Uri.CheckHostName(serverName) != UriHostNameType.Dns ||
            !server.MatchesHostname(serverName, allowWildcards: true, allowCommonName: false))
            throw new ProfileExportRefused("profile_server_name_mismatch");
        return VerifyDirectCertificateChain(server, suppliedRoot, "1.3.6.1.5.5.7.3.1", "profile_server_chain_unverified");
    }

    private static byte[] VerifyDirectCertificateChain(X509Certificate2 leaf, byte[]? suppliedRoot, string purpose, string reason)
    {
        using var chain = new X509Chain();
        using var proposed = suppliedRoot is null ? null : X509CertificateLoader.LoadCertificate(suppliedRoot);
        if (proposed is not null)
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(proposed);
        }
        // Export preflight checks the name, validity and chain offline. The VPN
        // client still performs its normal TLS and revocation checks on connect.
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(purpose));
        if (!chain.Build(leaf) || chain.ChainElements.Count != 2 ||
            suppliedRoot is not null && !CryptographicOperations.FixedTimeEquals(suppliedRoot, chain.ChainElements[^1].Certificate.RawData))
            throw new ProfileExportRefused(reason);
        return chain.ChainElements[^1].Certificate.RawData;
    }

    private static string SelectProfileRevocationUrl(X509Certificate2 certificate, string? proposed, string reason = "profile_revocation_url_unavailable")
    {
        try
        {
            var urls = FreshCrlVerifier.DistributionPointUrls(certificate).Where(value =>
                value.Length <= 2048 && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
                uri.Scheme == Uri.UriSchemeHttp && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0).ToArray();
            if (proposed is null && urls.Length == 1) return urls[0];
            if (proposed is not null && urls.Count(url => url == proposed) == 1) return proposed;
        }
        catch (CryptographicException) { }
        throw new ProfileExportRefused(reason);
    }

    internal static bool SupportsServerCertificateForProfile(X509Certificate2 certificate,string serverName)
    {
        try
        {
            _=VerifyProfileServerRoot(certificate,serverName,suppliedRoot:null);
            _=SelectProfileRevocationUrl(certificate,proposed:null);
            return true;
        }
        catch(ProfileExportRefused) { return false; }
    }

    private static ProfileClientAuthority? ResolveClientAuthority(HubProfileIdentity identity, EngineProvisionApi.ClientProfileEndpoint endpoint,
        HubProfileRequest request, byte[] serverRoot, string serverRevocationUrl)
    {
        if (identity.ClientCertificateSha256.Length == 0) return null;
        if (endpoint.ClientCaDer is not { } clientCa) throw new ProfileExportRefused("profile_listener_unavailable");
        if (identity.ClientAuthoritySha256 is { } expected && Hash(clientCa) != expected)
            throw new ProfileExportRefused("profile_client_chain_unverified");
        bool distinct = !CryptographicOperations.FixedTimeEquals(serverRoot, clientCa);
        byte[]? clientDer = identity.ClientCertificateDer?.Select(value => checked((byte)value)).ToArray();
        if (clientDer is null && request.ClientCertificateDerBase64 is { Length: > 0 and <= 10924 } supplied)
            clientDer = Convert.FromBase64String(supplied);
        if (clientDer is null)
        {
            if (distinct) throw new ProfileExportRefused("profile_client_certificate_required");
            if (request.ClientRevocationListUrl is not null && request.ClientRevocationListUrl != serverRevocationUrl)
                throw new ProfileExportRefused("profile_client_revocation_url_unavailable");
            return null; // Historical accounts stored the pin only.
        }
        if (clientDer.Length is < 1 or > 8192 ||
            !string.Equals(Hash(clientDer), identity.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase))
            throw new ProfileExportRefused("profile_client_certificate_mismatch");
        using var client = X509CertificateLoader.LoadCertificate(clientDer);
        if (!CryptographicOperations.FixedTimeEquals(clientDer, client.RawData) || client.HasPrivateKey)
            throw new ProfileExportRefused("profile_client_certificate_mismatch");
        _ = VerifyDirectCertificateChain(client, clientCa, "1.3.6.1.5.5.7.3.2", "profile_client_chain_unverified");
        if (!distinct && request.ClientRevocationListUrl is not null && request.ClientRevocationListUrl != serverRevocationUrl)
            throw new ProfileExportRefused("profile_client_revocation_url_unavailable");
        string revocation = SelectProfileRevocationUrl(client,
            distinct ? request.ClientRevocationListUrl : serverRevocationUrl, "profile_client_revocation_url_unavailable");
        return distinct ? new(Hash(clientCa).ToUpperInvariant(), Convert.ToBase64String(clientCa), revocation) : null;
    }

    private static ActiveProfile BuildHubProfile(Policy policy, string organization, string hub, HubProfileIdentity identity,
        EngineProvisionApi.ClientProfileEndpoint endpoint, HubProfileRequest request)
    {
        if (!IPAddress.TryParse(request.ServerAddress, out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != request.ServerAddress || IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) ||
            address.GetAddressBytes()[0] >= 224 || request.ExternalPort == 0 || request.WssListenerPort == 0 ||
            !Text(request.ServerName, 253) || !Text(request.AdapterName, 127))
            throw new ProfileExportRefused("profile_endpoint_invalid");
        byte[]? suppliedRoot = null;
        if (request.RootCertificateDerBase64 is not null)
        {
            if (request.RootCertificateDerBase64.Length is < 1 or > 16384)
                throw new ProfileExportRefused("profile_server_chain_unverified");
            suppliedRoot = Convert.FromBase64String(request.RootCertificateDerBase64);
        }
        using var server = X509CertificateLoader.LoadCertificate(endpoint.ServerCertificateDer);
        byte[] root = VerifyProfileServerRoot(server, request.ServerName, suppliedRoot);
        string revocationUrl = SelectProfileRevocationUrl(server, request.RevocationListUrl);
        var clientAuthority = ResolveClientAuthority(identity, endpoint, request, root, revocationUrl);
        var network = ProfileNetwork(policy, hub, identity, request.Mode);
        string name = identity.Name.Length <= 100 ? identity.Name : identity.Name[..100];
        ushort targetPort = request.ExternalPort ?? request.WssListenerPort ?? endpoint.Port;
        var input = new ProfileInput(name, organization, hub, organization,
            Convert.ToHexString(identity.Mac.Select(value => checked((byte)value)).ToArray()), network.PeerMac,
            network.LocalIp, network.PeerIp, identity.Port, identity.Vlan, policy.Revision, request.AdapterName,
            "0.0.0.0", request.ServerAddress, targetPort, request.ServerName,
            null, null, null, true, identity.Authentication,
            RootCertificateDerBase64: Convert.ToBase64String(root),
            ServerCertificateDerBase64: Convert.ToBase64String(endpoint.ServerCertificateDer),
            ClientCertificateDerBase64: identity.ClientCertificateDer is null ? null :
                Convert.ToBase64String(identity.ClientCertificateDer.Select(value => checked((byte)value)).ToArray()),
            EmbedRoot: true, EthernetDhcp: network.EthernetDhcp);
        return BuildProfile(input).Profile with
        {
            ClientSha256 = identity.ClientCertificateSha256.ToUpperInvariant(),
            RevocationListUrl = revocationUrl,
            WssEndpoint = request.WssListenerPort is null ? null : new UriBuilder("wss", request.ServerName, targetPort, "/kermaria/data/v1").Uri,
            ClientCertificateAuthority = clientAuthority
        };
    }

    internal static void MapHubProfileExport(WebApplication app, ConfigurationStore product, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> runAuthority, PasswordNetworkGrantSigner? grantSigner = null)
    {
        app.MapGet("/api/v1/hubs/{organization}/{hub}/certificate-authority", (string organization, string hub, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Id(organization) || !Id(hub) ||
                !product.Read().Hubs.Any(item => item.OrganizationId == organization && item.Id == hub))
                return Results.NotFound();
            try
            {
                var authority = EngineProvisionApi.InstalledCatalogAuthority(root, organization);
                var endpoint = authority is null ? null : EngineProvisionApi.ReadClientProfileEndpoint(root, organization, authority,
                    "CommercialCertificate", hasClientCertificate: true);
                if (endpoint?.ClientCaDer is not { } der) return Results.Ok(new { configured = false, organizationId = organization, hubId = hub });
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(item => item.CertificateAuthority))
                    return Results.Ok(new { configured = false, organizationId = organization, hubId = hub });
                return Results.Ok(new { configured = true, organizationId = organization, hubId = hub,
                    authoritySha256 = Hash(der), subject = certificate.Subject });
            }
            catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or
                UnauthorizedAccessException or InvalidOperationException or ArgumentException)
            { return Results.Ok(new { configured = false, organizationId = organization, hubId = hub }); }
        });

        app.MapPost("/api/v1/hubs/{organization}/{hub}/users/{identity}/profile", async
            (string organization, string hub, string identity, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Id(organization) || !Id(hub) || (!Id(identity) && !LocalHubAccounts.ValidSubjectId(identity) && !ValidAdSid(identity)) ||
                !product.Read().Hubs.Any(item => item.OrganizationId == organization && item.Id == hub))
                return Results.NotFound();
            var request = await Read<HubProfileRequest>(context);
            if (request.Mode is not ("l2" or "l3")) return Results.BadRequest(new { error = "profile_mode_invalid" });
            if (request.DirectoryAccount && (!ValidAdSid(identity) || request.ClientCertificateDerBase64 is not null || request.ClientRevocationListUrl is not null))
                return Results.BadRequest(new { error = "profile_directory_request_invalid" });
            if ((request.DirectoryGroupSid is not null || request.ManagedAttachmentRevision is not null) &&
                (!request.DirectoryAccount || !ValidAdSid(request.DirectoryGroupSid) || !ValidManagedAttachmentRevision(request.ManagedAttachmentRevision)))
                return Results.BadRequest(new { error = "profile_directory_request_invalid" });
            return await EngineProvisionApi.WithEnginePolicyGate(async () =>
            {
                try
                {
                    var stop = context.RequestAborted;
                    var accounts = new LocalHubAccounts(root);
                    var accountView = accounts.Read(organization, hub);
                    using var gate = accounts.LockForRevision(organization, hub, accountView.Revision, product);
                    var attachment = request.DirectoryAccount ? SelectSavedDirectoryAttachment(ReadManagedAttachments(root, organization, hub),
                        identity, request.DirectoryGroupSid, request.ManagedAttachmentRevision) : null;
                    var observed = await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop) ??
                        throw new ProfileExportRefused("profile_engine_unavailable");
                    string authority = EngineProvisionApi.InstalledCatalogAuthority(root, organization) ??
                        throw new ProfileExportRefused("profile_engine_unavailable");
                    var files = await ResolveEnginePolicy(Path.Combine(root, "policy-authority"), organization, authority, runAuthority, stop);
                    byte[] document = PublicFile(files["document"], 1048576);
                    var policy = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException();
                    if (policy.OrganizationId != organization || policy.Revision.ToString(CultureInfo.InvariantCulture) != observed.PolicyRevision ||
                        Hash(document) != observed.PolicySha256 || policy.ExpiresAt <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                        throw new ProfileExportRefused("profile_access_not_applied");
                    HubProfileIdentity selected;
                    if (attachment is not null)
                    {
                        selected = SelectManagedDirectoryProfile(organization, hub, request.Mode, policy, attachment);
                        var access = await CommercialAdPolicyMembership.ResolveAsync(organization, identity, attachment.GroupSid, product, root, stop);
                        if (access != CommercialAdPolicyMembershipCore.Decision.Allowed)
                            throw new ProfileExportRefused(access == CommercialAdPolicyMembershipCore.Decision.Unavailable
                                ? "profile_directory_unavailable" : "profile_access_not_applied");
                    }
                    else selected = SelectProfileIdentity(root, organization, hub, identity, request.Mode, policy,
                        accountView, new HubIdentityDirectory(root).Read(), observed, request.ClientCertificateDerBase64);
                    var endpoint = EngineProvisionApi.ReadClientProfileEndpoint(root, organization, authority,
                        selected.Authentication, selected.ClientCertificateSha256.Length > 0) ??
                        throw new ProfileExportRefused("profile_listener_unavailable");
                    if (request.WssListenerPort is { } wssPort &&
                        !await EngineProvisionApi.ObserveProfileWssListener(root, organization, selected.Authentication, wssPort,
                            Hash(endpoint.ServerCertificateDer), stop))
                        throw new ProfileExportRefused("profile_wss_listener_unavailable");
                    var profile = BuildHubProfile(policy, organization, hub, selected, endpoint, request);
                    PasswordNetworkGrantSigner.Settings? signerSettings = null;
                    if (request.Mode == "l3" && selected.Authentication == "DirectoryPassword" &&
                        policy.Router?.SubjectNetworks?.Any(row => row.HubId == hub && row.PortId == selected.Port &&
                            row.SubjectSid == identity) == true)
                    {
                        if (grantSigner is null) throw new ProfileExportRefused("profile_password_grant_signer_unavailable");
                        try
                        {
                            signerSettings = grantSigner.Read(organization);
                            var anchor = grantSigner.ReadAnchor(signerSettings, DateTimeOffset.UtcNow, hub);
                            using var tls = X509CertificateLoader.LoadCertificate(endpoint.ServerCertificateDer);
                            if (Convert.ToBase64String(tls.PublicKey.ExportSubjectPublicKeyInfo()) == anchor.SubjectPublicKeyInfo)
                                throw new ProfileExportRefused("profile_password_grant_signer_matches_tls");
                            profile = profile with { PasswordNetworkGrantSigningSpki = anchor.SubjectPublicKeyInfo };
                        }
                        catch (Exception error) when (ProtectionStorageFailure(error) ||
                            error is CryptographicException or MachineAuthorizationDeniedException)
                        { throw new ProfileExportRefused("profile_password_grant_signer_unavailable"); }
                    }
                    var repeated = await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop);
                    if (repeated?.PolicySha256 != observed.PolicySha256 || repeated.PolicyRevision != observed.PolicyRevision)
                        throw new ProfileExportRefused("profile_access_not_applied");
                    if (signerSettings is not null && grantSigner!.Read(organization) != signerSettings)
                        throw new ProfileExportRefused("profile_password_grant_signer_changed");
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { profile } });
                    if (payload.Length > 65536) throw new InvalidDataException("Profile exceeds the client limit");
                    return Results.File(payload, "application/json", "kermaria-profile.json");
                }
                catch (ProfileExportRefused error) { return Results.Conflict(new { error = error.Message }); }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
                    CryptographicException or FormatException or InvalidOperationException or ArgumentException or OverflowException)
                { return Results.Conflict(new { error = "profile_configuration_unavailable" }); }
            }, context.RequestAborted);
        });
    }
}

public static partial class EngineProvisionApi
{
    internal sealed record ClientProfileEndpoint(ushort Port, byte[] ServerCertificateDer, byte[]? ClientCaDer);

    internal static async Task<bool> ObserveProfileWssListener(string root, string organization, string authentication,
        ushort wssPort, string expectedServerCertificateSha256, CancellationToken stop)
    {
        if (wssPort == 0) return false;
        using var engine = JsonDocument.Parse(Read(EngineConfig(root), 65536, true));
        var config = engine.RootElement;
        if (!Equal(config.GetProperty("server_certificate_sha256").GetString() ?? "", expectedServerCertificateSha256))
            return false;
        var mode = config.GetProperty("authentication").GetProperty("type").GetString();
        // Additional sockets inherit the primary verifier, including in mixed mode.
        if (authentication == "CommercialCertificate" ? mode != "certificate" :
            authentication != "DirectoryPassword" || !UsesDirectoryBroker(mode)) return false;
        var scope = ReadEngineObservationScope(config);
        if (scope.Organization != organization || !scope.WssPorts.Contains(wssPort)) return false;
        var observed = await CommercialSessionsApi.ReadBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile,
            scope.Listeners, scope.WssPorts, stop);
        if (observed?.Revision != scope.ListenerRevision) return false;
        // A restart or certificate activation can leave a valid listener layout
        // running with a different certificate from the one prepared for export.
        var loaded = await CommercialSessionsApi.ReadBoundServerCertificate(scope.Organization, scope.Port, scope.ReadTokenFile, stop);
        return loaded is not null && Equal(loaded, expectedServerCertificateSha256);
    }

    internal static ClientProfileEndpoint? ReadClientProfileEndpoint(string root, string organization, string authorityId,
        string authentication, bool hasClientCertificate)
    {
        try
        {
            var owner = Owner(root);
            byte[] config = Read(EngineConfig(root), 65536, true);
            if (!Equal(Hash(config), owner.EngineConfigSha256)) return null;
            using var parsed = JsonDocument.Parse(config);
            var engine = parsed.RootElement;
            ConfigurationStore.Unique(engine);
            if (engine.GetProperty("policy_organization").GetString() != organization ||
                CatalogAuthorityForHistory(root, engine.GetProperty("production_authority").GetProperty("history").GetString()) != authorityId)
                return null;
            string? kind = engine.GetProperty("authentication").GetProperty("type").GetString();
            bool certificateOnly = authentication == "CommercialCertificate";
            if (certificateOnly ? kind is not ("certificate" or "mixed") : !UsesDirectoryBroker(kind)) return null;
            bool hasClientPki = engine.TryGetProperty("client_pki", out var clientPki) && clientPki.ValueKind == JsonValueKind.Object;
            bool optional = engine.TryGetProperty("optional_directory_client_certificate", out var flag) && flag.GetBoolean();
            if (hasClientCertificate && (!hasClientPki || !certificateOnly && kind == "mixed" && !optional) ||
                !hasClientCertificate && kind == "directory_broker" && hasClientPki && !optional)
                return null;
            ushort port = engine.GetProperty(certificateOnly && kind == "mixed" ? "certificate_port" : "port").GetUInt16();
            if (port == 0) return null;
            byte[] certificate = Read(engine.GetProperty("server_certificate_der").GetString()!, 65536, false);
            if (!Equal(Hash(certificate), engine.GetProperty("server_certificate_sha256").GetString() ?? "")) return null;
            byte[]? clientCa = hasClientCertificate ? Read(clientPki.GetProperty("ca_der").GetString()!, 65536, false) : null;
            return new(port, certificate, clientCa);
        }
        catch (Exception error) when (Known(error) || error is FormatException) { return null; }
    }
}
