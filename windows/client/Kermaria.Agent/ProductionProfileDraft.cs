using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Kermaria.Agent;

// A planning DTO, never a policy, signed grant, admission decision or native proof.
internal sealed record ProductionTlsEndpoint(string? Address, int? Port, string? ServerCertificateSha256 = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string[]? AdditionalServerCertificateSha256 = null);
internal sealed record ProductionRoute(string? Prefix, string? NextHop);
internal sealed record ProductionAcl(string? Action, string? Prefix, string? Protocol, int? Port);
// Proposed values and their sources are descriptive only, never a network grant.
internal sealed record ProductionNetworkProposal
{
    public ProductionRoute[]? Routes { get; init; }
    public string? RoutesProvenance { get; init; }
    public string[]? DnsServers { get; init; }
    public string? DnsProvenance { get; init; }
    public ProductionAcl[]? Acl { get; init; }
    public string? AclProvenance { get; init; }
}
internal sealed record ProductionAuthorizations(string? OwnerApprovalReference, string? PolicyReference,
    string? AdmissionReference, string? NetworkGrantReference, string? AuthorityPublicKeyReference);
internal sealed record ProductionProfileDraft
{
    public string? Id { get; init; }
    public string? DisplayName { get; init; }
    public ProductionTlsEndpoint[]? TlsEndpoints { get; init; }
    public string? ServerName { get; init; }
    public string? ReportedServerCommonName { get; init; }
    public string[]? ConfirmedServerSanDnsNames { get; init; }
    public string[]? ReportedServerSanIpAddresses { get; init; }
    public string? Organization { get; init; }
    public string? Hub { get; init; }
    public string? LocalIp { get; init; }
    public string? PeerIp { get; init; }
    public string? TransportLocalIp { get; init; }
    public string? LocalMac { get; init; }
    public string? PeerMac { get; init; }
    public uint? Port { get; init; }
    public ushort? Vlan { get; init; }
    public ulong? Revision { get; init; }
    public string? AdapterName { get; init; }
    public string? RootSha256 { get; init; }
    public string? ServerCertificateSha256 { get; init; }
    public string? ClientSha256 { get; init; }
    public ProductionNetworkProposal? NetworkProposal { get; init; }
    public string? NetworkAccessEndpoint { get; init; }
    public string? RuntimeTrustScope { get; init; }
    public bool? NetworkAccessRequired { get; init; }
    public ProductionAuthorizations? Authorizations { get; init; }
    public string? Source { get; init; }
    public string? SourceReportedAt { get; init; }
    public string? EndpointPortProvenance { get; init; }
    public string? ChainRevocationModeReported { get; init; }
    public bool IsPolicy => false;
    public bool Admission => false;
    public bool NativeValidated => false;
    public string? ProfileHash => TryConvert(out _, out var hash, out _) ? hash : null;
    public string[] MissingOrInvalid => TryConvert(out _, out _, out var issues) ? [] : issues;

    // Imports only facts actually present. A CN is not an enumerated SAN; a leaf
    // fingerprint is not the root, and a certificate SAN is not a listener.
    internal static ProductionProfileDraft ImportPublicFacts(string json, string provenance)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.GetProperty("schema").GetString() != "kermaria-public-machine-observations-v1")
            throw new InvalidDataException("Schéma de faits inconnu");
        var machines = root.GetProperty("machines");
        var server = machines.GetProperty("server").GetProperty("certificate");
        var client = machines.GetProperty("client").GetProperty("certificate");
        var ips = server.GetProperty("san").GetProperty("ipAddressesReported");
        if (ips.GetArrayLength() != 1) throw new InvalidDataException("Adresse serveur ambiguë");
        return new ProductionProfileDraft {
            ReportedServerSanIpAddresses = [ips[0].GetString() ?? throw new InvalidDataException("Adresse SAN absente")],
            NetworkProposal = new ProductionNetworkProposal(),
            ReportedServerCommonName = server.GetProperty("subjectCommonName").GetString(),
            ServerCertificateSha256 = server.GetProperty("derSha256").GetString(),
            ClientSha256 = client.GetProperty("derSha256").GetString(),
            ChainRevocationModeReported = server.GetProperty("chainRevocationMode").GetString(),
            Source = provenance, SourceReportedAt = root.GetProperty("reportedAt").GetString(),
            EndpointPortProvenance = null
        };
    }

    internal bool TryConvert(out L3ActiveProfile? profile, out string? hash, out string[] problems)
    {
        profile = null; hash = null;
        var errors = new List<string>();
        void Need(bool valid, string field) { if (!valid) errors.Add(field); }
        static bool Text(string? s, int max = 127) => !string.IsNullOrWhiteSpace(s) && s == s.Trim() && s.Length <= max && !s.Any(char.IsControl);
        static bool IdValid(string? s) => L3ActiveProfiles.ValidId(s);
        static bool HashValid(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);
        static bool Ip(string? s) => s is not null && IPAddress.TryParse(s, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == s && ip.GetAddressBytes() is var b && b[0] is > 0 and < 224 && b[0] != 127 && !(b[0] == 169 && b[1] == 254) && !(b[0] == 198 && b[1] is 18 or 19);
        static bool Mac(string? s) => s is { Length: 12 } && s.All(Uri.IsHexDigit) && (Convert.FromHexString(s)[0] & 1) == 0 && s != "000000000000";
        static bool Prefix(string? s) => s is not null && System.Net.IPNetwork.TryParse(s, out var n) && n.BaseAddress.AddressFamily == AddressFamily.InterNetwork && n.ToString() == s;
        Need(IdValid(Id), "Id"); Need(Text(DisplayName, 100), "DisplayName");
        Need(IdValid(Organization), "Organization"); Need(IdValid(Hub), "Hub");
        Need(Text(AdapterName), "AdapterName");
        Need(Ip(LocalIp) && Ip(PeerIp), "VpnAddresses");
        if (Ip(LocalIp) && Ip(PeerIp)) { try { WintunIpConfigActive.ValidatePair(IPAddress.Parse(LocalIp!), IPAddress.Parse(PeerIp!)); } catch (InvalidDataException) { errors.Add("VpnPair"); } }
        Need(Ip(TransportLocalIp), "TransportLocalIp");
        Need(Mac(LocalMac) && Mac(PeerMac) && !string.Equals(LocalMac, PeerMac, StringComparison.OrdinalIgnoreCase), "Mac");
        Need(Port is > 0, "Port"); Need(Vlan is >= 1 and <= 4094, "Vlan"); Need(Revision is > 0, "Revision");
        Need(HashValid(RootSha256), "RootSha256"); Need(HashValid(ClientSha256), "ClientSha256");
        Need(HashValid(ServerCertificateSha256), "ServerCertificateSha256");
        Need(!string.Equals(RootSha256, ClientSha256, StringComparison.OrdinalIgnoreCase) && !string.Equals(RootSha256, ServerCertificateSha256, StringComparison.OrdinalIgnoreCase) && !string.Equals(ClientSha256, ServerCertificateSha256, StringComparison.OrdinalIgnoreCase), "CertificateIdentities");
        Need(Text(ServerName, 253) && Uri.CheckHostName(ServerName) == UriHostNameType.Dns && ConfirmedServerSanDnsNames is not null && ConfirmedServerSanDnsNames.Contains(ServerName!, StringComparer.OrdinalIgnoreCase), "ConfirmedServerSanDnsName");
        Need(TlsEndpoints is { Length: > 0 and <= 8 } &&
            TlsEndpoints.All(e => e is not null && Ip(e.Address) && e.Port is >= 1 and <= 65535 &&
                (e.ServerCertificateSha256 is null || HashValid(e.ServerCertificateSha256)) &&
                ActiveTlsSelection.ValidAdditionalPins(e.AdditionalServerCertificateSha256,
                    e.ServerCertificateSha256 ?? ServerCertificateSha256, RootSha256, ClientSha256)) &&
            TlsEndpoints[0].ServerCertificateSha256 is null &&
            TlsEndpoints.Select(e => (e.Address, e.Port)).Distinct().Count() == TlsEndpoints.Length, "TlsEndpoints");
        if (TransportLocalIp is not null && TlsEndpoints is not null && TlsEndpoints.Any(e => e is not null && e.Address == TransportLocalIp)) errors.Add("TransportAddresses");
        var routes = NetworkProposal?.Routes;
        var dns = NetworkProposal?.DnsServers;
        var acl = NetworkProposal?.Acl;
        Need(routes is not null && routes.All(r => r is not null && Prefix(r.Prefix) && Ip(r.NextHop) && r.NextHop == PeerIp) && routes.Select(r => r.Prefix).Distinct(StringComparer.Ordinal).Count() == routes.Length, "Routes");
        Need(dns is not null && dns.Length <= 8 && dns.All(Ip) && dns.Distinct(StringComparer.Ordinal).Count() == dns.Length, "DnsServers");
        Need(acl is not null && acl.All(a => a is not null && a.Action is "allow" or "deny" && Prefix(a.Prefix) && a.Protocol is "tcp" or "udp" or "icmp" && (a.Protocol == "icmp" ? a.Port is null : a.Port is >= 1 and <= 65535)), "Acl");
        Need(NetworkProposal is { } proposal && Text(proposal.RoutesProvenance, 512) && Text(proposal.DnsProvenance, 512) && Text(proposal.AclProvenance, 512), "NetworkProposalProvenance");
        Need(Authorizations is { } a && Text(a.OwnerApprovalReference, 512) && Text(a.PolicyReference, 512) && Text(a.AdmissionReference, 512) && Text(a.NetworkGrantReference, 512) && Text(a.AuthorityPublicKeyReference, 512), "AuthorizationReferences");
        Need(NetworkAccessRequired is not null, "NetworkAccessRequired");
        // The administrator selects a scope; matching trust is still required at runtime.
        Need(CandidateVpnRevocation.ValidScope(RuntimeTrustScope), "RuntimeTrustScope");
        // L3ActiveProfile has no fields for routes or ACLs. Refuse lossy conversion;
        // they require separate, verified signed network rights at runtime.
        if (NetworkAccessRequired == true || routes is { Length: > 0 } || acl is { Length: > 0 } || dns is { Length: > 0 } || NetworkAccessEndpoint is not null)
            errors.Add("NetworkRightsNotRepresentableWithoutVerifiedRuntimeGrant");
        if (errors.Count != 0) { problems = [.. errors]; return false; }
        var endpoints = TlsEndpoints!.Select(e => new ActiveTlsEndpoint(e.Address!, checked((ushort)e.Port!.Value),
            e.ServerCertificateSha256, e.AdditionalServerCertificateSha256)).ToArray();
        profile = new L3ActiveProfile(Id!, DisplayName!, LocalMac!, PeerMac!, LocalIp!, PeerIp!, Port!.Value, Vlan!.Value, Revision!.Value,
            AdapterName!, TransportLocalIp!, endpoints[0].Address, endpoints[0].Port, ServerName!, Organization!, Hub!, RootSha256!, ClientSha256!,
            DeploymentScope: RuntimeTrustScope, DnsServers: [], TlsEndpoints: endpoints, TlsServerCertificateSha256: ServerCertificateSha256);
        hash = InstalledPolicy.Hash(profile); // hash of the exact converted profile, not of this DTO or an approval
        problems = []; return true;
    }
}
