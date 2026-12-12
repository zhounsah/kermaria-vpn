using Kermaria.NetworkAccess;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal static class ProtocolAvailability
{
    internal static VpnProtocolAvailability[] Read(IEnumerable<ClientConnectionProfile> profiles, VpnSessionSnapshot? session)
    {
        var configured = profiles.ToArray();
        var openVpn = OpenVpnCommunityInventory.Read();
        var now = DateTimeOffset.UtcNow;
        string openVpnInstallation = openVpn switch
        {
            OpenVpnCommunityInventory.ImageObserved => "payload_present",
            OpenVpnCommunityInventory.NotRegistered => "registration_absent",
            _ => VpnSessionContract.Unknown
        };
        bool openVpnConfigured = configured.Any(c => c.Protocol == "openvpn");
        bool openVpnActive = session is { State: "Connected", RequestedProtocol: "openvpn", Observation: { } live } &&
            live.Protocol == "openvpn" && now - session.UpdatedAt < TimeSpan.FromSeconds(3) &&
            live.AuthorizationExpiresAt > now;
        return VpnProtocols.Catalog().Where(p => p.Id != VpnProtocols.OpenVpn).Select(p =>
        {
            // Presence is deliberately weaker than a verified DLL load or dial.
            bool payload = p.Id switch
            {
                VpnProtocols.WireGuard => File.Exists(Path.Combine(AppContext.BaseDirectory, "wireguard.dll")),
                VpnProtocols.Ikev2 or VpnProtocols.L2tpIpsec => File.Exists(Path.Combine(Environment.SystemDirectory, "rasapi32.dll")),
                _ => File.Exists(Path.Combine(AppContext.BaseDirectory, "wintun.dll"))
            };
            bool active = session is { State: "Connected", Observation: { } observed } && observed.Protocol == p.Id &&
                session.RequestedProtocol == p.Id && now - session.UpdatedAt < TimeSpan.FromSeconds(3) &&
                (observed.AuthorizationExpiresAt is null || observed.AuthorizationExpiresAt > now);
            return new VpnProtocolAvailability(p.Id,p.State,payload ? "payload_present" : "payload_absent",
                configured.Any(c => c.Protocol == p.Id) ? "configured" : "unconfigured",
                active ? "authorized_session" : VpnSessionContract.Unknown,
                active ? "observed_session" : VpnSessionContract.Unknown,now,
                active ? "session_evidence" : "connect_requires_fresh_authorization");
        }).Concat(new[]
        {
            new VpnProtocolAvailability("sstp","activation_disabled",VpnSessionContract.Unknown,"unconfigured",VpnSessionContract.Unknown,VpnSessionContract.Unknown,now,"provider_not_integrated"),
            new VpnProtocolAvailability("openvpn",
                openVpnConfigured ? "candidate" : "unavailable",
                openVpnInstallation,
                openVpnConfigured ? "configured" : "unconfigured",
                openVpnActive ? "authorized_session" : VpnSessionContract.Unknown,
                openVpnActive ? "observed_session" : VpnSessionContract.Unknown,
                now, openVpn)
        }).ToArray();
    }
}
