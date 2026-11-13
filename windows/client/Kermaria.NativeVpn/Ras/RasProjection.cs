using System.Net;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeVpn.Ras;

// Une projection décrit la négociation RAS uniquement. Elle ne prouve ni la
// correspondance d'interface, ni une SA IPsec L2TP, ni la propriété du handle.
internal readonly record struct RasProjection(RasVpnProtocol Protocol, IPAddress LocalAddress);

internal static class RasProjectionReader
{
    internal static bool HasExpectedAuthentication(RAS_PROJECTION_INFO raw, RasVpnProtocol protocol)
    {
        if (protocol == RasVpnProtocol.Ikev2 && raw.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2)
        {
            var ike = raw.Anonymous.ikev2;
            // RASIKEv2_AUTH_MACHINECERTIFICATES et IPSEC_CIPHER_TYPE_AES_256.
            return ike.dwAuthenticationProtocol == 1 && ike.dwEncryptionMethod == 5;
        }
        if (protocol == RasVpnProtocol.L2tp && raw.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP)
        {
            var ppp = raw.Anonymous.ppp;
            return HasExpectedPppAuthentication((uint)ppp.dwAuthenticationProtocol, (uint)ppp.dwAuthenticationData,
                (uint)ppp.dwServerAuthenticationProtocol, (uint)ppp.dwServerAuthenticationData);
        }
        return false;
    }

    internal static bool HasExpectedPppAuthentication(uint localProtocol, uint localData, uint serverProtocol, uint serverData)
    {
        // Server 2025 reports the mutual MS-CHAPv2 exchange in the server-side
        // fields for L2TP. Require an observed MS-CHAPv2 direction and reject
        // any additional/weak/unknown authentication in either direction.
        bool local = localProtocol == 0xC223 && localData == 0x81;
        bool server = serverProtocol == 0xC223 && serverData == 0x81;
        return (local || server) && (local || localProtocol == 0 && localData == 0) &&
            (server || serverProtocol == 0 && serverData == 0);
    }

    internal static unsafe bool TryDecode(RAS_PROJECTION_INFO raw, uint bytes, RasVpnProtocol expected,
        out RasProjection projection)
    {
        projection = default;
        if (bytes != sizeof(RAS_PROJECTION_INFO) || raw.version != RASAPIVERSION.RASAPIVERSION_601)
            return false;
        uint error;
        byte a, b, c, d;
        if (expected == RasVpnProtocol.Ikev2 && raw.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2)
        {
            var ike = raw.Anonymous.ikev2;
            error = ike.dwIPv4NegotiationError;
            var ip = ike.ipv4Address.S_un.S_un_b;
            (a, b, c, d) = (ip.s_b1, ip.s_b2, ip.s_b3, ip.s_b4);
        }
        else if (expected == RasVpnProtocol.L2tp && raw.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP)
        {
            var ppp = raw.Anonymous.ppp;
            if (ppp.fBundled || ppp.fMultilink) return false;
            error = ppp.dwIPv4NegotiationError;
            var ip = ppp.ipv4Address.S_un.S_un_b;
            (a, b, c, d) = (ip.s_b1, ip.s_b2, ip.s_b3, ip.s_b4);
        }
        else return false;
        if (error != 0 || a is 0 or 127 or >= 224 || (a == 169 && b == 254)) return false;
        projection = new RasProjection(expected, new IPAddress(new byte[] { a, b, c, d }));
        return true;
    }
}
