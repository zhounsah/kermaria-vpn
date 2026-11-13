using Windows.Win32;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace Kermaria.NativeGateway.Transport;

internal static class RrasNativeAuthentication
{
    internal static bool Ikev2CertificateAes256(RrasConnectionEvidence row) => row.ProjectionType == 2 &&
        (row.Flags & ~0x3bu) == 0 && (row.Flags & 0x11) == 0x10 &&
        row.AuthenticationProtocol == PInvoke.MPRAPI_IKEV2_AUTH_USING_CERT &&
        row.EncryptionMethod == (uint)IPSEC_CIPHER_TYPE.IPSEC_CIPHER_TYPE_AES_256;

    internal static bool PppMsChapV2(RrasConnectionEvidence row)
    {
        if (row.ProjectionType != 1 || (row.Flags & ~0x3bu) != 0 || (row.Flags & 0x11) != 1 || row.PppLcpError != 0 ||
            row.PppLocalAuthenticationProtocol is null || row.PppLocalAuthenticationData is null ||
            row.PppRemoteAuthenticationProtocol is null || row.PppRemoteAuthenticationData is null) return false;
        // Same rule as the client: MS-CHAPv2 in one or both directions, other direction explicitly absent.
        bool local = row.PppLocalAuthenticationProtocol == 0xC223 && row.PppLocalAuthenticationData == 0x81;
        bool remote = row.PppRemoteAuthenticationProtocol == 0xC223 && row.PppRemoteAuthenticationData == 0x81;
        return (local || remote) && (local || row.PppLocalAuthenticationProtocol == 0 && row.PppLocalAuthenticationData == 0) &&
            (remote || row.PppRemoteAuthenticationProtocol == 0 && row.PppRemoteAuthenticationData == 0);
    }
}
