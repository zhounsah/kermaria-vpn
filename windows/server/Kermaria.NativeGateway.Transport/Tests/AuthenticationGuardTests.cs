using Kermaria.NativeGateway.Transport;
using Kermaria.Rras;
using Windows.Win32;

internal static class AuthenticationGuardTests
{
    internal static int Run()
    {
        int n = 0;
        void Check(bool ok, string name) { if (!ok) throw new Exception(name); n++; }
        var ike = new RrasConnectionEvidence(Guid.NewGuid(), new("machine$", "LAB"), "10.254.84.2", "10.254.84.1", 2, 0x10, 0, 42, "fixture")
        { AuthenticationProtocol = PInvoke.MPRAPI_IKEV2_AUTH_USING_CERT, EncryptionMethod = 5 };
        Check(RrasNativeAuthentication.Ikev2CertificateAes256(ike), "certificate plus AES256");
        foreach (uint cipher in new uint[] { 0, 1, 2, 3, 4, 6, uint.MaxValue })
            Check(!RrasNativeAuthentication.Ikev2CertificateAes256(ike with { EncryptionMethod = cipher }), "deny non-AES256 " + cipher);
        Check(!RrasNativeAuthentication.Ikev2CertificateAes256(ike with { AuthenticationProtocol = 0 }), "deny missing IKE auth");
        Check(!RrasNativeAuthentication.Ikev2CertificateAes256(ike with { AuthenticationProtocol = 2 }), "deny EAP in machine certificate path");
        Check(!RrasNativeAuthentication.Ikev2CertificateAes256(ike with { Flags = 0x80000010 }), "deny unknown IKE flags");
        var ppp = ike with { ProjectionType = 1, Flags = 1, PppLocalAuthenticationProtocol = 0xC223, PppLocalAuthenticationData = 0x81,
            PppRemoteAuthenticationProtocol = 0, PppRemoteAuthenticationData = 0, PppLcpError = 0 };
        Check(RrasNativeAuthentication.PppMsChapV2(ppp), "local MSCHAPv2");
        Check(RrasNativeAuthentication.PppMsChapV2(ppp with { PppLocalAuthenticationProtocol = 0, PppLocalAuthenticationData = 0,
            PppRemoteAuthenticationProtocol = 0xC223, PppRemoteAuthenticationData = 0x81 }), "server MSCHAPv2");
        Check(RrasNativeAuthentication.PppMsChapV2(ppp with { PppRemoteAuthenticationProtocol = 0xC223, PppRemoteAuthenticationData = 0x81 }), "both MSCHAPv2");
        foreach (uint data in new uint[] { 0, 5, 0x80, 0x82, uint.MaxValue })
            Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppLocalAuthenticationData = data }), "deny CHAP weak/unknown variant " + data);
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppLocalAuthenticationProtocol = 0xC023 }), "deny PAP");
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppRemoteAuthenticationProtocol = 0xC023 }), "deny weak other direction");
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppRemoteAuthenticationProtocol = null }), "deny absent native field");
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppLcpError = null }), "deny absent LCP field");
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppLcpError = 123 }), "deny failed LCP");
        Check(!RrasNativeAuthentication.PppMsChapV2(ppp with { PppLocalAuthenticationProtocol = 0, PppLocalAuthenticationData = 0 }), "deny unobserved authentication");
        return n;
    }
}
