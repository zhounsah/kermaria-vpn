using System.Reflection;
using Kermaria.NativeVpn.Ras;
using Windows.Win32.NetworkManagement.Rras;
using Windows.Win32;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using System.Security;

var errors = new List<string>();
if (typeof(RASDIALFUNC2).GetMethod("Invoke")!.ReturnType != typeof(uint))
    throw new Exception("ABI RASDIALFUNC2 DWORD incorrecte");
var validator = new RasProfileValidator();
int count = 0;
void Check(string description, Func<bool> check)
{
    count++;
    try { if (!check()) errors.Add(description); }
    catch (Exception ex) { errors.Add($"{description}: {ex.GetType().Name}"); }
}
Check("handle établi perdu : connectivité",()=>WindowsRasEngine.IsConnectivityLoss(new(6,0,0,null,null)));
Check("publication établie perdue : connectivité",()=>WindowsRasEngine.IsConnectivityLoss(new(1168,0,0,null,null)));
Check("déconnexion établie : connectivité",()=>WindowsRasEngine.IsConnectivityLoss(new(0,0x2001,0,null,null)));
Check("erreur d'identité jamais transposée en connectivité",()=>!WindowsRasEngine.IsConnectivityLoss(new(0,0x2001,691,null,null)));
RasConfiguration Profile(string path = @"C:\lab\client.pbk", string name = "client-lab",
    string server = "vpn.lab.example", string hash = "", Guid? id = null, RasVpnProtocol protocol = RasVpnProtocol.Ikev2, RasAuthentication? authentication = null) => new()
{
    PhonebookPath = path, EntryName = name, EntryId = id ?? Guid.Parse("412c936f-8c0e-4d67-9885-8fac8d12ae30"), CampaignId = Guid.NewGuid(),
    Protocol = protocol, ServerName = server, PhonebookSha256 = hash.Length == 0 ? new string('a', 64) : hash,
    TrustedSids = ["S-1-5-18"],
    Authentication = authentication ?? (protocol == RasVpnProtocol.L2tp ? RasAuthentication.LabMschapV2 : RasAuthentication.MachineCertificate),
    UserName = protocol == RasVpnProtocol.L2tp ? "lab-user" : null,
    Password = protocol == RasVpnProtocol.L2tp ? FakePassword() : null,
    ExpectedPeerCertificateThumbprint = protocol == RasVpnProtocol.L2tp ? new string('A', 40) : null
};
SecureString FakePassword() { var secret = new SecureString(); secret.AppendChar('x'); secret.MakeReadOnly(); return secret; }
// Les contrôles ci-dessous n'ouvrent aucun fichier et ne contactent pas RAS.
var validRequest = typeof(RasProfileValidator).GetMethod("ValidRequest", BindingFlags.Static | BindingFlags.NonPublic)!;
bool Valid(RasConfiguration? c) => (bool)validRequest.Invoke(null, [c])!;
Check("configuration IKEv2", () => Valid(Profile()));
Check("configuration L2TP", () => Valid(Profile(protocol: RasVpnProtocol.L2tp)));
Check("authentification broker distincte", () => (int)RasAuthentication.BrokeredMschapV2 == 2 && RasAuthentication.BrokeredMschapV2 != RasAuthentication.LabMschapV2);
Check("configuration L2TP broker", () => Valid(Profile(protocol: RasVpnProtocol.L2tp, authentication: RasAuthentication.BrokeredMschapV2)));
Check("authentification broker refusée IKE", () => !Valid(Profile(authentication: RasAuthentication.BrokeredMschapV2)));
Check("configuration absente", () => !Valid(null));
Check("protocole invalide", () => !Valid(Profile(protocol: (RasVpnProtocol)42)));
Check("GUID vide", () => !Valid(Profile(id: Guid.Empty)));
Check("SHA-256 invalide", () => !Valid(Profile(hash: "invalid")));
Check("serveur avec port", () => !Valid(Profile(server: "vpn.lab.example:443")));
Check("serveur URL", () => !Valid(Profile(server: "https://vpn.lab.example")));
Check("serveur avec label invalide", () => !Valid(Profile(server: "-vpn.lab.example")));
Check("chemin UNC", () => !Valid(Profile(path: @"\\server\share\client.pbk")));
Check("flux alternatif", () => !Valid(Profile(path: @"C:\lab\client.pbk:other")));
Check("traversée de répertoire", () => !Valid(Profile(path: @"C:\lab\..\client.pbk")));
Check("nom multiligne", () => !Valid(Profile(name: "vpn\nscript")));
Check("annulation avant accès", () => { using var c = new CancellationTokenSource(); c.Cancel(); return validator.Validate(Profile(), c.Token).Code == RasValidationCode.Cancelled; });
unsafe uint ProjectionSize() => (uint)sizeof(RAS_PROJECTION_INFO);
RAS_PROJECTION_INFO Ike()
{
    var p = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601, type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2 };
    p.Anonymous.ikev2.ipv4Address.S_un.S_un_b.s_b1 = 10;
    p.Anonymous.ikev2.ipv4Address.S_un.S_un_b.s_b4 = 42;
    return p;
}
RAS_PROJECTION_INFO Ppp()
{
    var p = new RAS_PROJECTION_INFO { version = RASAPIVERSION.RASAPIVERSION_601, type = RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_PPP };
    p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b1 = 10;
    p.Anonymous.ppp.ipv4Address.S_un.S_un_b.s_b4 = 43;
    return p;
}
Check("projection IKEv2", () => RasProjectionReader.TryDecode(Ike(), ProjectionSize(), RasVpnProtocol.Ikev2, out var p) && p.LocalAddress.ToString() == "10.0.0.42");
Check("projection PPP", () => RasProjectionReader.TryDecode(Ppp(), ProjectionSize(), RasVpnProtocol.L2tp, out var p) && p.LocalAddress.ToString() == "10.0.0.43");
Check("projection incohérente", () => !RasProjectionReader.TryDecode(Ppp(), ProjectionSize(), RasVpnProtocol.Ikev2, out _));
Check("projection tronquée", () => !RasProjectionReader.TryDecode(Ike(), ProjectionSize() - 1, RasVpnProtocol.Ikev2, out _));
Check("erreur de négociation", () => { var p = Ike(); p.Anonymous.ikev2.dwIPv4NegotiationError = 1; return !RasProjectionReader.TryDecode(p, ProjectionSize(), RasVpnProtocol.Ikev2, out _); });
Check("adresse nulle", () => { var p = Ike(); p.Anonymous.ikev2.ipv4Address.S_un.S_un_b.s_b1 = 0; return !RasProjectionReader.TryDecode(p, ProjectionSize(), RasVpnProtocol.Ikev2, out _); });
Check("multilink refusé", () => { var p = Ppp(); p.Anonymous.ppp.fMultilink = true; return !RasProjectionReader.TryDecode(p, ProjectionSize(), RasVpnProtocol.L2tp, out _); });
var matches = typeof(RasProfileValidator).GetMethod("Matches", BindingFlags.Static | BindingFlags.NonPublic)!;
bool Match(RASENTRYW e, RasConfiguration c) => (bool)matches.Invoke(null, [e, c])!;
RASENTRYW Entry(RasConfiguration c)
{
    var e = new RASENTRYW { guidId = c.EntryId, dwType = PInvoke.RASET_Vpn, dwVpnStrategy = PInvoke.VS_Ikev2Only };
    PInvoke.RASDT_Vpn.AsSpan().CopyTo(e.szDeviceType.AsSpan());
    c.ServerName.AsSpan().CopyTo(e.szLocalPhoneNumber.AsSpan());
    return e;
}
Check("entrée IKEv2 synthétique", () => Match(Entry(Profile()), Profile()));
Check("stratégie automatique interdite", () => { var e = Entry(Profile()); e.dwVpnStrategy = 0; return !Match(e, Profile()); });
Check("route par défaut interdite", () => { var e = Entry(Profile()); e.dwfOptions |= PInvoke.RASEO_RemoteDefaultGateway; return !Match(e, Profile()); });
Check("authentification PAP interdite", () => { var e = Entry(Profile()); e.dwfOptions |= PInvoke.RASEO_RequirePAP; return !Match(e, Profile()); });
Check("clé prépartagée interdite", () => { var e = Entry(Profile()); e.dwfOptions2 |= PInvoke.RASEO2_UsePreSharedKey; return !Match(e, Profile()); });
Check("endpoint différent", () => !Match(Entry(Profile(server: "other.lab.example")), Profile()));
Check("entrée L2TP MSCHAPv2 synthétique", () => { var c = Profile(protocol: RasVpnProtocol.L2tp); var e = Entry(c); e.dwVpnStrategy = PInvoke.VS_L2tpOnly; e.dwfOptions |= PInvoke.RASEO_RequireMsCHAP2; return Match(e, c); });
Check("entrée L2TP sans MSCHAPv2 refusée", () => { var c = Profile(protocol: RasVpnProtocol.L2tp); var e = Entry(c); e.dwVpnStrategy = PInvoke.VS_L2tpOnly; return !Match(e, c); });
Check("projection L2TP MSCHAPv2", () => { var p = Ppp(); p.Anonymous.ppp.dwAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_CHAP; p.Anonymous.ppp.dwAuthenticationData = RASPPP_PROJECTION_INFO_SERVER_AUTH_DATA.RASLCPAD_CHAP_MSV2; return RasProjectionReader.HasExpectedAuthentication(p, RasVpnProtocol.L2tp); });
Check("projection L2TP PAP refusée", () => { var p = Ppp(); p.Anonymous.ppp.dwAuthenticationProtocol = RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_PAP; return !RasProjectionReader.HasExpectedAuthentication(p, RasVpnProtocol.L2tp); });
Check("DisableIPSec activé refusé", () => { using var s = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("[vpn]\nDisableIPSec=1\n")); try { RasProfileLease.VerifyNoDisableIpsec(s); return false; } catch (InvalidDataException) { return true; } });
Check("DisableIPSec zéro accepté", () => { using var s = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("[vpn]\nDisableIPSec=0\n")); RasProfileLease.VerifyNoDisableIpsec(s); return true; });
Check("IKE certificat attendu", () => { var p = Ike(); p.Anonymous.ikev2.dwAuthenticationProtocol = 1; p.Anonymous.ikev2.dwEncryptionMethod = 5; return RasProjectionReader.HasExpectedAuthentication(p, RasVpnProtocol.Ikev2); });
Check("IKE clé prépartagée refusée", () => { var p = Ike(); p.Anonymous.ikev2.dwAuthenticationProtocol = 3; p.Anonymous.ikev2.dwEncryptionMethod = 5; return !RasProjectionReader.HasExpectedAuthentication(p, RasVpnProtocol.Ikev2); });
Check("IKE chiffrement faible refusé", () => { var p = Ike(); p.Anonymous.ikev2.dwAuthenticationProtocol = 1; p.Anonymous.ikev2.dwEncryptionMethod = 2; return !RasProjectionReader.HasExpectedAuthentication(p, RasVpnProtocol.Ikev2); });
Check("authentification IKE par certificat", () => RasWindowsEvidence.CertificateMethod(IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_CERTIFICATE));
Check("authentification IKE par PSK refusée", () => !RasWindowsEvidence.CertificateMethod(IKEEXT_AUTHENTICATION_METHOD_TYPE.IKEEXT_PRESHARED_KEY));
Check("empreinte pair WFP conforme", () => RasWindowsEvidence.CertificateHashMatches(new byte[20], new byte[20]));
Check("empreinte pair WFP distincte", () => !RasWindowsEvidence.CertificateHashMatches(new byte[20], Enumerable.Repeat((byte)1, 20).ToArray()));
Check("empreinte pair WFP tronquée", () => !RasWindowsEvidence.CertificateHashMatches(new byte[19], new byte[19]));
Check("SA AES CBC sans intégrité refusée", () => !RasWindowsEvidence.StrongTransform(65001, 0));
Check("SA AES256 CBC et SHA256", () => RasWindowsEvidence.StrongTransform(65003, 65001));
Check("SA AES128 refusée", () => !RasWindowsEvidence.StrongTransform(65001, 65001));
Check("SA AES GCM hors politique refusée", () => !RasWindowsEvidence.StrongTransform(65004, 0));
Check("SA DES refusée", () => !RasWindowsEvidence.StrongTransform(2, 65001));
Check("MSCHAPv2 sens serveur natif", () => RasProjectionReader.HasExpectedPppAuthentication(0,0,0xC223,0x81));
Check("PPP sans preuve auth refusé", () => !RasProjectionReader.HasExpectedPppAuthentication(0,0,0,0));
Check("PAP local avec MSCHAPv2 serveur refusé", () => !RasProjectionReader.HasExpectedPppAuthentication(0xC023,0,0xC223,0x81));
Check("MSCHAPv1 local refusé", () => !RasProjectionReader.HasExpectedPppAuthentication(0xC223,0x80,0xC223,0x81));
Check("PAP serveur avec MSCHAPv2 local refusé", () => !RasProjectionReader.HasExpectedPppAuthentication(0xC223,0x81,0xC023,0));
var lifecycle = await LifecycleTests.RunAsync();
count += lifecycle.Count;
errors.AddRange(lifecycle.Failures);
var acl = AclTests.Run();
count += acl.Count;
errors.AddRange(acl.Failures);
foreach (string error in errors) Console.Error.WriteLine(error);
Console.WriteLine($"{count - errors.Count}/{count} contrôles réussis ; ACL C:\\ lue, aucun appel RAS ni réseau");
return errors.Count == 0 ? 0 : 1;
