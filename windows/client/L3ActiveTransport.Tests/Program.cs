using System.Net;
using System.Security.Authentication;
using Kermaria.Agent;
internal static class Tests {
 static void Main() {
  static IPEndPoint End(string ip, int port) => new(IPAddress.Parse(ip), port);
  static void Refuse(IPEndPoint a, IPEndPoint b, string name) { try { QuicTransportActive.ValidateEndpoint(a,b,name); } catch (ArgumentException) { return; } throw new Exception("refus attendu"); }
  QuicTransportActive.ValidateEndpoint(End("10.1.0.1",0), End("10.2.0.1",443), "vpn.example.test");
  Refuse(End("198.18.0.1",0), End("10.2.0.1",443), "vpn.example.test");
  Refuse(End("10.1.0.1",0), End("198.19.0.1",443), "vpn.example.test");
  Refuse(End("10.1.0.1",0), End("10.2.0.1",0), "vpn.example.test");
  Refuse(End("10.1.0.1",0), End("10.2.0.1",443), "invalid name");
  Refuse(End("10.1.0.1",0), End("10.2.0.1",443), "10.2.0.1");
  var now = DateTimeOffset.UtcNow;
  var validLab = new VerifiedLabL3Authorization(now.AddMinutes(-1), now.AddMinutes(1));
  var labLocal = End("198.18.0.1",0); var labRemote = End("198.19.0.2",443);
  try { TlsTransportActive.ValidateEndpoint(labLocal,labRemote,"vpn.example.test",null); throw new Exception("LAB sans autorisation accepté"); } catch (ArgumentException) { }
  TlsTransportActive.ValidateEndpoint(labLocal,labRemote,"vpn.example.test",validLab);
  try { TlsTransportActive.ValidateEndpoint(labLocal,labRemote,"vpn.example.test",new(now.AddMinutes(-2),now.AddMinutes(-1))); throw new Exception("Autorisation expirée acceptée"); } catch (AuthenticationException) { }
  try { TlsTransportActive.ValidateEndpoint(labLocal,End("127.0.0.1",443),"vpn.example.test",validLab); throw new Exception("Loopback accepté"); } catch (ArgumentException) { }
  try { TlsTransportActive.ValidateEndpoint(labLocal,labRemote,"invalid name",validLab); throw new Exception("Nom invalide accepté"); } catch (ArgumentException) { }
  Console.WriteLine("PASS : plage benchmark TLS limitée à une autorisation LAB valide, autres restrictions conservées (validation locale)");
  if (!L3ActiveScmPolicy.ValidStartType(true,2) || L3ActiveScmPolicy.ValidStartType(true,3) || !L3ActiveScmPolicy.ValidStartType(false,3) || L3ActiveScmPolicy.ValidStartType(false,2)) throw new Exception("SCM");
  Console.WriteLine("PASS : validation des adresses, port et nom serveur");
  var adapter = L3ActiveAdapterIdentity.ForProfile("org-a","hub-a","profile-a");
  if (adapter == Guid.Empty || adapter != L3ActiveAdapterIdentity.ForProfile("org-a","hub-a","profile-a")) throw new Exception("Identité non stable");
  foreach (var other in new[] { L3ActiveAdapterIdentity.ForProfile("org-b","hub-a","profile-a"), L3ActiveAdapterIdentity.ForProfile("org-a","hub-b","profile-a"), L3ActiveAdapterIdentity.ForProfile("org-a","hub-a","profile-b") })
   if (adapter == other) throw new Exception("Identités de profils confondues");
  try { L3ActiveAdapterIdentity.ForProfile("org-a\nhub-b","hub-a","profile-a"); throw new Exception("Séparateur accepté"); } catch (InvalidDataException) { }
  Console.WriteLine("PASS : identité d'interface stable et bornée au profil sur doubles");
 }
}
