using System.Net;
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
