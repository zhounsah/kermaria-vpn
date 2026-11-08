using System.Text;
using Kermaria.QuicActive;
string Json(string listener, string peer) => $$"""{"schema":"kermaria-quic-l3-active-v1","mode":"ACTIVE_CANDIDATE","binarySha256":"{{new string('A',64)}}","organization":"org","listeners":["{{listener}}"],"allowedPeers":["{{peer}}"],"shutdownSeconds":5}""";
void Test(string json, bool expected) { bool ok; try { ActiveConfig.Parse(Encoding.UTF8.GetBytes(json)); ok = true; } catch { ok = false; } if (ok != expected) throw new Exception(json); }
Test(Json("10.1.2.3:443", "192.168.1.4"), true);
foreach (var ip in new[] { "198.18.1.1", "127.0.0.1", "0.0.0.0", "8.8.8.8", "169.254.1.1", "10.1.2.255" }) Test(Json(ip+":443", "10.1.2.4"), false);
Test(Json("10.1.2.3:443", "10.1.2.3"), false);
Test(Json("10.1.2.3:443", "10.1.2.4").Replace("\"mode\":\"ACTIVE_CANDIDATE\"", "\"mode\":\"LAB_ONLY\""), false);
Test(Json("10.1.2.3:443", "10.1.2.4").Replace("\"mode\":\"ACTIVE_CANDIDATE\"", "\"mode\":\"ACTIVE_CANDIDATE\",\"Mode\":\"ACTIVE\""), false);
Console.WriteLine("ActiveConfig: tests réussis");

if (!RelayExit.AcceptedDuringStop(0) || RelayExit.AcceptedDuringStop(75) || RelayExit.AcceptedDuringStop(1)) throw new Exception("Classification de sortie invalide");
Console.WriteLine("Classification des sorties : tests réussis");
