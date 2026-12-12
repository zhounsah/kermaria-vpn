using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Kermaria.NetworkAccess;

using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
var now=DateTimeOffset.UtcNow;
var grant=new NetworkGrant("kermaria-vpn-network-grant-v1","fixture","client-a",new string('A',64),new string('B',64),1,1,now,now.AddMinutes(10),
    "10.245.1.1","10.245.1.2","021300000001","021300000002","hub",1,2,10,["192.168.50.0/24"]);
var signed=NetworkGrantVerifier.Sign(grant,key,now);
string publicKey=Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
var verified=NetworkGrantVerifier.Verify(signed,publicKey,grant.ClientId,grant.ClientCertificateSha256,now);
void Deny(Action action,string name){try{action();}catch(Exception e)when(e is InvalidDataException or CryptographicException or ArgumentException or FormatException){return;}throw new Exception("Refus manquant: "+name);}
if(NetworkGrantVerifier.ValidateDnsServers(verified,["192.168.50.53"]).Single().ToString()!="192.168.50.53")throw new Exception("DNS autorisé absent");
if(NetworkGrantVerifier.ValidateDnsServers(verified,null).Length!=0)throw new Exception("DNS implicite");
Deny(()=>NetworkGrantVerifier.ValidateDnsServers(verified,["192.168.51.53"]),"DNS hors du droit signé");
Deny(()=>NetworkGrantVerifier.ValidateDnsServers(verified,["8.8.8.8"]),"DNS public hors périmètre");
Deny(()=>NetworkGrantVerifier.ValidateDnsServers(verified,["192.168.50.53","192.168.50.53"]),"DNS dupliqué");
Deny(()=>NetworkGrantVerifier.Verify(signed,publicKey,"client-b",grant.ClientCertificateSha256,now),"autre identité");
Deny(()=>NetworkGrantVerifier.Verify(signed,publicKey,grant.ClientId,new string('C',64),now),"autre certificat");
Deny(()=>NetworkGrantVerifier.Verify(signed,publicKey,grant.ClientId,grant.ClientCertificateSha256,now.AddMinutes(11)),"expiration");
var signature=Convert.FromBase64String(signed.Signature);signature[0]^=1;
Deny(()=>NetworkGrantVerifier.Verify(signed with {Signature=Convert.ToBase64String(signature)},publicKey,grant.ClientId,grant.ClientCertificateSha256,now),"signature");
Deny(()=>NetworkGrantVerifier.Sign(grant with {AllowedPrefixes=["0.0.0.0/0"]},key,now),"route par défaut");
Deny(()=>NetworkGrantVerifier.Prefix("192.168.0.0/13"),"débordement privé 192.168");
Deny(()=>NetworkGrantVerifier.Sign(grant with {AllowedPrefixes=["10.245.1.0/24"]},key,now),"recouvrement tunnel");
Deny(()=>NetworkGrantVerifier.Sign(grant with {AllowedPrefixes=["192.168.50.0/24","192.168.50.0/25"]},key,now),"recouvrement catalogue");
static byte[] Packet(string from,string to)
{
    var p=new byte[28];p[0]=0x45;p[8]=64;p[9]=1;BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2,2),28);
    IPAddress.Parse(from).GetAddressBytes().CopyTo(p,12);IPAddress.Parse(to).GetAddressBytes().CopyTo(p,16);
    uint sum=0;for(int i=0;i<20;i+=2)sum+=BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i,2));while(sum>65535)sum=(sum&65535)+(sum>>16);
    BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10,2),(ushort)~sum);return p;
}
var client=new ClientPacketCodec(verified);var gateway=new GatewayPacketCodec(verified);
var outbound=Packet(grant.ClientIp,"192.168.50.42");var decoded=gateway.DecodeClient(client.EncodeOutgoing(outbound));
if(!decoded.AsSpan().SequenceEqual(outbound))throw new Exception("Paquet autorisé altéré");
var inbound=Packet("192.168.50.42",grant.ClientIp);
if(!client.DecodeIncoming(gateway.EncodeReturn(inbound)).AsSpan().SequenceEqual(inbound))throw new Exception("Retour altéré");
Deny(()=>client.EncodeOutgoing(Packet(grant.ClientIp,"192.168.51.42")),"destination interdite client");
Deny(()=>client.EncodeOutgoing(Packet(grant.ClientIp,grant.GatewayIp)),"aucun accès implicite aux services de la passerelle");
var forged=client.EncodeOutgoing(outbound);Packet(grant.ClientIp,"192.168.51.42").CopyTo(forged,14);
Deny(()=>gateway.DecodeClient(forged),"destination interdite serveur malgré client forgé");
var spoof=client.EncodeOutgoing(outbound);Packet("10.245.1.9","192.168.50.42").CopyTo(spoof,14);
Deny(()=>gateway.DecodeClient(spoof),"usurpation IP");
var mac=client.EncodeOutgoing(outbound);mac[6]^=4;
Deny(()=>gateway.DecodeClient(mac),"usurpation MAC");
// Une modification ultérieure du tableau source ne doit jamais élargir un codec
// déjà associé à un droit vérifié. Le renouvellement construit un nouveau codec.
var mutable=grant with { AllowedPrefixes=["192.168.50.0/24"] };
var pinnedClient=new ClientPacketCodec(mutable);
mutable.AllowedPrefixes[0]="192.168.51.0/24";
Deny(()=>pinnedClient.EncodeOutgoing(Packet(grant.ClientIp,"192.168.51.42")),"modification du catalogue après compilation");
if(!pinnedClient.EncodeOutgoing(outbound).AsSpan().SequenceEqual(client.EncodeOutgoing(outbound)))throw new Exception("Politique compilée altérée");
NetworkGrantVerifier.CheckLifetime(verified,now);
Deny(()=>NetworkGrantVerifier.CheckLifetime(verified,verified.NotBefore.AddTicks(-1)),"droit pas encore valable");
Deny(()=>NetworkGrantVerifier.CheckLifetime(verified,verified.ExpiresAt),"expiration exacte du chemin rapide");
Console.WriteLine("PASS droits signés et codecs IPv4 sur fixtures : identité, expiration, signature, préfixes, refus serveur et retour.");

byte[] subject = SHA256.HashData("fixture-subject"u8);
byte[] generation = RandomNumberGenerator.GetBytes(16);
byte[] nonce = RandomNumberGenerator.GetBytes(16);
var password = new PasswordNetworkGrant(PasswordNetworkGrantVerifier.Schema, "fixture", "hub", subject, generation,
    nonce, 4, 17, 10, "10.245.1.1", "10.245.1.2", "021300000001", "021300000002", now, now.AddMinutes(2),
    ["192.168.50.42/32", "10.51.0.0/16"], [new("fixture.example", ["10.51.0.53"])]);
var binding = new PasswordNetworkGrantBinding(password.Organization, password.Hub, subject, generation, nonce,
    password.Revision, password.Port, password.Vlan, password.LocalIp, password.GatewayIp, password.LocalMac,
    password.GatewayMac, password.ExpiresAt);
var signedPassword = PasswordNetworkGrantVerifier.Sign(password, key, now);
var checkedPassword = PasswordNetworkGrantVerifier.Verify(signedPassword, publicKey, binding, now);
if (!checkedPassword.Routes.SequenceEqual(password.Routes) ||
    checkedPassword.Dns.Single().Suffix != "fixture.example" || checkedPassword.Dns.Single().Servers.Single() != "10.51.0.53")
    throw new Exception("Routes explicites du grant KVP4 non restituées");
foreach (var altered in new[]
{
    binding with { Organization = "other" }, binding with { Hub = "other" }, binding with { Revision = 3 },
    binding with { Port = 18 }, binding with { Vlan = 11 }, binding with { SubjectHash = SHA256.HashData("other"u8) },
    binding with { Generation = RandomNumberGenerator.GetBytes(16) }, binding with { Nonce = RandomNumberGenerator.GetBytes(16) },
    binding with { SessionExpiresAt = now.AddMinutes(1) }, binding with { GatewayIp = password.LocalIp },
    binding with { LocalMac = password.GatewayMac }
})
    Deny(() => PasswordNetworkGrantVerifier.Verify(signedPassword, publicKey, altered, now), "coordonnées KVP4 différentes");
using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
Deny(() => PasswordNetworkGrantVerifier.Verify(signedPassword, Convert.ToBase64String(otherKey.ExportSubjectPublicKeyInfo()),
    binding, now), "ancre implicite");
Deny(() => PasswordNetworkGrantVerifier.Verify(signedPassword, publicKey, binding, password.ExpiresAt), "expiration KVP4");
Deny(() => PasswordNetworkGrantVerifier.Verify(signed, publicKey, binding, now), "grant certificat V1 présenté pour KVP4");
try
{
    NetworkGrantVerifier.Verify(signedPassword, publicKey, grant.ClientId, grant.ClientCertificateSha256, now);
    throw new Exception("Grant KVP4 accepté pour V1 certificat");
}
catch (System.Text.Json.JsonException) { }
foreach (string[] disallowed in new[]
{
    Array.Empty<string>(), ["0.0.0.0/0"], ["203.0.113.1/32"], ["10.245.1.0/30"], ["192.168.50.0/24", "192.168.50.42/32"]
})
    Deny(() => PasswordNetworkGrantVerifier.Sign(password with { Routes = disallowed }, key, now), "préfixes sans droit");
Deny(() => PasswordNetworkGrantVerifier.Sign(password with { Dns = [new("fixture.example", ["10.52.0.53"])] }, key, now),
    "DNS hors droit de transit");
Deny(() => PasswordNetworkGrantVerifier.Sign(password with { Dns = [.. password.Dns, new("child.fixture.example", ["10.51.0.53"])] },
    key, now), "suffixes DNS superposés");
Console.WriteLine("PASS grant Password KVP4 : ancre explicite, liaisons exactes, expiration, routes privées et refus V1/V2 croisés.");
