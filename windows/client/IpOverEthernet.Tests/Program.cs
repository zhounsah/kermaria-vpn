using System.Buffers.Binary;
using System.Net;
using Kermaria.Agent;

byte[] aMac = [2, 0, 0, 0, 0, 1], bMac = [2, 0, 0, 0, 0, 2];
var aIp = IPAddress.Parse("198.18.0.1"); var bIp = IPAddress.Parse("198.18.0.2");
var a = new IpOverEthernetAdapter(aMac, bMac, aIp, bIp);
var b = new IpOverEthernetAdapter(bMac, aMac, bIp, aIp);
int checks = 0;
void Check(bool value, string name) { checks++; if (!value) throw new Exception(name); }
void Reject(Action action, string name) { checks++; try { action(); } catch (InvalidDataException) { return; } throw new Exception(name); }
void InvalidPolicy(Action action, string name) { checks++; try { action(); } catch (ArgumentException) { return; } throw new Exception(name); }
byte[] Packet(int length)
{
    var p = new byte[length]; p[0] = 0x45; p[8] = 64; p[9] = 17;
    BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)length);
    aIp.GetAddressBytes().CopyTo(p, 12); bIp.GetAddressBytes().CopyTo(p, 16);
    for (int i = 20; i < length; i++) p[i] = (byte)i;
    Checksum(p); return p;
}
void Checksum(byte[] p)
{
    p[10] = p[11] = 0; uint sum = 0;
    for (int i = 0; i < 20; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i, 2));
    while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
    BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10), (ushort)~sum);
}
foreach (int size in new[] {20, 45, 46, 47, 1500})
{
    var packet = Packet(size); var frame = a.EncodePacket(packet);
    Check(frame.Length == Math.Max(60, size + 14), "longueur");
    Check(frame.AsSpan(0, 6).SequenceEqual(bMac) && frame.AsSpan(6, 6).SequenceEqual(aMac), "MAC politique");
    Check(b.DecodeFrame(frame).SequenceEqual(packet), "aller-retour");
    Check(a.EncodePacket(packet).SequenceEqual(frame), "déterminisme");
}
var good = a.EncodePacket(Packet(20));
void BadFrame(int offset, byte value, string name) { var f = (byte[])good.Clone(); f[offset] = value; Reject(() => b.DecodeFrame(f), name); }
BadFrame(0, 4, "destination"); BadFrame(6, 4, "source"); BadFrame(12, 0x81, "VLAN");
BadFrame(13, 0x06, "ARP"); BadFrame(34, 1, "padding non nul");
BadFrame(14, 0x46, "options"); BadFrame(16, 0xff, "longueur IP"); BadFrame(24, 0, "checksum");
Reject(() => b.DecodeFrame(good.AsSpan(0, 59)), "trame courte");
Reject(() => b.DecodeFrame(good.Concat(new byte[] {0}).ToArray()), "padding excédentaire");
Reject(() => a.DecodeFrame(good), "direction");
var reply = Packet(64);
bIp.GetAddressBytes().CopyTo(reply, 12); aIp.GetAddressBytes().CopyTo(reply, 16); Checksum(reply);
Check(a.DecodeFrame(b.EncodePacket(reply)).SequenceEqual(reply), "retour pair vers local");
var alteredFrame = a.EncodePacket(Packet(64)); alteredFrame[26] ^= 1;
var alteredPacket = alteredFrame[14..]; Checksum(alteredPacket); alteredPacket.CopyTo(alteredFrame, 14);
Reject(() => b.DecodeFrame(alteredFrame), "IP source entrante malgré checksum valide");
var invalid = Packet(30); invalid[6] = 0x20; Checksum(invalid); Reject(() => a.EncodePacket(invalid), "fragment");
invalid = Packet(30); invalid[6] = 0x40; Checksum(invalid); Check(b.DecodeFrame(a.EncodePacket(invalid)).SequenceEqual(invalid), "DF autorisé");
invalid = Packet(30); invalid[12] ^= 1; Checksum(invalid); Reject(() => a.EncodePacket(invalid), "IP source");
invalid = Packet(30); invalid[16] ^= 1; Checksum(invalid); Reject(() => a.EncodePacket(invalid), "IP destination");
invalid = Packet(30); invalid[8] = 0; Checksum(invalid); Reject(() => a.EncodePacket(invalid), "TTL");
invalid = Packet(30); invalid[10] ^= 1; Reject(() => a.EncodePacket(invalid), "checksum sortant");
Reject(() => a.EncodePacket(new byte[1501]), "MTU");
InvalidPolicy(() => new IpOverEthernetAdapter([1,0,0,0,0,1], bMac, aIp, bIp), "MAC multicast");
InvalidPolicy(() => new IpOverEthernetAdapter(aMac, aMac, aIp, bIp), "MAC identiques");
InvalidPolicy(() => new IpOverEthernetAdapter(aMac, bMac, aIp, aIp), "IP identiques");
InvalidPolicy(() => new IpOverEthernetAdapter(aMac, bMac, IPAddress.IPv6Loopback, bIp), "IPv6");
// Constructor takes copies: later mutation cannot change the policy.
aMac[5] = 9; bMac[5] = 9;
Check(b.DecodeFrame(good).SequenceEqual(Packet(20)), "copie immuable des MAC");
Console.WriteLine($"PASS : {checks} contrôles adaptateur IPv4/Ethernet, sans E/S réseau ni Wintun.");
