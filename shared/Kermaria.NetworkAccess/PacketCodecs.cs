using System.Buffers.Binary;
using System.Net;

namespace Kermaria.NetworkAccess;

internal sealed class PacketCodec(NetworkGrant grant, bool gateway)
{
    private readonly byte[] clientMac=NetworkGrantVerifier.Mac(grant.ClientMac), gatewayMac=NetworkGrantVerifier.Mac(grant.GatewayMac);
    private readonly IPAddress clientAddress=IPAddress.Parse(grant.ClientIp);
    private readonly IPNetwork[] prefixes=grant.AllowedPrefixes.Select(NetworkGrantVerifier.Prefix).ToArray();
    internal byte[] Encode(ReadOnlySpan<byte> packet)
    {
        Check(packet,!gateway);
        byte[] frame=new byte[Math.Max(60,14+packet.Length)];
        (gateway?clientMac:gatewayMac).CopyTo(frame,0); (gateway?gatewayMac:clientMac).CopyTo(frame,6);
        frame[12]=8; packet.CopyTo(frame.AsSpan(14)); return frame;
    }
    internal byte[] Decode(ReadOnlySpan<byte> frame)
    {
        if(frame.Length is <60 or >1514 || frame[12]!=8 || frame[13]!=0 ||
            !frame[..6].SequenceEqual(gateway?gatewayMac:clientMac) || !frame.Slice(6,6).SequenceEqual(gateway?clientMac:gatewayMac)) throw new InvalidDataException("Trame réseau refusée");
        int length=BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16,2));
        if(length is <20 or >1500 || frame.Length!=Math.Max(60,14+length)) throw new InvalidDataException("Longueur réseau invalide");
        foreach(byte b in frame[(14+length)..])if(b!=0)throw new InvalidDataException("Bourrage non nul");
        var packet=frame.Slice(14,length);Check(packet,gateway);return packet.ToArray();
    }
    private void Check(ReadOnlySpan<byte> packet,bool fromClient)
    {
        if(packet.Length is <20 or >1500 || packet[0]!=0x45 || BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2,2))!=packet.Length ||
            (BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6,2))&0xbfff)!=0 || packet[8]==0) throw new InvalidDataException("IPv4 réseau non pris en charge");
        var source=new IPAddress(packet.Slice(12,4)); var destination=new IPAddress(packet.Slice(16,4));
        var resource=fromClient ? destination : source;
        bool allowed=grant.AllowInternetEgress && InternetIpv4.Allows(resource);
        foreach(var prefix in prefixes)if(prefix.Contains(resource)){allowed=true;break;}
        if(fromClient ? !source.Equals(clientAddress)||!allowed : !destination.Equals(clientAddress)||!allowed)
            throw new InvalidDataException("Accès réseau refusé par la politique");
        uint sum=0;for(int i=0;i<20;i+=2)sum+=BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i,2));
        while(sum>0xffff)sum=(sum&0xffff)+(sum>>16);if(sum!=0xffff)throw new InvalidDataException("Somme IPv4 invalide");
    }
}
public sealed class GatewayPacketCodec(NetworkGrant grant)
{
    private readonly PacketCodec codec=new(grant,true);
    public byte[] EncodeReturn(ReadOnlySpan<byte> packet)=>codec.Encode(packet);
    public byte[] DecodeClient(ReadOnlySpan<byte> frame)=>codec.Decode(frame);
}
public sealed class ClientPacketCodec(NetworkGrant grant)
{
    private readonly PacketCodec codec=new(grant,false);
    public byte[] EncodeOutgoing(ReadOnlySpan<byte> packet)=>codec.Encode(packet);
    public byte[] DecodeIncoming(ReadOnlySpan<byte> frame)=>codec.Decode(frame);
}
