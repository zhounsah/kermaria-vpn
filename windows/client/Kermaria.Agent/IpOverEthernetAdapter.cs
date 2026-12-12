using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

/// <summary>
/// Conversion sans E/S entre paquets IPv4 Wintun et trames Ethernet access KVP3.
/// Les deux MAC et les deux adresses IPv4 proviennent d'une politique autorisée ;
/// la MAC locale doit correspondre à celle de l'admission KVP3 active. L'appelant
/// doit vérifier cette liaison, l'autorisation et sa durée de vie à chaque E/S.
/// Aucun contrôle d'admission, routage, DNS ou état de connexion n'est effectué ici.
/// Profil volontairement limité : un pair IPv4 unicast, sans options d'en-tête.
/// Les fragments sont relayés tels quels, sans réassemblage ni état conservé.
/// </summary>
public sealed class IpOverEthernetAdapter
{
    private const int HeaderLength = 14;
    private const int IpHeaderLength = 20;
    /// <summary>Longueur IPv4 totale maximale admise pour un paquet, options exclues.
    /// C'est la seule MTU que ce codec peut transporter : l'interface tunnel doit
    /// annoncer exactement cette valeur, sans quoi tout paquet plus grand est
    /// rejeté ici et perdu sans aucun signal réseau. Un datagramme plus grand
    /// reste transportable une fois fragmenté par la pile, chaque fragment
    /// étant un paquet à part entière borné par cette même valeur.</summary>
    public const int MaximumIpLength = 1500;

    /// <summary>Indique qu'un paquet IPv4 est un fragment, c'est-à-dire qu'il porte
    /// MF ou un décalage non nul. Sert uniquement à compter le trafic fragmenté :
    /// la validité du fragment reste établie par le codec lui-même.</summary>
    public static bool IsFragment(ReadOnlySpan<byte> packet) =>
        packet.Length >= IpHeaderLength && (packet[0] >> 4) == 4 &&
        ((packet[6] & 0x3f) != 0 || packet[7] != 0);
    private const int MaxIpLength = MaximumIpLength;
    private readonly byte[] localMac, peerMac, localIp, peerIp;
    private readonly IPNetwork[] routedPrefixes;

    public IpOverEthernetAdapter(ReadOnlySpan<byte> localPolicyMac, ReadOnlySpan<byte> peerPolicyMac,
        IPAddress localPolicyIp, IPAddress peerPolicyIp)
        : this(localPolicyMac, peerPolicyMac, localPolicyIp, peerPolicyIp, []) { }

    // Prefixes are accepted only from an already verified grant. Ethernet still
    // addresses the router; the IPv4 source/destination belongs to the prefix.
    internal IpOverEthernetAdapter(ReadOnlySpan<byte> localPolicyMac, ReadOnlySpan<byte> peerPolicyMac,
        IPAddress localPolicyIp, IPAddress peerPolicyIp, IReadOnlyCollection<string> prefixes)
    {
        localMac = ValidateMac(localPolicyMac, nameof(localPolicyMac));
        peerMac = ValidateMac(peerPolicyMac, nameof(peerPolicyMac));
        localIp = ValidateIp(localPolicyIp, nameof(localPolicyIp));
        peerIp = ValidateIp(peerPolicyIp, nameof(peerPolicyIp));
        routedPrefixes = prefixes.Select(NetworkGrantVerifier.Prefix).ToArray();
        if (localMac.AsSpan().SequenceEqual(peerMac) || localIp.AsSpan().SequenceEqual(peerIp))
            throw new ArgumentException("Les identités locale et distante doivent être distinctes");
    }

    /// <summary>Lecture Wintun vers écriture KVP3 : retourne une nouvelle trame access sans FCS.</summary>
    public byte[] EncodePacket(ReadOnlySpan<byte> ipv4Packet)
    {
        ValidatePacket(ipv4Packet, outgoing: true);
        byte[] frame = new byte[Math.Max(DriverProtocolLab.MinimumFrame, HeaderLength + ipv4Packet.Length)];
        peerMac.CopyTo(frame, 0);
        localMac.CopyTo(frame, 6);
        frame[12] = 0x08; frame[13] = 0x00;
        ipv4Packet.CopyTo(frame.AsSpan(HeaderLength));
        return frame;
    }

    /// <summary>Lecture KVP3 vers écriture Wintun : retourne une nouvelle copie du paquet IPv4 seul.</summary>
    public byte[] DecodeFrame(ReadOnlySpan<byte> frame)
    {
        if (frame.Length is < DriverProtocolLab.MinimumFrame or > DriverProtocolLab.MaximumAccessFrame ||
            !frame[..6].SequenceEqual(localMac) || !frame.Slice(6, 6).SequenceEqual(peerMac) ||
            frame[12] != 0x08 || frame[13] != 0x00)
            throw new InvalidDataException("Enveloppe Ethernet IPv4 non autorisée");
        var payload = frame[HeaderLength..];
        int length = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
        if (length < IpHeaderLength || length > MaxIpLength ||
            frame.Length != Math.Max(DriverProtocolLab.MinimumFrame, HeaderLength + length))
            throw new InvalidDataException("Longueur de trame IPv4 invalide");
        foreach (byte b in payload[length..])
            if (b != 0) throw new InvalidDataException("Bourrage Ethernet non nul");
        var packet = payload[..length];
        ValidatePacket(packet, outgoing: false);
        return packet.ToArray();
    }

    private void ValidatePacket(ReadOnlySpan<byte> packet, bool outgoing)
    {
        if (packet.Length is < IpHeaderLength or > MaxIpLength || packet[0] != 0x45 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2)) != packet.Length ||
            packet[8] == 0 || packet[9] == 0 ||
            !packet.Slice(outgoing ? 12 : 16, 4).SequenceEqual(localIp) ||
            !AllowedRemote(packet.Slice(outgoing ? 16 : 12, 4)))
            throw new InvalidDataException("Paquet IPv4 ou adresses non autorisés");
        // Fragmentation IPv4 : un fragment est relayé tel quel, sans réassemblage.
        // Le codec ne conserve donc aucun état par datagramme — ni table, ni
        // minuterie, ni mémoire à épuiser — et c'est la pile du pair qui
        // réassemble, avec ses propres limites. Quatre invariants de la RFC 791
        // sont néanmoins exigés : un fragment qui les viole ne peut appartenir à
        // aucun datagramme légitime, et ce sont les formes employées pour
        // fabriquer des recouvrements de réassemblage chez le destinataire.
        ushort fragmentField = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((fragmentField & 0x8000) != 0)
            throw new InvalidDataException("Bit réservé IPv4 non nul");
        bool moreFragments = (fragmentField & 0x2000) != 0;
        int fragmentOffset = (fragmentField & 0x1fff) * 8;
        if (moreFragments || fragmentOffset != 0)
        {
            int payloadLength = packet.Length - IpHeaderLength;
            if ((fragmentField & 0x4000) != 0)
                throw new InvalidDataException("Fragment IPv4 marqué DF");
            if (payloadLength == 0)
                throw new InvalidDataException("Fragment IPv4 sans données");
            if (moreFragments && payloadLength % 8 != 0)
                throw new InvalidDataException("Fragment IPv4 intermédiaire non multiple de 8");
            if (fragmentOffset + payloadLength > 65535)
                throw new InvalidDataException("Fragment IPv4 hors du datagramme maximal");
        }
        uint sum = 0;
        for (int i = 0; i < IpHeaderLength; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2));
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
        if (sum != 0xffff) throw new InvalidDataException("Somme de contrôle IPv4 invalide");
    }

    private bool AllowedRemote(ReadOnlySpan<byte> address)
    {
        if (address.SequenceEqual(peerIp)) return true;
        var ip = new IPAddress(address);
        return routedPrefixes.Any(prefix => prefix.Contains(ip));
    }

    private static byte[] ValidateMac(ReadOnlySpan<byte> mac, string name)
    {
        // Unicast nonzero MAC selected by policy: the local-admin 02 prefix is optional.
        if (mac.Length != 6 || (mac[0] & 1) != 0 || mac.ToArray().All(b => b == 0))
            throw new ArgumentException("MAC synthétique locale unicast invalide", name);
        return mac.ToArray();
    }

    private static byte[] ValidateIp(IPAddress address, string name)
    {
        ArgumentNullException.ThrowIfNull(address, name);
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Adresse IPv4 requise", name);
        byte[] bytes = address.GetAddressBytes();
        if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224 ||
            (bytes[0] == 169 && bytes[1] == 254))
            throw new ArgumentException("Adresse IPv4 unicast non prise en charge", name);
        return bytes;
    }
}
