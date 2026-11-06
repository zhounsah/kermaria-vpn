using System.Globalization;

namespace Kermaria.Sstp;

// Syntax and RFC1918 containment only. This type carries no approval or signed policy.
public sealed class PrivateIpv4Prefix
{
    internal uint Network { get; }
    public byte Length { get; }
    private PrivateIpv4Prefix(uint network, byte length) { Network = network; Length = length; }

    public static bool TryParse(string? text, out PrivateIpv4Prefix? prefix)
    {
        prefix = null;
        if (text is not { Length: >= 9 and <= 18 }) return false;
        string[] parts = text.Split('/');
        if (parts.Length != 2 || !Decimal(parts[1], out uint length) || length > 32) return false;
        string[] octets = parts[0].Split('.');
        if (octets.Length != 4) return false;
        uint network = 0;
        foreach (string octet in octets)
        {
            if (!Decimal(octet, out uint value) || value > 255) return false;
            network = (network << 8) | value;
        }
        if (!IsPrivateCanonical(network, (byte)length)) return false;
        prefix = new(network, (byte)length);
        return true;
    }

    private static bool Decimal(string text, out uint value)
    {
        value = 0;
        return text.Length is > 0 and <= 3 && (text.Length == 1 || text[0] != '0') &&
            text.All(char.IsAsciiDigit) && uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    internal static uint Mask(byte length) => length == 0 ? 0 : uint.MaxValue << (32 - length);
    internal static bool IsCanonical(uint network, byte length) => length <= 32 && (network & Mask(length)) == network;
    internal static bool IsPrivateCanonical(uint network, byte length) => IsCanonical(network, length) &&
        ((length >= 8 && (network & 0xff000000) == 0x0a000000) ||
         (length >= 12 && (network & 0xfff00000) == 0xac100000) ||
         (length >= 16 && (network & 0xffff0000) == 0xc0a80000));
    internal static bool Overlaps(uint a, byte al, uint b, byte bl) =>
        (a & Mask(Math.Min(al, bl))) == (b & Mask(Math.Min(al, bl)));

    public override string ToString() => "PrivateIpv4Prefix [masqué]";
}
