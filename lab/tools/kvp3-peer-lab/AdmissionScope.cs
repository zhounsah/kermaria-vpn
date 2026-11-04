using System.Text;

namespace Kermaria.Agent;

// Même validation de périmètre que QuicAdmissionLab.Request dans QuicTransportLab.cs.
internal static class QuicAdmissionLab
{
    internal static byte[] Request(string organization, string hub)
    {
        static bool Valid(string s) => s.Length is > 0 and <= 64 &&
            s.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_');
        if (!Valid(organization) || !Valid(hub)) throw new ArgumentException("Identifiant LAB_ONLY invalide");
        var header = new byte[8 + organization.Length + hub.Length];
        "KVP2"u8.CopyTo(header); header[5] = 2;
        header[6] = (byte)organization.Length; header[7] = (byte)hub.Length;
        Encoding.ASCII.GetBytes(organization, header.AsSpan(8));
        Encoding.ASCII.GetBytes(hub, header.AsSpan(8 + organization.Length));
        return header;
    }
}
