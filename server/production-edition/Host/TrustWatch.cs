using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

using Kermaria.ServerTls;
namespace Kermaria.ServerProduction;

// Metadata/hash supervision, not a replacement for Rust/CryptoAPI signature checks.
internal sealed class TrustWatch(string[] paths, byte[][] initial)
{
    internal static TrustWatch FromEngineConfig(string path)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 65536) throw new InvalidDataException("Engine configuration size invalid");
        using var doc = JsonDocument.Parse(input);
        var root = doc.RootElement;
        if (root.GetProperty("mode").GetString() != "ACTIVE_CANDIDATE") throw new InvalidDataException("SCM requires explicit ACTIVE_CANDIDATE engine mode");
        foreach (string field in new[] { "policy_document", "policy_signature", "policy_public_key", "policy_journal_key", "policy_state" })
        {
            string required = root.GetProperty(field).GetString() ?? "";
            if (!ProductionConfig.Local(required)) throw new InvalidDataException("Protected policy paths required");
            Protection.Directory(Path.GetDirectoryName(required)!);
            if (File.Exists(required)) Protection.File(required, field is "policy_journal_key" or "policy_state");
            else throw new InvalidDataException("Required external policy material unavailable");
        }
        if (root.TryGetProperty("administration", out var administration) && administration.ValueKind != JsonValueKind.Null)
            foreach (string field in new[] { "read_token_file", "control_token_file", "journal_file" })
            {
                string required = administration.GetProperty(field).GetString() ?? "";
                if (!ProductionConfig.Local(required)) throw new InvalidDataException("Protected management paths required");
                Protection.Directory(Path.GetDirectoryName(required)!);
                if (File.Exists(required)) Protection.File(required, true);
                else throw new InvalidDataException("Required external management material unavailable");
            }
        var files = new List<string> { root.GetProperty("client_base_crl_der").GetString() ?? "" };
        if (root.TryGetProperty("client_delta_crl_der", out var delta) && delta.ValueKind != JsonValueKind.Null) files.Add(delta.GetString() ?? "");
        foreach (string file in files)
        {
            if (!ProductionConfig.Local(file)) throw new InvalidDataException("Public CRL path invalid");
            Protection.Directory(Path.GetDirectoryName(file)!); Protection.File(file);
        }
        var snapshots = files.Select(file => Read(file)).ToArray();
        return new(files.ToArray(), snapshots);
    }
    private static byte[] Read(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 1 or > 1048576) throw new InvalidDataException("CRL input size invalid");
        byte[] bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes); return bytes;
    }
    internal static DateTimeOffset NextUpdate(byte[] bytes, DateTimeOffset now)
    {
        _ = CertificateRevocationListBuilder.Load(bytes, out _);
        var reader = new AsnReader(bytes, AsnEncodingRules.DER); var outer = reader.ReadSequence();
        var body = outer.ReadSequence();
        if (body.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) body.ReadInteger();
        body.ReadEncodedValue(); body.ReadEncodedValue();
        DateTimeOffset Time() => body.PeekTag().TagValue switch {
            (int)UniversalTagNumber.UtcTime => body.ReadUtcTime(),
            (int)UniversalTagNumber.GeneralizedTime => body.ReadGeneralizedTime(),
            _ => throw new InvalidDataException("CRL date invalid") };
        var start = Time(); var end = Time();
        if (start > now || end <= now || end <= start) throw new InvalidDataException("CRL not current");
        return end;
    }
    internal void Check(DateTimeOffset now)
    {
        for (int i = 0; i < paths.Length; i++)
        {
            var bytes = Read(paths[i]);
            _ = NextUpdate(bytes, now);
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), SHA256.HashData(initial[i])))
                throw new InvalidDataException("CRL publication changed; engine restart required");
        }
    }
}
