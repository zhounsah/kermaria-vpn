using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
namespace Kermaria.QuicActive;
internal sealed record ActiveAdministration(string Schema,int Port,string ReadToken,string ControlToken,string JournalPath)
{
    internal static ActiveAdministration Load(string path)
    {
        Protection.Directory(Path.GetDirectoryName(path)!);Protection.File(path,true);
        byte[] bytes=System.IO.File.ReadAllBytes(path);if(bytes.Length is <=0 or >8192)throw new InvalidDataException("Configuration d'administration invalide");
        using var doc=JsonDocument.Parse(bytes);if(doc.RootElement.EnumerateObject().Select(p=>p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count()!=doc.RootElement.EnumerateObject().Count())throw new InvalidDataException("Configuration dupliquée");
        var c=doc.Deserialize<ActiveAdministration>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true})??throw new InvalidDataException();
        static bool Token(string? value)=>value is {Length:>=32 and <=256}&&value.All(ch=>ch is >' ' and <'\x7f');
        if(c.Schema!="kermaria-active-administration-v1"||c.Port is <1 or >65535||!Token(c.ReadToken)||!Token(c.ControlToken)||c.ReadToken==c.ControlToken||!Path.IsPathFullyQualified(c.JournalPath)||c.JournalPath.StartsWith(@"\\",StringComparison.Ordinal)||Path.GetFullPath(c.JournalPath)!=c.JournalPath)throw new InvalidDataException("Paramètres d'administration invalides");
        Protection.Directory(Path.GetDirectoryName(c.JournalPath)!);Protection.File(c.JournalPath,true);return c;
    }
    internal void Apply(System.Diagnostics.ProcessStartInfo process)
    {
        process.Environment["KVPN_ACTIVE_STATUS_PORT"]=Port.ToString(CultureInfo.InvariantCulture);
        process.Environment["KVPN_ACTIVE_STATUS_TOKEN"]=ReadToken;
        process.Environment["KVPN_ACTIVE_CONTROL_TOKEN"]=ControlToken;
        process.Environment["KVPN_ACTIVE_CONTROL_JOURNAL"]=JournalPath;
    }
}
