using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

internal static class ClientControlAccess
{
    internal static bool Allows(bool system,bool admin,bool network,bool authenticated,string? sid,IReadOnlyList<string> users) =>
        !network&&(system||admin||(authenticated&&sid is not null&&users.Contains(sid,StringComparer.Ordinal)));
    private sealed record Configuration(string Schema,Guid MachineUuid,string[] AllowedUserSids);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true,MaxDepth=3};
    internal static string[] Parse(byte[] bytes,Guid machine)
    {
        if(bytes.Length is 0 or >32768)throw new InvalidDataException("Politique de contrôle locale invalide");
        using var doc=JsonDocument.Parse(bytes);PilotProfilesLab.ValidateUnique(doc.RootElement);
        var c=doc.Deserialize<Configuration>(Json)??throw new InvalidDataException();
        if(c.Schema!="kermaria-client-control-v1"||machine==Guid.Empty||c.MachineUuid!=machine||c.AllowedUserSids is null||c.AllowedUserSids.Length>128||c.AllowedUserSids.Distinct(StringComparer.Ordinal).Count()!=c.AllowedUserSids.Length)
            throw new InvalidDataException("Politique locale non liée à ce poste");
        foreach(var value in c.AllowedUserSids){var sid=new SecurityIdentifier(value);if(sid.Value!=value||sid.AccountDomainSid is null)throw new InvalidDataException("SID de compte Windows requis");}
        return c.AllowedUserSids;
    }
    internal static string[] Load()
    {
        string path=Path.Combine(L3ActiveProfiles.DirectoryPath,"client-access.json");
        if(!File.Exists(path))return [];
        var file=new FileInfo(path);PilotProfilesLab.CheckDirectory(file.Directory!);PilotProfilesLab.CheckAcl(file.GetAccessControl());L3ServiceLab.RequireDacl(file.GetAccessControl());
        if((file.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Politique redirigée");
        using var search=new System.Management.ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");using var rows=search.Get();
        var ids=rows.Cast<System.Management.ManagementObject>().Select(r=>Guid.Parse((string)r["UUID"])).ToArray();
        if(ids.Length!=1)throw new InvalidDataException("Identité machine ambiguë");
        return Parse(File.ReadAllBytes(path),ids[0]);
    }
}
