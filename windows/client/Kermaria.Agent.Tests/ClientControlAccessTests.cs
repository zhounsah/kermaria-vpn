using System.Text.Json;
using Kermaria.Agent;
internal static class ClientControlAccessTests
{
    internal static void Run(){
        var machine=Guid.NewGuid();const string sid="S-1-5-21-1-2-3-1001";
        byte[] Config(Guid uuid,string[] users)=>JsonSerializer.SerializeToUtf8Bytes(new{schema="kermaria-client-control-v1",machineUuid=uuid,allowedUserSids=users});
        void Deny(Action work){try{work();}catch(Exception e)when(e is InvalidDataException or ArgumentException or System.Text.Json.JsonException){return;}throw new Exception("Politique locale acceptée à tort");}
        if(ClientControlAccess.Parse(Config(machine,[sid]),machine).Single()!=sid)throw new Exception("Compte configuré absent");
        var bound = ClientAccessFile.Serialize(new System.Security.Principal.SecurityIdentifier(sid), machine);
        var restored = ClientControlAccess.Parse(bound, machine);
        if (restored.Single() != sid || !ClientControlAccess.Allows(false,false,false,true,sid,restored)
            || ClientControlAccess.Allows(false,false,false,true,"S-1-5-21-1-2-3-1002",restored))
            throw new Exception("Le compte autorisé ne correspond pas au compte demandé.");
        Deny(() => ClientControlAccess.Parse(bound, Guid.NewGuid()));
        Deny(() => ClientAccessFile.Serialize(new System.Security.Principal.SecurityIdentifier(sid), Guid.Empty));
        Deny(() => ClientAccessFile.Serialize(new System.Security.Principal.SecurityIdentifier("S-1-5-18"), machine));
        Deny(()=>ClientControlAccess.Parse(Config(Guid.NewGuid(),[sid]),machine));
        Deny(()=>ClientControlAccess.Parse(Config(machine,[sid,sid]),machine));
        Deny(()=>ClientControlAccess.Parse(Config(machine,["S-1-1-0"]),machine));
        if(!ClientControlAccess.Allows(false,false,false,true,sid,[sid])||ClientControlAccess.Allows(false,false,true,true,sid,[sid])||ClientControlAccess.Allows(false,false,false,false,sid,[sid])||ClientControlAccess.Allows(false,false,false,true,"S-1-5-21-1-2-3-1002",[sid]))throw new Exception("Autorisation du compte local incorrecte");
        Console.WriteLine("PASS contrôle local : compte explicitement autorisé, UUID, refus réseau/anonyme/autre compte sur fixtures.");
    }
}
