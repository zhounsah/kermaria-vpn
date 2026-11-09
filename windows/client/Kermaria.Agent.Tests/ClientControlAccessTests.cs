using System.Text.Json;
using Kermaria.Agent;
internal static class ClientControlAccessTests
{
    internal static void Run(){
        var machine=Guid.NewGuid();const string sid="S-1-5-21-1-2-3-1001";
        byte[] Config(Guid uuid,string[] users)=>JsonSerializer.SerializeToUtf8Bytes(new{schema="kermaria-client-control-v1",machineUuid=uuid,allowedUserSids=users});
        void Deny(Action work){try{work();}catch(Exception e)when(e is InvalidDataException or ArgumentException or System.Text.Json.JsonException){return;}throw new Exception("Politique locale acceptée à tort");}
        if(ClientControlAccess.Parse(Config(machine,[sid]),machine).Single()!=sid)throw new Exception("Compte configuré absent");
        Deny(()=>ClientControlAccess.Parse(Config(Guid.NewGuid(),[sid]),machine));
        Deny(()=>ClientControlAccess.Parse(Config(machine,[sid,sid]),machine));
        Deny(()=>ClientControlAccess.Parse(Config(machine,["S-1-1-0"]),machine));
        if(!ClientControlAccess.Allows(false,false,false,true,sid,[sid])||ClientControlAccess.Allows(false,false,true,true,sid,[sid])||ClientControlAccess.Allows(false,false,false,false,sid,[sid])||ClientControlAccess.Allows(false,false,false,true,"S-1-5-21-1-2-3-1002",[sid]))throw new Exception("Autorisation du compte local incorrecte");
        Console.WriteLine("PASS contrôle local : compte explicitement autorisé, UUID, refus réseau/anonyme/autre compte sur fixtures.");
    }
}
