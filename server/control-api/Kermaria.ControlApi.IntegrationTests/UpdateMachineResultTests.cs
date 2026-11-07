using System.Text;
using System.Text.Json;

public static class UpdateMachineResultTests
{
    public static void Run()
    {
        static void Reject(Action action) { try { action(); } catch (InvalidDataException) { return; } throw new Exception("Résultat invalide accepté."); }
        var eventId = Guid.NewGuid().ToString("D");
        var data = new UpdateMachineResult(Guid.NewGuid().ToString("D"), 7, eventId, "failed", "0.1.0-rc.2");
        byte[] Encode(UpdateMachineResult value) => JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (UpdateMachineResultContract.Parse(Encode(data), eventId) != data) throw new Exception("Résultat valide refusé.");
        Reject(() => UpdateMachineResultContract.Parse(Encode(data), Guid.NewGuid().ToString("D")));
        Reject(() => UpdateMachineResultContract.Parse(Encode(data with { Sequence = 0 }), eventId));
        Reject(() => UpdateMachineResultContract.Parse(Encode(data with { State = "connected" }), eventId));
        Reject(() => UpdateMachineResultContract.Parse(Encoding.UTF8.GetBytes("{\"eventId\":\"x\",\"eventId\":\"y\"}"), eventId));
        Console.WriteLine("Contrat résultat machine : tests locaux OK, sans émission ni stockage.");
    }
}
