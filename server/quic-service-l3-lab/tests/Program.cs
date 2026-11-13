using System.Security.Cryptography;
using System.Text;
using Kermaria.QuicLab;

var payload = Encoding.UTF8.GetBytes("fixture-binary");
var hash = Convert.ToHexString(SHA256.HashData(payload));
var valid = $$"""{"schema":"kermaria-quic-l3-service-v1","mode":"LAB_ONLY","binarySha256":"{{hash}}","organization":"org-lab","listeners":["198.18.10.1:12345"],"allowedPeers":["198.18.10.2"],"shutdownSeconds":5}""";
RelayConfig Parse(string json) => RelayConfig.Parse(Encoding.UTF8.GetBytes(json));
void Refuse(string json) { try { Parse(json); throw new Exception("Acceptation inattendue : " + json); } catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException) { } }
var config = Parse(valid);
config.VerifyBinary(new MemoryStream(payload));
try { config.VerifyBinary(new MemoryStream([1])); throw new Exception("Empreinte incorrecte acceptée."); } catch (InvalidDataException) { }
Refuse("{}");
Refuse(valid.Replace("LAB_ONLY", "PROD"));
Refuse(valid.Replace(hash, "1234"));
Refuse(valid.Replace("198.18.10.1:12345", "0.0.0.0:12345"));
Refuse(valid.Replace("198.18.10.1:12345", "198.18.10.1:0"));
Refuse(valid.Replace("[\"198.18.10.2\"]", "[]"));
Refuse(valid.Replace("\"shutdownSeconds\":5", "\"shutdownSeconds\":0"));
Refuse(valid.Replace("\"shutdownSeconds\":5", "\"shutdownSeconds\":31"));
Refuse(valid.Replace("\"mode\":\"LAB_ONLY\"", "\"mode\":\"LAB_ONLY\",\"MODE\":\"LAB_ONLY\""));
Refuse(valid.Replace("\"mode\":\"LAB_ONLY\"", "\"mode\":\"LAB_ONLY\",\"unknown\":1"));
Refuse(valid.Replace("\"198.18.10.2\"", "\"198.18.10.2\",\"198.18.10.2\""));
Refuse(valid.Replace("\"198.18.10.1:12345\"", "\"198.18.10.1:12345\",\"198.18.10.1:12345\""));
foreach (var address in new[] { "127.0.0.1", "198.17.255.255", "198.20.0.0", "192.168.1.1", "::1", "::ffff:198.18.10.1" })
{
    var endpoint = address.Contains(':') ? $"[{address}]:12345" : $"{address}:12345";
    Refuse(valid.Replace("198.18.10.1:12345", endpoint));
    Refuse(valid.Replace("198.18.10.2", address));
}
Parse(valid.Replace("198.18.10.1", "198.18.0.1").Replace("198.18.10.2", "198.19.255.254"));
var two = valid.Replace("\"198.18.10.1:12345\"", "\"198.18.10.1:12345\",\"198.19.20.1:23456\"")
    .Replace("\"198.18.10.2\"", "\"198.18.10.2\",\"198.19.20.2\"");
Parse(two);
Refuse(two.Replace("198.19.20.1:23456", "198.18.10.3:23456"));
Refuse(two.Replace(",\"198.19.20.2\"", ""));
Refuse(two.Replace("198.19.20.2", "198.19.21.2"));
Refuse(two.Replace("\"198.19.20.2\"", "\"198.19.20.2\",\"198.18.11.2\""));
var pipe = new MemoryStream();
var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
bool terminated = false;
var stop = ShutdownProtocol.StopAsync(pipe, exited.Task, drained.Task, () => terminated = true, TimeSpan.FromSeconds(2), CancellationToken.None);
if (!pipe.ToArray().SequenceEqual(new byte[] { 1 }) || terminated || stop.IsCompleted) throw new Exception("Commande ou attente d'arrêt incorrecte.");
exited.SetResult();
await Task.Yield();
if (stop.IsCompleted || terminated) throw new Exception("Le drainage des journaux n'a pas été attendu.");
drained.SetResult();
await stop;
if (terminated) throw new Exception("Repli déclenché malgré un arrêt réussi.");
terminated = false;
try
{
    await ShutdownProtocol.StopAsync(new MemoryStream(), new TaskCompletionSource().Task, Task.CompletedTask,
        () => terminated = true, TimeSpan.FromMilliseconds(30), CancellationToken.None);
    throw new Exception("Délai dépassé accepté.");
}
catch (OperationCanceledException) { }
if (!terminated) throw new Exception("Repli absent après délai.");
terminated = false;
try
{
    await ShutdownProtocol.StopAsync(new FailingStream(), Task.CompletedTask, Task.CompletedTask,
        () => terminated = true, TimeSpan.FromSeconds(1), CancellationToken.None);
    throw new Exception("Écriture défaillante acceptée.");
}
catch (IOException) { }
if (!terminated) throw new Exception("Repli absent après échec d'écriture.");
terminated = false;
try
{
    await ShutdownProtocol.StopAsync(new MemoryStream(), Task.FromException(new InvalidOperationException("code de sortie")), Task.CompletedTask,
        () => terminated = true, TimeSpan.FromSeconds(1), CancellationToken.None);
    throw new Exception("Échec du relais accepté.");
}
catch (InvalidOperationException e) when (e.Message == "code de sortie") { }
if (!terminated) throw new Exception("Repli absent après échec du relais.");
Console.WriteLine("PASS : configuration, empreinte et arrêt sur doubles.");

sealed class FailingStream : MemoryStream
{
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromException(new IOException("fixture"));
}
