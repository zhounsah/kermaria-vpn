using Kermaria.Update;

if (args.SequenceEqual(new[] { "--protocol" })) { Console.WriteLine(LabApply.Protocol); return; }
if (args.Length != 1 || args[0] is not ("--prepare" or "--apply" or "--reconcile" or "--auto")) throw new ArgumentException("Invocation --prepare, --apply, --auto ou --reconcile requise");
try { Console.WriteLine(LabApply.Run(args[0])); }
catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException)
{ Console.Error.WriteLine("Mise à jour LAB_ONLY refusée : " + e.Message); Environment.ExitCode = 1; }
