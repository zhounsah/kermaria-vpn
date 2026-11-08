using Kermaria.Update;

if (args.SequenceEqual(new[] { "--protocol" })) { Console.WriteLine(LabApply.Protocol); return; }
if (args.Length != 1 || args[0] is not ("--prepare" or "--apply" or "--reconcile" or "--auto")) throw new ArgumentException("Invocation --prepare, --apply, --auto ou --reconcile requise");
try { Console.WriteLine(LabApply.Run(args[0])); }
catch (Exception e)
{
    LabApply.RecordFailure(e);
    Console.Error.WriteLine($"Mise à jour refusée : {e.GetType().Name} (0x{e.HResult:X8})");
    Environment.ExitCode = 1;
}
