using System.Security.Cryptography;
using Kermaria.ProductionMigration;
try
{
    if (args.Length != 13 || args[0] != "--check") throw new InvalidDataException("Expected --check --receipt PATH --receipt-sha256 SHA --target NAME --edition client|server --version VERSION --package FILE");
    var values = new Dictionary<string,string>(StringComparer.Ordinal);
    for (int i = 1; i < args.Length; i += 2) if (!values.TryAdd(args[i],args[i+1])) throw new InvalidDataException("Duplicate argument");
    using var package = new FileStream(values["--package"],FileMode.Open,FileAccess.Read,FileShare.Read);
    string hash = Convert.ToHexString(SHA256.HashData(package));
    ProductionGuard.Verify(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash);
    Console.WriteLine("Production preflight GREEN; no service or data changed.");
}
catch(Exception error) { Console.Error.WriteLine("Production preflight NO-GO: "+error.GetType().Name); Environment.ExitCode=1; }
