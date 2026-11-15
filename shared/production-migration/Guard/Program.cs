using System.Security.Cryptography;
using Kermaria.ProductionMigration;
try
{
    var (values, phase) = GuardArguments.Parse(args);
    using var package = new FileStream(values["--package"],FileMode.Open,FileAccess.Read,FileShare.Read);
    string hash = Convert.ToHexString(SHA256.HashData(package));
    if(values.TryGetValue("--endpoint-port",out var port)) ProductionGuard.VerifyEndpoint(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash,int.Parse(port),phase);
    else ProductionGuard.Verify(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash,phase);
    Console.WriteLine($"Production guard {phase}: receipt and local invariants verified; tunnel operation not attested.");
}
catch(Exception error) { Console.Error.WriteLine("Production preflight NO-GO: "+error.GetType().Name); Environment.ExitCode=1; }

internal static class GuardArguments
{
    internal static (Dictionary<string,string> Values, GuardPhase Phase) Parse(string[] args)
    {
        if (args.Length is not (13 or 15 or 17) || args[0] != "--check")
            throw new InvalidDataException("Expected --check --receipt PATH --receipt-sha256 SHA --target NAME --edition client|server --version VERSION --package FILE [--phase install|runtime]");
        string[] required = ["--receipt", "--receipt-sha256", "--target", "--edition", "--version", "--package"];
        var values = new Dictionary<string,string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i += 2)
            if ((!required.Contains(args[i], StringComparer.Ordinal) && args[i] != "--phase" && args[i] != "--endpoint-port") || string.IsNullOrWhiteSpace(args[i+1]) || !values.TryAdd(args[i],args[i+1]))
                throw new InvalidDataException("Unknown, duplicate or empty argument");
        if (required.Any(name => !values.ContainsKey(name))) throw new InvalidDataException("Missing argument");
        if(values.TryGetValue("--endpoint-port",out var endpoint)&&(!ushort.TryParse(endpoint,out var parsedPort)||parsedPort==0))throw new InvalidDataException("Actual endpoint port invalid");
        if(values["--edition"]=="server"&&!values.ContainsKey("--endpoint-port"))throw new InvalidDataException("Actual server endpoint port required");
        GuardPhase phase = !values.TryGetValue("--phase", out string? supplied) ? GuardPhase.Runtime : supplied switch
        {
            "install" => GuardPhase.Install,
            "runtime" => GuardPhase.Runtime,
            _ => throw new InvalidDataException("Invalid phase")
        };
        return (values, phase);
    }
}
