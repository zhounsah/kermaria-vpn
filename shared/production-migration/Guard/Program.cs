using System.Security.Cryptography;
using Kermaria.ProductionMigration;
try
{
    var (values, phase) = GuardArguments.Parse(args);
    using var package = new FileStream(values["--package"],FileMode.Open,FileAccess.Read,FileShare.Read);
    string hash = Convert.ToHexString(SHA256.HashData(package));
    if(phase is GuardPhase.Repair or GuardPhase.Uninstall) ProductionGuard.VerifyMaintenance(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash,phase,values["--product-code"]);
    else if(values.TryGetValue("--endpoint-port",out var port)) ProductionGuard.VerifyEndpoint(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash,int.Parse(port),phase);
    else ProductionGuard.Verify(values["--receipt"],values["--receipt-sha256"],values["--target"],values["--edition"],values["--version"],hash,phase);
    Console.WriteLine($"Production guard {phase}: receipt and local invariants verified; tunnel operation not attested.");
}
catch(Exception error) { Console.Error.WriteLine("Production preflight NO-GO: "+error.GetType().Name); Environment.ExitCode=1; }

internal static class GuardArguments
{
    internal static (Dictionary<string,string> Values, GuardPhase Phase) Parse(string[] args)
    {
        if (args.Length is not (13 or 15 or 17 or 19 or 21 or 23) || args[0] != "--check")
            throw new InvalidDataException("Expected --check --receipt PATH --receipt-sha256 SHA --target NAME --edition client|server --version VERSION --package FILE [--phase install|runtime|repair|uninstall]");
        string[] required = ["--receipt", "--receipt-sha256", "--target", "--edition", "--version", "--package"];
        var values = new Dictionary<string,string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i += 2)
            if ((!required.Contains(args[i], StringComparer.Ordinal) && args[i] != "--phase" && args[i] != "--endpoint-port" && args[i] != "--product-code" && args[i] != "--reinstall" && args[i] != "--remove") || (string.IsNullOrWhiteSpace(args[i+1]) && args[i] is not ("--reinstall" or "--remove")) || !values.TryAdd(args[i],args[i+1]))
                throw new InvalidDataException("Unknown, duplicate or empty argument");
        if (required.Any(name => !values.ContainsKey(name))) throw new InvalidDataException("Missing argument");
        if(values.TryGetValue("--endpoint-port",out var endpoint)&&(!ushort.TryParse(endpoint,out var parsedPort)||parsedPort==0))throw new InvalidDataException("Actual endpoint port invalid");
        if(values["--edition"]=="server"&&!values.ContainsKey("--endpoint-port"))throw new InvalidDataException("Actual server endpoint port required");
        GuardPhase phase = !values.TryGetValue("--phase", out string? supplied) ? GuardPhase.Runtime : supplied switch
        {
            "install" => GuardPhase.Install,
            "runtime" => GuardPhase.Runtime,
            "repair" => GuardPhase.Repair,
            "uninstall" => GuardPhase.Uninstall,
            _ => throw new InvalidDataException("Invalid phase")
        };
        bool maintenance = phase is GuardPhase.Repair or GuardPhase.Uninstall;
        if (maintenance && (values["--edition"] != "client" || !values.TryGetValue("--product-code", out var product) || !Guid.TryParseExact(product, "B", out _)) ||
            !maintenance && values.ContainsKey("--product-code")) throw new InvalidDataException("Transaction product code invalid");
        if (maintenance)
        {
            if (!values.TryGetValue("--reinstall", out var reinstall) || !values.TryGetValue("--remove", out var remove) ||
                phase == GuardPhase.Repair && (!string.Equals(reinstall, "ALL", StringComparison.OrdinalIgnoreCase) || remove.Length != 0) ||
                phase == GuardPhase.Uninstall && (reinstall.Length != 0 || !string.Equals(remove, "ALL", StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("MSI transaction is not the authorized maintenance operation");
        }
        else if (values.ContainsKey("--reinstall") || values.ContainsKey("--remove")) throw new InvalidDataException("Unexpected maintenance transaction properties");
        return (values, phase);
    }
}
