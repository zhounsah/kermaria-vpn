using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.FirstQualification;
using Kermaria.ServerTls;

try
{
    BenchAuthorization.RejectProduction(Environment.MachineName);
    if (args.Length is not (13 or 15) || args[0] is not ("--check" or "--run-server" or "--run-client")) throw new InvalidDataException("Expected operation and bound qualification receipt/package/target/edition/version");
    var values = new Dictionary<string,string>(StringComparer.Ordinal);
    for (int i = 1; i < args.Length; i += 2) if (!new[] { "--receipt", "--receipt-sha256", "--package", "--target", "--edition", "--version", "--phase" }.Contains(args[i]) || !values.TryAdd(args[i], args[i + 1])) throw new InvalidDataException("Unknown or duplicate argument");
    if (values["--version"] != "1.0.0" || values.TryGetValue("--phase", out var phase) && phase != "install") throw new InvalidDataException("Only first qualification installation phase supported");
    var verified = RuntimeVerification.Verify(values["--receipt"], values["--receipt-sha256"], values["--package"], values["--target"], values["--edition"]);
    using var receipt = verified.Receipt;
    var decision = verified.Decision;
    if (args[0] == "--check" && decision.Purpose != "components") throw new InvalidDataException("MSI/component check requires a component authorization, never a data receipt");
    Console.WriteLine(JsonSerializer.Serialize(decision));
    if (decision.Missing.Length != 0) { Environment.ExitCode = 2; return; }
    if (args[0] == "--check") return;
    if (decision.Purpose != "data") throw new InvalidDataException("Component authorization cannot start VPN data");
    if ((args[0] == "--run-server") != (decision.Role == "server")) throw new InvalidDataException("Role/operation mismatch");
    using var actor = System.Security.Principal.WindowsIdentity.GetCurrent();
    if (!actor.IsSystem) throw new InvalidDataException("Data qualification requires the authorized LocalSystem context");
    if (args[0] == "--run-client")
    {
        var inspector = receipt.RootElement.GetProperty("policyInspectorWorkload");
        string inspectExe = inspector.GetProperty("executable").GetString() ?? "";
        if (Path.GetFileName(inspectExe) != "kvp-server-tls-windows.exe") throw new InvalidDataException("Real read-only policy inspector required");
        RuntimeVerification.Protected(inspectExe);
        using var inspectBinary = new FileStream(inspectExe, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(inspectBinary)), inspector.GetProperty("executableSha256").GetString(), StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Inspector hash mismatch");
        UpdatePackageAuthenticode.Verify(inspectExe, inspectBinary, RuntimeVerification.CodeSignerSha256);
        string inspectConfig = RuntimeVerification.BoundPublicFile(inspector, "configuration", "configurationSha256");
        using var publicConfig = JsonDocument.Parse(File.ReadAllBytes(inspectConfig));
        RuntimeVerification.RequireDataPolicy(receipt.RootElement, publicConfig.RootElement, requireExistingJournal:false);
        await RuntimeVerification.InspectPolicyAsync(inspectExe, inspectConfig);
        await QualificationClient.RunAsync(receipt.RootElement);
        return;
    }
    var workload = receipt.RootElement.GetProperty("serverWorkload");
    string executable = workload.GetProperty("executable").GetString() ?? "";
    if (Path.GetFileName(executable) != "kvp-server-tls-windows.exe") throw new InvalidDataException("Only the real TLS/CNG qualification component is permitted");
    string configPath = RuntimeVerification.BoundPublicFile(workload, "configuration", "configurationSha256");
    using var config = JsonDocument.Parse(File.ReadAllBytes(configPath)); BenchAuthorization.Unique(config.RootElement);
    var target = receipt.RootElement.GetProperty("target");
    if (config.RootElement.GetProperty("mode").GetString() != "ACTIVE_CANDIDATE" || config.RootElement.GetProperty("port").GetInt32() != 9443 ||
        !target.GetProperty("guestIpv4Addresses").EnumerateArray().Any(x => x.GetString() == config.RootElement.GetProperty("bind_ip").GetString()) ||
        !config.RootElement.GetProperty("allowed_peers").EnumerateArray().Select(x => x.GetString()).SequenceEqual(new[] { target.GetProperty("peerIpv4Address").GetString() }))
        throw new InvalidDataException("Real engine endpoint/peers differ from isolated authorization");
    if (config.RootElement.TryGetProperty("administration", out var administration) && administration.ValueKind != JsonValueKind.Null)
        throw new InvalidDataException("First data qualification does not authorize an administrative listener or journal");
    RuntimeVerification.RequireDataPolicy(receipt.RootElement, config.RootElement);
    RuntimeVerification.Protected(executable);
    using var binary = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (!string.Equals(Convert.ToHexString(SHA256.HashData(binary)), workload.GetProperty("executableSha256").GetString(), StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Engine hash changed");
    UpdatePackageAuthenticode.Verify(executable, binary, RuntimeVerification.CodeSignerSha256);
    await RuntimeVerification.InspectPolicyAsync(executable, configPath);
    var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true };
    info.ArgumentList.Add("--run"); info.ArgumentList.Add(configPath);
    using var job = Job.Create(); using var child = Process.Start(info) ?? throw new IOException("TLS engine did not start");
    try { Job.Assign(job, child); } catch { child.Kill(true); throw; }
    // The real engine verifies its genuine policy before CNG/TLS admission.
    // No READY/Connected response is manufactured by this controller.
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(120));
    try
    {
        while (!child.HasExited)
        {
            await Task.Delay(2000, deadline.Token);
            using var fresh = RuntimeVerification.Verify(values["--receipt"], values["--receipt-sha256"], values["--package"], values["--target"], values["--edition"]).Receipt;
        }
    }
    catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
    finally { if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync(); } }
    Console.WriteLine("Isolated engine observation ended; native IP/TCP/UDP qualification remains separately observed, production GO=false");
}
catch (Exception error) { Console.Error.WriteLine("FIRST_QUALIFICATION_NO_GO: " + error.GetType().Name + ": " + error.Message); Environment.ExitCode = 1; }
