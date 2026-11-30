using System.Diagnostics;

internal static class ServerOwnedWindowsResources
{
    // Both roots are fixed by the verified uninstall context. The script never
    // selects a Windows resource by display name or prefix alone.
    private const string Script = """
        $ErrorActionPreference = 'Stop'
        $roots = @($env:KVP_MSI_INSTALL_ROOT, $env:KVP_MSI_DATA_ROOT)
        $remove = $env:KVP_MSI_REMOVE_RESOURCES -eq '1'
        function Test-OwnedPath([string] $value) {
            if ([string]::IsNullOrWhiteSpace($value)) { return $false }
            $expanded = [Environment]::ExpandEnvironmentVariables($value.Trim().Trim('"'))
            if ($expanded -notmatch '^[A-Za-z]:[\\/]' -or $expanded.Contains('~') -or $expanded.Contains('%')) { return $false }
            try { $full = [IO.Path]::GetFullPath($expanded) } catch { return $false }
            foreach ($root in $roots) {
                if ($full.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
            }
            return $false
        }
        function Test-OwnedAction($action) {
            $execute = [string] $action.Execute
            if (Test-OwnedPath $execute) { return $true }
            if ($execute.Trim('"') -notmatch '(?i)(^|\\)powershell(?:\.exe)?$') { return $false }
            $match = [regex]::Match([string] $action.Arguments, '(?i)(?:^|\s)-File\s+(?:"([^"]+)"|(\S+))(?:\s|$)')
            if (!$match.Success) { return $false }
            if ($match.Groups[1].Success) { return (Test-OwnedPath $match.Groups[1].Value) }
            return (Test-OwnedPath $match.Groups[2].Value)
        }
        function Get-OwnedTasks {
            foreach ($task in Get-ScheduledTask) {
                $actions = @($task.Actions)
                $owned = @($actions | Where-Object { Test-OwnedAction $_ })
                if ($owned.Count -eq 0) { continue }
                if ($owned.Count -ne $actions.Count) { throw 'Tache partagee avec un programme tiers' }
                $task
            }
        }
        function Get-OwnedRules {
            Get-NetFirewallApplicationFilter -PolicyStore PersistentStore |
            Where-Object { Test-OwnedPath $_.Program } |
            Get-NetFirewallRule
        }
        $tasks = @(Get-OwnedTasks)
        $rules = @(Get-OwnedRules)
        if ($remove) {
            foreach ($task in $tasks) {
                $task | Disable-ScheduledTask | Out-Null
                $current = Get-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName
                if ($current.State -eq 'Running') { $current | Stop-ScheduledTask }
                $task | Unregister-ScheduledTask -Confirm:$false
            }
            foreach ($rule in $rules) { $rule | Remove-NetFirewallRule -Confirm:$false }
            if (@(Get-OwnedTasks).Count -or @(Get-OwnedRules).Count) { throw 'Ressource serveur encore presente' }
        }
        """;

    internal static void Check(string root, string data) => Run(root, data, remove: false);
    internal static void Remove(string root, string data) => Run(root, data, remove: true);

    private static void Run(string root, string data, bool remove)
    {
        var executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string argument in new[] { "-NoProfile", "-NonInteractive", "-Command", Script })
            start.ArgumentList.Add(argument);
        start.Environment["KVP_MSI_INSTALL_ROOT"] = root;
        start.Environment["KVP_MSI_DATA_ROOT"] = data;
        start.Environment["KVP_MSI_REMOVE_RESOURCES"] = remove ? "1" : "0";
        using var process = Process.Start(start) ?? throw new IOException("Impossible d'inventorier les ressources Windows du serveur.");
        var output = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
        var errors = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(45000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("Inventaire ou retrait des tâches et règles de pare-feu non confirmé.");
        }
        output.GetAwaiter().GetResult();
        var error = errors.GetAwaiter().GetResult();
        if (process.ExitCode != 0)
            throw new InvalidOperationException(error.Contains("Tache partagee avec un programme tiers", StringComparison.Ordinal)
                ? "Une tâche Windows combine une action serveur et une action tierce."
                : "Inventaire ou retrait des tâches et règles de pare-feu du serveur non confirmé.");
    }
}
