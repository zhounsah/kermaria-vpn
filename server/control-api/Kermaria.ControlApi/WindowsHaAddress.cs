using System.Diagnostics;
using System.Text;
using Kermaria.Configuration;
using Kermaria.ServerProduction;

internal static class WindowsHaAddress
{
    internal static async Task<IngressVipPresence> Observe(CommercialIngressVip settings, CancellationToken stop) =>
        await ExecuteVip(settings, "observe", stop);

    internal static async Task Assign(CommercialIngressVip settings, CancellationToken stop)
    {
        if (await ExecuteVip(settings, "assign", stop) != IngressVipPresence.Present)
            throw new InvalidOperationException("Ingress VIP assignment unconfirmed.");
    }

    internal static async Task Withdraw(CommercialIngressVip settings, CancellationToken stop)
    {
        if (await ExecuteVip(settings, "withdraw", stop) != IngressVipPresence.Absent)
            throw new InvalidOperationException("Ingress VIP withdrawal unconfirmed.");
    }

    private static async Task<IngressVipPresence> ExecuteVip(CommercialIngressVip settings, string action, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Validate();
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        // Only validated canonical IPv4, numeric prefix, GUID and fixed actions are interpolated.
        string script = $$"""
            $ErrorActionPreference = 'Stop'
            $address = '{{settings.ServiceAddress}}'
            $interfaceId = [guid]'{{settings.InterfaceId:D}}'
            $prefix = {{settings.PrefixLength}}
            $action = '{{action}}'
            function Read-State([bool]$allowUnusable = $false) {
                $persistent = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore PersistentStore | Where-Object { $_.IPAddress -eq $address })
                $active = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.IPAddress -eq $address })
                if ($persistent.Count -ne 0) { return 'Conflict' }
                if ($active.Count -eq 0) { return 'Absent' }
                if ($active.Count -ne 1) { return 'Conflict' }
                $adapter = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $interfaceId })
                if ($adapter.Count -ne 1) { return 'Conflict' }
                $index = $adapter[0].ifIndex
                $interface = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4)
                if ($interface.Count -ne 1 -or $interface[0].Dhcp -ne 'Disabled' -or
                    $active[0].InterfaceIndex -ne $index -or $active[0].PrefixLength -ne $prefix -or
                    -not $active[0].SkipAsSource -or $active[0].PrefixOrigin -ne 'Manual' -or
                    (-not $allowUnusable -and $active[0].AddressState -ne 'Preferred')) { return 'Conflict' }
                return 'Present'
            }
            $state = Read-State ($action -eq 'withdraw')
            if ($action -eq 'observe') { [Console]::WriteLine($state); exit }
            if ($state -eq 'Conflict') { throw 'Ingress VIP conflicts with existing configuration' }
            if ($action -eq 'withdraw') {
                if ($state -eq 'Present') {
                    # Re-select the exact alias and re-check before removing it.
                    $adapter = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $interfaceId })
                    if ($adapter.Count -ne 1 -or (Read-State $true) -ne 'Present') { throw 'Ingress VIP changed' }
                    $entry = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.IPAddress -eq $address })
                    if ($entry.Count -ne 1 -or $entry[0].InterfaceIndex -ne $adapter[0].ifIndex -or
                        $entry[0].PrefixLength -ne $prefix -or -not $entry[0].SkipAsSource -or
                        $entry[0].PrefixOrigin -ne 'Manual') { throw 'Ingress VIP changed' }
                    $entry[0] | Remove-NetIPAddress -Confirm:$false
                }
                if ((Read-State) -ne 'Absent') { throw 'Ingress VIP withdrawal unconfirmed' }
                [Console]::WriteLine('Absent'); exit
            }
            if ($state -eq 'Absent') {
                $adapter = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $interfaceId })
                if ($adapter.Count -ne 1) { throw 'Ingress interface unavailable' }
                $interface = @(Get-NetIPInterface -InterfaceIndex $adapter[0].ifIndex -AddressFamily IPv4)
                if ($interface.Count -ne 1 -or $interface[0].Dhcp -ne 'Disabled' -or (Read-State) -ne 'Absent') { throw 'Ingress interface is not static or VIP changed' }
                New-NetIPAddress -InterfaceIndex $adapter[0].ifIndex -IPAddress $address -PrefixLength $prefix -AddressFamily IPv4 -SkipAsSource $true -PolicyStore ActiveStore | Out-Null
            }
            for ($i = 0; $i -lt 16; $i++) {
                if ((Read-State) -eq 'Present') { [Console]::WriteLine('Present'); exit }
                Start-Sleep -Milliseconds 250
            }
            throw 'Ingress VIP assignment unconfirmed'
            """;
        string output = await RunScript(script, stop);
        return output switch
        {
            "Absent" => IngressVipPresence.Absent,
            "Present" => IngressVipPresence.Present,
            "Conflict" => IngressVipPresence.Conflict,
            _ => throw new InvalidOperationException("Ingress VIP observation unavailable.")
        };
    }

    internal static Task<bool> IsAbsent(WindowsHaSettings settings, CancellationToken stop) =>
        Execute(settings, "observe", stop);

    internal static async Task Assign(WindowsHaSettings settings, CancellationToken stop)
    {
        if (!await Execute(settings, "assign", stop)) throw new InvalidOperationException("Service address unavailable");
    }

    internal static async Task Withdraw(WindowsHaSettings settings, CancellationToken stop)
    {
        if (!await Execute(settings, "withdraw", stop)) throw new InvalidOperationException("Service address withdrawal unconfirmed");
    }

    private static async Task<bool> Execute(WindowsHaSettings settings, string action, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        // All interpolated values are validated IPv4/GUID/numeric values or a fixed operation.
        string script = $$"""
            $ErrorActionPreference = 'Stop'
            $address = '{{settings.ServiceAddress}}'
            $interfaceId = [guid]'{{settings.InterfaceId:D}}'
            $prefix = {{settings.PrefixLength}}
            $action = '{{action}}'
            $persistent = @(Get-NetIPAddress -PolicyStore PersistentStore |
                Where-Object { $_.IPAddress -eq $address })
            if ($persistent.Count) { throw 'Service address is persistent' }
            $active = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
                Where-Object { $_.IPAddress -eq $address })
            if ($action -eq 'observe') {
                if ($active.Count -eq 0) { [Console]::WriteLine('verified') }
                exit
            }

            $adapter = @(Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $interfaceId })
            if ($adapter.Count -ne 1) { throw 'Service interface not found' }
            $index = $adapter[0].ifIndex
            $interface = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4
            if ($interface.Dhcp -ne 'Disabled') { throw 'Service interface requires static IPv4 configuration' }
            if ($active.Count -gt 1 -or ($active.Count -eq 1 -and
                ($active[0].InterfaceIndex -ne $index -or $active[0].PrefixLength -ne $prefix -or
                 -not $active[0].SkipAsSource -or $active[0].PrefixOrigin -ne 'Manual'))) {
                throw 'Service address is not the designated IPv4 alias'
            }
            if ($action -eq 'withdraw') {
                if ($active.Count) { $active[0] | Remove-NetIPAddress -Confirm:$false }
                if (@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
                    Where-Object IPAddress -EQ $address).Count -eq 0) { [Console]::WriteLine('verified') }
                exit
            }
            if ($active.Count -eq 0) {
                New-NetIPAddress -InterfaceIndex $index -IPAddress $address -PrefixLength $prefix -AddressFamily IPv4 -SkipAsSource $true -PolicyStore ActiveStore | Out-Null
            }
            for ($i = 0; $i -lt 16; $i++) {
                $entry = @(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore ActiveStore |
                    Where-Object IPAddress -EQ $address)
                if ($entry.Count -eq 1 -and $entry[0].InterfaceIndex -eq $index -and $entry[0].AddressState -eq 'Preferred') {
                    [Console]::WriteLine('verified')
                    exit
                }
                if ($entry.AddressState -contains 'Duplicate') { break }
                Start-Sleep -Milliseconds 250
            }
            """;
        return await RunScript(script, stop) == "verified";
    }

    private static async Task<string> RunScript(string script, CancellationToken stop)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Windows network observation unavailable");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            await stderr;
            if (process.ExitCode != 0) return "";
            return (await stdout).Trim();
        }
        finally
        {
            if (!process.HasExited)
            {
                try { process.Kill(); }
                finally { await process.WaitForExitAsync(CancellationToken.None); }
            }
        }
    }
}
