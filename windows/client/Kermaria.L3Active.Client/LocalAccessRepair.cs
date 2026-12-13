using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Security.Principal;
using System.Windows;
using Kermaria.Configuration;

namespace Kermaria.L3Active.Client;

internal sealed partial class ActiveWindow
{
    bool accessDenied;
    static string AccessDeniedMessage => ClientLanguage.Text(
        "Votre compte Windows ne peut pas accéder au service local. Le rétablissement nécessite l’accord d’un administrateur.",
        "Your Windows account cannot access the local service. Restoring access requires administrator approval.");
    string DisplayState => accessDenied ? ClientLanguage.Text("Accès local refusé", "Local access denied")
        : currentState == "Unavailable" ? ClientLanguage.Text("Service indisponible", "Service unavailable")
        : ActiveProtocol.StateLabel(currentState);

    internal static bool IsAccessDenied(Exception error) => error is UnauthorizedAccessException
        or System.Security.SecurityException or Win32Exception { NativeErrorCode: 5 };

    private async Task RestoreLocalAccess()
    {
        if (busy || !accessDenied) return;
        busy = true;
        Render();
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath ?? throw new IOException())
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory
            };
            start.ArgumentList.Add("--restore-local-access");
            start.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            using var helper = Process.Start(start) ?? throw new IOException();
            await helper.WaitForExitAsync();
            if (helper.ExitCode is not (0 or 2))
                MessageBox.Show(this, helper.ExitCode == 3
                    ? ClientLanguage.Text("Une politique locale existe déjà. Demandez à l’administrateur de vérifier votre autorisation. Aucun droit n’a été modifié.",
                        "A local policy already exists. Ask your administrator to check your access. No rights were changed.")
                    : ClientLanguage.Text("Rétablissement non confirmé. Vérifiez le service et la politique locale.",
                        "Recovery was not confirmed. Check the service and local policy."), Title);
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223) { }
        catch (Exception error) when (IsServiceError(error) || error is InvalidOperationException)
        {
            MessageBox.Show(this, ClientLanguage.Text("Impossible de lancer l’assistant administrateur.",
                "Could not start the administrator prompt."), Title);
        }
        finally { busy = false; }
        await Refresh();
    }
}

internal static class LocalAccessRepair
{
    internal static int Run(string processId)
    {
        try
        {
            using var admin = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(admin).IsInRole(WindowsBuiltInRole.Administrator) ||
                !int.TryParse(processId, out int pid) || pid <= 0 || pid == Environment.ProcessId) return 1;

            // Resolve the original interactive account, never the alternate UAC account.
            using var source = Process.GetProcessById(pid);
            using var self = Process.GetCurrentProcess();
            if (self.SessionId == 0 || source.SessionId != self.SessionId ||
                Environment.ProcessPath is not { } path ||
                !string.Equals(source.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)) return 1;
            using var process = new ManagementObject($"Win32_Process.Handle='{pid}'");
            using var result = process.InvokeMethod("GetOwnerSid", null, null);
            if (result?["ReturnValue"] is not uint code || code != 0 || result["Sid"] is not string owner || source.HasExited)
                return 1;
            var sid = new SecurityIdentifier(owner);
            if (sid.AccountDomainSid is null) return 1;
            var account = sid.Translate(typeof(NTAccount)).Value;
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Client");
            var target = Path.Combine(root, "client-access.json");
            if (File.Exists(target)) return 3;
            var prompt = ClientLanguage.Text(
                $"Autoriser {account} à utiliser le client sur ce poste ?\n\nCette opération ne crée aucun profil et ne donne aucun droit de connexion VPN.",
                $"Allow {account} to use the client on this device?\n\nThis creates no profile and grants no VPN connection rights.");
            if (MessageBox.Show(prompt, "Kermaria VPN", MessageBoxButton.YesNo, MessageBoxImage.Question,
                MessageBoxResult.No) != MessageBoxResult.Yes) return 2;
            if (source.HasExited) return 1;
            StorageSecurity.EnsurePrivateDirectory(root, machineOwned: true);
            if (File.Exists(target) || Directory.EnumerateFileSystemEntries(root, ".msi-client-access-*").Any())
                return 3;
            ClientAccessFile.PublishNew(target, ClientAccessFile.ForAccount(sid));
            // An elevated read completes the old pipe instances so the services
            // reload the policy on the next connection. No service is restarted.
            // ClientInfo also probes the tray. The original process sends its own
            // heartbeat; the elevated account must never register on its behalf.
            ActivePipe.Send("ClientInfo").GetAwaiter().GetResult();
            return 0;
        }
        catch (Exception) { return 1; }
    }
}
