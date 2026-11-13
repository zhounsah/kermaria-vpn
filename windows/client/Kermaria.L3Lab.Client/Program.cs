using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.L3Lab.Client;

internal sealed record Response(int Version, string Mode, string State, string Result);
internal static class LabPipe
{
    const PipeAccessRights Rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes |
        PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    static void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid)) throw new IOException("Identité du service inconnue");
        var process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new IOException("Processus du service inaccessible");
        try
        {
            if (!OpenProcessToken(process, 8, out var token)) throw new IOException("Jeton du service inaccessible");
            try { using var identity = new WindowsIdentity(token); if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new IOException("Service non fiable"); }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(process); }
    }
    static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        byte[] buffer = new byte[1025];
        for (int i = 0; i < buffer.Length; i++)
        {
            if (await stream.ReadAsync(buffer.AsMemory(i, 1), token) != 1) throw new EndOfStreamException();
            if (buffer[i] == 10) return new UTF8Encoding(false, true).GetString(buffer, 0, i);
        }
        throw new InvalidDataException("Réponse trop longue");
    }
    internal static async Task<Response> Send(string operation)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        await using var pipe = new NamedPipeClientStream(".", "KermariaVpnL3LabControlV1", Rights,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None);
        await pipe.ConnectAsync(timeout.Token); VerifyServer(pipe);
        string challenge = await ReadLine(pipe, timeout.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Défi invalide");
        string request = JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation }) + "\n";
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(request), timeout.Token);
        var response = JsonSerializer.Deserialize<Response>(await ReadLine(pipe, timeout.Token));
        if (response is null || response.Version != 1 || response.Mode != "LAB_ONLY" ||
            response.State is not ("Idle" or "Connecting" or "Connected" or "Disconnecting" or "Faulted") ||
            response.Result is not ("accepted" or "conflict")) throw new InvalidDataException("Réponse invalide");
        return response;
    }
}

internal sealed class LabWindow : Window
{
    private readonly TextBlock state = new() { FontSize = 20, Margin = new Thickness(0, 18, 0, 12), Text = "Service indisponible" };
    private readonly TextBlock detail = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button connect = new() { Content = "Connecter", MinWidth = 120, Margin = new Thickness(0, 16, 10, 0) };
    private readonly Button disconnect = new() { Content = "Déconnecter", MinWidth = 120, Margin = new Thickness(0, 16, 0, 0) };
    private bool busy;
    internal LabWindow()
    {
        Title = "Kermaria VPN — laboratoire L3"; Width = 510; Height = 265; MinWidth = 440; MinHeight = 240;
        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = "LAB_ONLY — contrôle local", FontSize = 24, FontWeight = FontWeights.SemiBold });
        panel.Children.Add(state); panel.Children.Add(detail);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal }; buttons.Children.Add(connect); buttons.Children.Add(disconnect); panel.Children.Add(buttons); Content = panel;
        connect.Click += async (_, _) => await Update("Connect"); disconnect.Click += async (_, _) => await Update("Disconnect");
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) }; timer.Tick += async (_, _) => await Update("Status");
        Loaded += async (_, _) => { timer.Start(); await Update("Status"); }; Closed += (_, _) => timer.Stop();
    }
    private async Task Update(string operation)
    {
        if (busy) return; busy = true; connect.IsEnabled = disconnect.IsEnabled = false;
        try
        {
            var result = await LabPipe.Send(operation);
            state.Text = result.State switch { "Idle" => "Au repos", "Connecting" => "Connexion en cours", "Connected" => "Connecté — laboratoire", "Disconnecting" => "Déconnexion en cours", _ => "Échec de la session" };
            detail.Text = result.Result == "conflict" ? "Une session est déjà active ou en cours de fermeture." : "L’état connecté confirme l’admission et l’ouverture Wintun, pas un trafic de bout en bout.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException or JsonException or InvalidDataException or System.ComponentModel.Win32Exception)
        { state.Text = "Service indisponible"; detail.Text = "Vérifiez le service LAB_ONLY et lancez cette fenêtre avec un jeton administrateur élevé."; }
        finally { busy = false; connect.IsEnabled = disconnect.IsEnabled = true; }
    }
}

internal static class Program
{
    [STAThread] static void Main() { var app = new Application(); app.Run(new LabWindow()); }
}
