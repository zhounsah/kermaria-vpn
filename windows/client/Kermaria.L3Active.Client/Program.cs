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

namespace Kermaria.L3Active.Client;

internal static class ActivePipe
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
        byte[] buffer = new byte[65537];
        for (int i = 0; i < buffer.Length; i++)
        {
            if (await stream.ReadAsync(buffer.AsMemory(i, 1), token) != 1) throw new EndOfStreamException();
            if (buffer[i] == 10) return new UTF8Encoding(false, true).GetString(buffer, 0, i);
        }
        throw new InvalidDataException("Réponse trop longue");
    }
    internal static async Task<Response> Send(string operation, string? profileId = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        await using var pipe = new NamedPipeClientStream(".", "KermariaVpnL3ActiveControlV1", Rights,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None);
        await pipe.ConnectAsync(timeout.Token); VerifyServer(pipe);
        string challenge = await ReadLine(pipe, timeout.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Défi invalide");
        string request = ActiveProtocol.Request(operation, challenge, profileId) + "\n";
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(request), timeout.Token);
        return ActiveProtocol.Parse(await ReadLine(pipe, timeout.Token), operation);
    }
}

internal sealed class ActiveWindow : Window
{
    readonly TextBlock state = new() { FontSize = 20, Margin = new Thickness(0, 18, 0, 12), Text = "Service indisponible" };
    readonly TextBlock detail = new() { TextWrapping = TextWrapping.Wrap };
    readonly ComboBox profiles = new() { DisplayMemberPath = "DisplayName", Margin = new Thickness(0, 10, 0, 0) };
    readonly Button connect = new() { Content = "Connecter", MinWidth = 120, Margin = new Thickness(0, 16, 10, 0) };
    readonly Button disconnect = new() { Content = "Déconnecter", MinWidth = 120, Margin = new Thickness(0, 16, 0, 0) };
    bool busy; string currentState = "Unavailable";
    internal ActiveWindow()
    {
        Title = "Kermaria VPN — client actif"; Width = 540; Height = 330; MinWidth = 480; MinHeight = 290;
        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = "Kermaria VPN", FontSize = 24, FontWeight = FontWeights.SemiBold });
        panel.Children.Add(state); panel.Children.Add(detail); panel.Children.Add(profiles);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal }; buttons.Children.Add(connect); buttons.Children.Add(disconnect); panel.Children.Add(buttons); Content = panel;
        connect.Click += async (_, _) => await Update("Connect"); disconnect.Click += async (_, _) => await Update("Disconnect");
        profiles.SelectionChanged += (_, _) => RefreshButtons();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) }; timer.Tick += async (_, _) => await Update(currentState == "Unavailable" ? "ListProfiles" : "Status");
        Loaded += async (_, _) => { timer.Start(); await Update("ListProfiles"); }; Closed += (_, _) => timer.Stop(); RefreshButtons();
    }
    void RefreshButtons() { connect.IsEnabled = !busy && profiles.SelectedItem is Profile && currentState is "Idle" or "Faulted"; disconnect.IsEnabled = !busy && currentState is "Connecting" or "Connected"; profiles.IsEnabled = !busy && currentState is "Idle" or "Faulted"; }
    async Task Update(string operation)
    {
        if (busy) return;
        var selected = (profiles.SelectedItem as Profile)?.Id;
        if (operation == "Connect" && selected is null) return;
        busy = true; RefreshButtons();
        try
        {
            var result = await ActivePipe.Send(operation, selected); currentState = result.State;
            if (operation == "ListProfiles")
            {
                profiles.ItemsSource = result.Profiles; if (result.Profiles!.Length == 1) profiles.SelectedIndex = 0;
            }
            state.Text = ActiveProtocol.StateLabel(result.State);
            detail.Text = result.Result == "conflict" ? "Le service a refusé la commande dans son état actuel." : "État communiqué par le service local.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException or JsonException or InvalidDataException or System.ComponentModel.Win32Exception)
        { currentState = "Unavailable"; profiles.ItemsSource = null; state.Text = "Service indisponible"; detail.Text = "Vérifiez le service actif et les droits d’administration."; }
        finally { busy = false; RefreshButtons(); }
    }
}
internal static class Program { [STAThread] static void Main() => new Application().Run(new ActiveWindow()); }
