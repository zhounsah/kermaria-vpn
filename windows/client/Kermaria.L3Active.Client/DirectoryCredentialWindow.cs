using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using static Kermaria.L3Active.Client.ClientLanguage;

namespace Kermaria.L3Active.Client;

internal sealed class DirectoryCredentialWindow : Window
{
    private readonly TextBox username = new() { MaxLength = 512, Margin = new Thickness(0, 4, 0, 12) };
    private readonly PasswordBox password = new() { MaxLength = 512, Margin = new Thickness(0, 4, 0, 12) };
    private readonly ComboBox accountType = new() { Margin = new Thickness(0, 4, 0, 12) };
    private readonly TextBlock error = new() { TextWrapping = TextWrapping.Wrap };
    internal string Username { get; private set; } = "";
    internal byte[]? ProtectedPassword { get; private set; }

    internal DirectoryCredentialWindow(ClientProfile profile, string initialUsername = "")
    {
        Title = Text("Connexion VPN", "VPN sign-in"); Width = 460; SizeToContent = SizeToContent.Height; WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        var panel = new StackPanel { Margin = new Thickness(20) }; Content = panel;
        string target = Text($"Serveur : {profile.Server}\nHub : {profile.Hub}", $"Server: {profile.Server}\nHub: {profile.Hub}");
        if (!string.IsNullOrEmpty(profile.Organization)) target += Text($"\nOrganisation : {profile.Organization}", $"\nOrganization: {profile.Organization}");
        panel.Children.Add(new TextBlock { Text = target, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16) });
        accountType.Items.Add(Text("Compte VPN existant ou Active Directory", "Existing VPN or Active Directory account"));
        accountType.Items.Add(Text("Compte du hub (local ou RADIUS)", "Hub account (local or RADIUS)"));
        accountType.SelectedIndex = 0;
        AddField(panel, accountType, Text("Type de compte", "Account type"));
        username.Text = initialUsername;
        AddField(panel, username, Text("Compte VPN", "VPN account"));
        AddField(panel, password, Text("Mot de passe", "Password"));
        panel.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = Text("Annuler", "Cancel"), IsCancel = true, Margin = new Thickness(0, 10, 10, 0), Padding = new Thickness(12, 6, 12, 6) };
        var button = new Button { Content = Text("Se connecter", "Sign in"), IsDefault = true, Margin = new Thickness(0, 10, 0, 0), Padding = new Thickness(12, 6, 12, 6) };
        button.Click += (_, _) => Submit(); buttons.Children.Add(cancel); buttons.Children.Add(button); panel.Children.Add(buttons);
        Loaded += (_, _) => { if (username.Text.Length == 0) username.Focus(); else password.Focus(); };
        Closed += (_, _) => password.Clear();
    }

    static void AddField(Panel panel, Control control, string label)
    {
        AutomationProperties.SetName(control, label);
        panel.Children.Add(new TextBlock { Text = label });
        panel.Children.Add(control);
    }

    private void Submit()
    {
        string? user = ConnectionSelection.AccountName(username.Text, accountType.SelectedIndex == 1);
        using var secret = password.SecurePassword;
        if (string.IsNullOrWhiteSpace(user) || user.Any(char.IsControl) || Encoding.UTF8.GetByteCount(user) > 512 || secret.Length == 0)
        { error.Text = Text("Saisissez un compte et un mot de passe valides.", "Enter a valid account and password."); return; }
        IntPtr pointer = IntPtr.Zero; char[] chars = new char[secret.Length]; byte[]? plain = null;
        try
        {
            pointer = Marshal.SecureStringToGlobalAllocUnicode(secret); Marshal.Copy(pointer, chars, 0, chars.Length);
            plain = new UTF8Encoding(false, true).GetBytes(chars);
            if (plain.Length > 1024) { error.Text = Text("Mot de passe trop long.", "The password is too long."); return; }
            ProtectedPassword = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
            Username = user; password.Clear(); DialogResult = true;
        }
        catch (Exception exception) when (exception is CryptographicException or EncoderFallbackException)
        { error.Text = Text("Impossible de protéger les identifiants de cette session.", "Could not protect this session’s credentials."); }
        finally
        {
            if (pointer != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            Array.Clear(chars); if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }
}
