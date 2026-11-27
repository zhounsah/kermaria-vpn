using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;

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
        Title = "Connexion VPN"; Width = 460; SizeToContent = SizeToContent.Height; WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        var panel = new StackPanel { Margin = new Thickness(20) }; Content = panel;
        string target = $"Serveur : {profile.Server}\nHub : {profile.Hub}";
        if (!string.IsNullOrEmpty(profile.Organization)) target += $"\nOrganisation : {profile.Organization}";
        panel.Children.Add(new TextBlock { Text = target, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16) });
        accountType.Items.Add("Compte VPN existant ou Active Directory");
        accountType.Items.Add("Compte du hub (local ou RADIUS)");
        accountType.SelectedIndex = 0;
        panel.Children.Add(new TextBlock { Text = "Type de compte" }); panel.Children.Add(accountType);
        username.Text = initialUsername;
        panel.Children.Add(new TextBlock { Text = "Compte VPN" }); panel.Children.Add(username);
        panel.Children.Add(new TextBlock { Text = "Mot de passe" }); panel.Children.Add(password); panel.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Annuler", IsCancel = true, Margin = new Thickness(0, 10, 10, 0), Padding = new Thickness(12, 6, 12, 6) };
        var button = new Button { Content = "Se connecter", IsDefault = true, Margin = new Thickness(0, 10, 0, 0), Padding = new Thickness(12, 6, 12, 6) };
        button.Click += (_, _) => Submit(); buttons.Children.Add(cancel); buttons.Children.Add(button); panel.Children.Add(buttons);
        Loaded += (_, _) => { if (username.Text.Length == 0) username.Focus(); else password.Focus(); };
        Closed += (_, _) => password.Clear();
    }

    private void Submit()
    {
        string? user = ConnectionSelection.AccountName(username.Text, accountType.SelectedIndex == 1);
        using var secret = password.SecurePassword;
        if (string.IsNullOrWhiteSpace(user) || user.Any(char.IsControl) || Encoding.UTF8.GetByteCount(user) > 512 || secret.Length == 0)
        { error.Text = "Saisissez un compte et un mot de passe valides."; return; }
        IntPtr pointer = IntPtr.Zero; char[] chars = new char[secret.Length]; byte[]? plain = null;
        try
        {
            pointer = Marshal.SecureStringToGlobalAllocUnicode(secret); Marshal.Copy(pointer, chars, 0, chars.Length);
            plain = new UTF8Encoding(false, true).GetBytes(chars);
            if (plain.Length > 1024) { error.Text = "Mot de passe trop long."; return; }
            ProtectedPassword = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
            Username = user; password.Clear(); DialogResult = true;
        }
        catch (Exception exception) when (exception is CryptographicException or EncoderFallbackException)
        { error.Text = "Impossible de protéger les identifiants de cette session."; }
        finally
        {
            if (pointer != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            Array.Clear(chars); if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }
}
