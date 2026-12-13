using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;
using System.Windows.Threading;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class UiContractTests
{
    static readonly BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
    static void Set(object target, string name, object? value) => target.GetType().GetField(name, Private)!.SetValue(target, value);
    static T Get<T>(object target, string name) => (T)target.GetType().GetField(name, Private)!.GetValue(target)!;
    static object? Invoke(object target, string name, params object[] args) => target.GetType().GetMethod(name, Private)!.Invoke(target, args);
    static IEnumerable<T> Controls<T>(DependencyObject root) where T : DependencyObject
    {
        if (root is T match) yield return match;
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
            foreach (var descendant in Controls<T>(child)) yield return descendant;
    }

    [STAThread]
    static int Main(string[] args)
    {
        System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("fr-FR");
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        if (args is ["--ethernet-theme", "Light" or "Dark" or "HC"])
        {
            try { DirectEthernetUiTests.CheckTheme(app, args[1]); return 0; }
            catch (Exception error) { Console.Error.WriteLine(error.Message); return 1; }
            finally { app.Shutdown(); }
        }
        if (args is ["--import-proxy-contract"])
        {
            try { CommercialImportUiTests.RunProxy(); return 0; }
            finally { app.Shutdown(); }
        }
        var window = new ActiveWindow { Title = "LAB_ONLY — Kermaria connection UI — NO VPN" };
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"WPF check {checks} failed"); }
        var profile = new ClientProfile("fixture", "Connexion de démonstration LAB_ONLY", "vpn.example.test", "test-org", "", [], "DirectoryPassword", Hub: "Ethernet de test", EthernetDhcp: true, ProfileHash: new string('A', 64));
        var info = new ClientInfo(null, "LAB_ONLY", "unconfigured", null, null, "Stopped", [profile], [], Protocols: VpnProtocols.Catalog());
        try
        {
            // Loaded/heartbeat and timer never call IPC in this test. Fixtures stay
            // in this separate executable and are never installed or distributed.
            Set(window, "busy", true);
            window.Show();
            Get<DispatcherTimer>(window, "timer").Stop();
            if (args is ["--local-access"])
            {
                Set(window, "busy", false);
                Invoke(window, "Unavailable", new UnauthorizedAccessException());
                Invoke(window, "Render");
                Check(Get<TextBlock>(window, "simpleState").Text == "Accès local refusé");
                Check(Get<Button>(window, "repairAccess").IsVisible && Get<Button>(window, "repairAccess").IsEnabled);
                Check(!Get<Button>(window, "simpleToggle").IsEnabled);
                Check(ActiveWindow.IsAccessDenied(new System.ComponentModel.Win32Exception(5)));
                Check(!ActiveWindow.IsAccessDenied(new OperationCanceledException()));
                Invoke(window, "Unavailable", new System.IO.IOException());
                Invoke(window, "Render");
                Check(Get<TextBlock>(window, "simpleState").Text == "Service indisponible");
                Check(!Get<Button>(window, "repairAccess").IsVisible);
                Set(window, "info", info);
                Set(window, "currentState", "Idle");
                Get<ConnectionSelection>(window, "connection").Refresh(info);
                Check(Get<ConnectionSelection>(window, "connection").Selected is null);
                Get<ConnectionSelection>(window, "connection").Choose(info, profile.Id);
                Invoke(window, "Render");
                Check(Get<Button>(window, "simpleToggle").IsEnabled);
                Console.WriteLine($"PASS : {checks} contrôles WPF, refus local, indisponibilité, rétablissement et sélection explicite.");
                return 0;
            }
            Set(window, "info", info); Set(window, "currentState", "Idle");
            Get<ConnectionSelection>(window, "connection").Refresh(info);
            Set(window, "selectedLayer", 2);
            var adapter = new EthernetAdapter(Guid.NewGuid(), 7, "LAB_ONLY");
            Set(window, "ethernetAdapters", new[] { adapter }); Set(window, "selectedEthernetAdapter", adapter.InterfaceGuid);
            Get<TextBlock>(window, "subtitle").Text = "LAB_ONLY — DONNÉES FICTIVES — AUCUN APPEL VPN";
            Set(window, "busy", false); Invoke(window, "Render"); window.UpdateLayout();
            Check(Controls<ComboBox>(window).Count() == 1);
            Check(!Controls<TextBlock>(window).Any(text => text.Text == profile.Server));
            Check(Controls<Button>(window).Single(button => AutomationProperties.GetAutomationId(button) == "SimpleToggle").IsEnabled);
            var locked = info with { PresentationPolicy = new(false, profile.Id, false, false) };
            Set(window, "info", locked); Set(window, "currentState", "Connected");
            Set(window, "connectedAt", DateTimeOffset.UtcNow.AddSeconds(-120)); Invoke(window, "Render");
            Check(Controls<Button>(window).Single(button => AutomationProperties.GetAutomationId(button) == "SimpleToggle").IsEnabled == false);
            Check(Controls<Button>(window).Single(button => AutomationProperties.GetAutomationId(button) == "OpenAdvanced").Visibility == Visibility.Collapsed);
            Check(Get<TextBlock>(window, "simpleDuration").Text.StartsWith("00:02:"));
            Set(window, "info", info); Set(window, "currentState", "Idle");
            var advanced = Controls<Button>(window).Single(button => AutomationProperties.GetAutomationId(button) == "OpenAdvanced");
            Invoke(window, "Render"); advanced.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Check(Controls<ComboBox>(window).Count() == 3); // Connection, mode, adapter.
            Check(Controls<ComboBox>(window).First().SelectedItem is ConnectionChoice);
            Check(Controls<Button>(window).Single(button => Equals(button.Content, "Connecter")).IsEnabled);
            Check(Controls<TextBlock>(window).Any(text => text.Text == profile.Server));
            Check(Controls<ComboBox>(window).ElementAt(1).Items.Count == 1);
            Check(Controls<Expander>(window).Single().IsExpanded == false);

            var localPrompt = new DirectoryCredentialWindow(profile) { Owner = window };
            Exception? localPromptFailure = null;
            window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
            {
                try
                {
                    Check(Get<ComboBox>(localPrompt, "accountType").SelectedIndex == 0);
                    Get<ComboBox>(localPrompt, "accountType").SelectedIndex = 1;
                    Get<TextBox>(localPrompt, "username").Text = "alice";
                    Get<PasswordBox>(localPrompt, "password").Password = "fixture-password";
                    Invoke(localPrompt, "Submit");
                }
                catch (Exception error) { localPromptFailure = error; localPrompt.DialogResult = false; }
            }));
            Check(localPrompt.ShowDialog() == true);
            if (localPromptFailure is not null) throw localPromptFailure;
            Check(localPrompt.Username == @"local\alice");
            Check(localPrompt.ProtectedPassword is { Length: > 0 });
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(localPrompt.ProtectedPassword!);

            Exception? promptFailure = null;
            window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
            {
                DirectoryCredentialWindow? prompt = null;
                try
                {
                    prompt = window.OwnedWindows.OfType<DirectoryCredentialWindow>().Single();
                    Check(Get<bool>(window, "busy"));
                    Check(Controls<TextBlock>(prompt).Any(text => text.Text.Contains(profile.Server!) && text.Text.Contains(profile.Hub!)));
                    Check(Controls<Button>(prompt).Any(button => button.IsCancel));
                    Check(Controls<Button>(prompt).Any(button => button.IsDefault && Equals(button.Content, "Se connecter")));
                    Check(!Controls<Button>(window).Single(button => Equals(button.Content, "Connecter")).IsEnabled);
                    // The nested dispatcher can tick while credentials are open.
                    // Refresh must return immediately without touching the fixture.
                    Check(((Task)Invoke(window, "Refresh")!).IsCompletedSuccessfully);
                    Check(Get<ClientInfo>(window, "info") == info);
                }
                catch (Exception error) { promptFailure = error; }
                finally { if (prompt is not null) prompt.DialogResult = false; }
            }));
            ((Task)window.GetType().GetMethod("Command", Private)!.Invoke(window, ["Connect", null])!).GetAwaiter().GetResult();
            if (promptFailure is not null) throw promptFailure;
            Check(!Get<bool>(window, "busy"));
            Check(Get<string>(window, "currentState") == "Idle");

            var olderService = info with { Profiles = [profile with { ProfileHash = null }] };
            Set(window, "info", olderService); Get<ConnectionSelection>(window, "connection").Choose(olderService, profile.Id);
            Invoke(window, "Render");
            Check(!Controls<Button>(window).Single(button => Equals(button.Content, "Connecter")).IsEnabled);
            Check(Controls<TextBlock>(window).Any(text => text.Text.StartsWith("Le service VPN doit être mis à jour")));

            Set(window, "info", info); Get<ConnectionSelection>(window, "connection").Choose(info, profile.Id);
            Set(window, "ethernetAdapters", Array.Empty<EthernetAdapter>()); Set(window, "ethernetInventoryUnavailable", true);
            Invoke(window, "Render");
            Check(!Controls<TextBlock>(window).Any(text => text.Text.StartsWith("Aucune carte Ethernet VPN détectée.")));
            Set(window, "ethernetAdapters", new[] { adapter }); Set(window, "ethernetInventoryUnavailable", false);

            // Empty installation: no connection or business object manufactured.
            var empty = info with { Profiles = [] };
            Set(window, "info", empty); Get<ConnectionSelection>(window, "connection").Refresh(empty);
            Invoke(window, "Render");
            Check(!Controls<Button>(window).Single(button => Equals(button.Content, "Connecter")).IsEnabled);
            Check(Controls<TextBlock>(window).Any(text => text.Text.StartsWith("Aucune connexion VPN disponible.")));
            Console.WriteLine($"PASS : {checks} native WPF checks; simple/advanced, machine restrictions, duration, DHCP L2, destination in prompt, refresh frozen, cancel and empty installation. Fixtures only, zero VPN calls.");
            Set(window, "busy", true);
            CommercialImportUiTests.Run(window);
            DirectEthernetUiTests.Run(window);
            if (args.Contains("--import-preview", StringComparer.Ordinal)) CommercialImportUiTests.Preview(window);

            if (args.Contains("--preview", StringComparer.Ordinal))
            {
                Set(window, "info", info); Get<ConnectionSelection>(window, "connection").Choose(info, profile.Id);
                Invoke(window, "Render");
                // Preview only: block commands and discovery before handing UI to
                // inspection. No IPC, credentials or VPN operation is possible.
                Set(window, "busy", true);
                Get<StackPanel>(window, "navigation").IsEnabled = false;
                Set(window, "exitRequested", true);
                window.Closed += (_, _) => app.Shutdown();
                app.Run();
            }
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
        finally { Set(window, "exitRequested", true); window.Close(); app.Shutdown(); }
    }
}
