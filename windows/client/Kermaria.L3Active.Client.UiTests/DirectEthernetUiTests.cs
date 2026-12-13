using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class DirectEthernetUiTests
{
    internal static void CheckTheme(Application app, string theme)
    {
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri($"pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.{theme}.xaml")
        });
        var dialog = new DirectEthernetWindow((_, _) =>
            Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null, EthernetAdapters: [])))
        {
            WindowStartupLocation = WindowStartupLocation.Manual, Left = -16000, Top = -16000,
            ShowInTaskbar = false, ShowActivated = false
        };
        try
        {
            dialog.Show();
            dialog.UpdateLayout();
            var root = (DockPanel)dialog.Content;
            var panel = (StackPanel)root.Children.OfType<ScrollViewer>().Single().Content;
            var form = panel.Children.OfType<StackPanel>().First();
            static double Luminance(Brush brush)
            {
                var c = ((SolidColorBrush)brush).Color;
                return 0.2126 * c.ScR + 0.7152 * c.ScG + 0.0722 * c.ScB;
            }
            var background = Luminance(dialog.Background);
            if (dialog.Background is not SolidColorBrush { Color.A: 255 })
                throw new Exception("Le fond du formulaire doit être opaque.");
            void Check(Brush ink, string field)
            {
                var alpha = ((SolidColorBrush)ink).Color.ScA;
                var text = alpha * Luminance(ink) + (1 - alpha) * background;
                double ratio = (Math.Max(text, background) + .05) / (Math.Min(text, background) + .05);
                if (ratio < 4.5) throw new Exception($"{theme} {field} contrast {ratio:F2}");
            }
            Check(form.Children.OfType<TextBlock>().First().Foreground, "label");
            Check(panel.Children.OfType<TextBlock>().First().Foreground, "heading");
            Check(form.Children.OfType<TextBox>().First().Foreground, "input");
            Check(form.Children.OfType<CheckBox>().First().Foreground, "checkbox");
            Check(((Panel)root.Children[0]).Children.OfType<Button>().First().Foreground, "button");
            if (Environment.GetEnvironmentVariable("KVP_UI_PREVIEW_DIR") is { Length: > 0 } directory)
            {
                var image = new System.Windows.Media.Imaging.RenderTargetBitmap(
                    (int)Math.Ceiling(root.ActualWidth), (int)Math.Ceiling(root.ActualHeight),
                    96, 96, PixelFormats.Pbgra32);
                var drawing = new DrawingVisual();
                using (var context = drawing.RenderOpen())
                {
                    var bounds = new Rect(root.RenderSize);
                    context.DrawRectangle(dialog.Background, null, bounds);
                    context.DrawRectangle(new VisualBrush(root), null, bounds);
                }
                image.Render(drawing);
                var encoder = new System.Windows.Media.Imaging.PngBitmapEncoder();
                encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(image));
                using var output = System.IO.File.Create(System.IO.Path.Combine(directory, $"ethernet-{theme}.png"));
                encoder.Save(output);
            }
            dialog.Width = dialog.MinWidth;
            dialog.Height = dialog.MinHeight;
            var actions = (Panel)root.Children[0];
            // A saved connection with a fallback exposes the extra offline action.
            actions.Children.OfType<Button>().Single(b => Equals(b.Content, "Utiliser les identités enregistrées")).Visibility = Visibility.Visible;
            dialog.UpdateLayout();
            foreach (var button in actions.Children.OfType<Button>().Where(b => b.IsVisible))
            {
                var end = button.TranslatePoint(new Point(button.ActualWidth, button.ActualHeight), root);
                if (button.ActualWidth <= 0 || end.X > root.ActualWidth + 1 || end.Y > root.ActualHeight + 1)
                    throw new Exception($"Bouton hors cadre en mode {theme}");
            }
            Console.WriteLine($"PASS Ethernet {theme} background={dialog.Background}");
        }
        finally { dialog.Close(); }
    }

    internal static void Run(Window owner)
    {
        var card = new EthernetAdapter(Guid.NewGuid(), 12, "LAB_ONLY", "tap");
        string newPin = new('B', 64);
        string backupPin = new('C', 64);
        string responseMode = "normal";
        var calls = new List<string>();
        var targets = new List<DirectEthernetConnection>();
        var dialog = new DirectEthernetWindow((operation, request) =>
        {
            calls.Add(operation);
            if (operation == "EthernetAdapters" && request is null)
                return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null, EthernetAdapters: [card]));
            if (operation == "ReviewDirectEthernetServer" && request is { CertificateSha256: null })
            {
                targets.Add(request);
                return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "accepted", null,
                    DirectServer: new(request.Server, request.Port, "LAB_ONLY", newPin,
                        request.Fallback is null || responseMode == "missing" ? null :
                        new DirectServerIdentityEndpoint(responseMode == "mismatch" ? "wrong.example.test" : request.Fallback.Server,
                            request.Fallback.Port, responseMode == "subject" ? "\n" : "LAB_ONLY backup", backupPin))));
            }
            throw new Exception("La revue a tenté une opération inattendue.");
        }) { Owner = owner, Title = "LAB_ONLY — Revue de connexion directe" };
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
        T Field<T>(string name) => (T)typeof(DirectEthernetWindow).GetField(name, flags)!.GetValue(dialog)!;
        Exception? failure = null;
        owner.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
        {
            try
            {
                if (Field<ComboBox>("adapters").SelectedItem is not EthernetAdapter selected || selected != card)
                    throw new Exception("La seule carte TAP n’a pas été présélectionnée.");
                if (Field<CheckBox>("advanced").IsChecked == true || Field<StackPanel>("adapterChoice").IsVisible)
                    throw new Exception("Le mode simple ne doit pas afficher de choix de carte.");
                Field<TextBox>("server").Text = "vpn.example.test";
                Field<TextBox>("hub").Text = "hub-test";
                var prepare = typeof(DirectEthernetWindow).GetMethod("ConnectionCandidate", flags)!;
                var unpinned = (DirectEthernetConnection)prepare.Invoke(dialog, null)!;
                unpinned.Validate(true);
                if (unpinned.CertificateSha256 is not null || !Field<Button>("connect").IsEnabled || calls.Contains("ReviewDirectEthernetServer"))
                    throw new Exception("Une nouvelle connexion doit être possible sans revue ni empreinte.");
                bool prompted = false;
                dialog.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
                {
                    var prompt = dialog.OwnedWindows.OfType<DirectoryCredentialWindow>().SingleOrDefault();
                    if (prompt is not null) { prompted = true; prompt.DialogResult = false; }
                }));
                ((Task)typeof(DirectEthernetWindow).GetMethod("ConnectAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (!prompted || calls.Contains("ReviewDirectEthernetServer"))
                    throw new Exception("La connexion sans revue doit ouvrir le dialogue de compte directement.");
                var oldEndpoint = new DirectEthernetConnection("vpn.example.test", 443, "hub-test", card.InterfaceGuid, new string('A', 64));
                typeof(DirectEthernetWindow).GetField("previous", flags)!.SetValue(dialog, new SavedEthernetConnection(Guid.NewGuid(), "LAB_ONLY", oldEndpoint, "fixture"));
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (Field<CheckBox>("approve").IsChecked != false || Field<Button>("connect").IsEnabled ||
                    !Field<TextBlock>("status").Text.Contains("a changé", StringComparison.Ordinal))
                    throw new Exception("Un certificat différent exige une nouvelle approbation.");
                if (!calls.SequenceEqual(new[] { "EthernetAdapters", "ReviewDirectEthernetServer" }))
                    throw new Exception("La revue a lancé une connexion.");
                if (targets.Single().Adapter is not null)
                    throw new Exception("Le mode simple doit confier le choix au service.");
                if (((DirectEthernetConnection)prepare.Invoke(dialog, null)!).CertificateSha256 != oldEndpoint.CertificateSha256)
                    throw new Exception("Une revue ne doit pas remplacer une empreinte enregistrée.");
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                Field<CheckBox>("advanced").IsChecked = true;
                if (!Field<StackPanel>("adapterChoice").IsVisible)
                    throw new Exception("Le mode avancé doit afficher le choix de carte.");
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (targets.Count != 2 || targets[1].Hub != "hub-test" || targets[1].Adapter != card.InterfaceGuid)
                    throw new Exception("Le mode avancé doit transmettre la carte associée au hub.");
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                var explicitTransport = Guid.NewGuid();
                var manual = new SavedEthernetConnection(Guid.NewGuid(), "LAB_ONLY manuel",
                    oldEndpoint with { TransportInterface = explicitTransport }, "fixture");
                var automatic = manual with { Id = Guid.NewGuid(), Name = "LAB_ONLY automatique", Endpoint = oldEndpoint with { Adapter = null } };
                var saved = Field<ComboBox>("saved");
                saved.ItemsSource = new[] { manual, automatic };
                saved.SelectedItem = manual;
                if (Field<CheckBox>("advanced").IsChecked != true ||
                    Field<ComboBox>("adapters").SelectedItem is not EthernetAdapter manualCard || manualCard.InterfaceGuid != card.InterfaceGuid)
                    throw new Exception("Le profil historique doit conserver son association manuelle.");
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (targets[^1].TransportInterface != explicitTransport)
                    throw new Exception("Une interface enregistrée indisponible ne doit pas revenir au routage automatique.");
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                saved.SelectedItem = automatic;
                if (Field<CheckBox>("advanced").IsChecked != false || Field<StackPanel>("adapterChoice").IsVisible)
                    throw new Exception("Le profil automatique doit retrouver le mode simple.");
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (targets[^1].TransportInterface is not null)
                    throw new Exception("Une interface choisie ne doit pas être héritée par une autre connexion.");
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                var withBackup = automatic with { Id = Guid.NewGuid(), Endpoint = automatic.Endpoint with {
                    CertificateSha256 = newPin, Fallback = new DirectEthernetEndpoint("backup.example.test", 9443, new string('D', 64)) } };
                saved.ItemsSource = new[] { withBackup }; saved.SelectedItem = withBackup;
                var retained = (DirectEthernetConnection)prepare.Invoke(dialog, null)!;
                if (retained.CertificateSha256 != newPin || retained.Fallback?.CertificateSha256 != new string('D', 64))
                    throw new Exception("Les deux empreintes enregistrées doivent rester obligatoires sans revue.");
                if (Field<CheckBox>("useFallback").IsChecked != true || Field<TextBox>("fallbackServer").Text != "backup.example.test")
                    throw new Exception("Le secours enregistré doit être chargé explicitement.");
                ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (targets[^1].Fallback is not { CertificateSha256: null } || Field<CheckBox>("approve").IsChecked != false ||
                    !Field<TextBlock>("identity").Text.Contains(newPin) || !Field<TextBlock>("identity").Text.Contains(backupPin) ||
                    !Field<TextBlock>("status").Text.Contains("a changé"))
                    throw new Exception("La revue doit afficher les deux empreintes et signaler le changement du secours.");
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                foreach (var mode in new[] { "missing", "mismatch", "subject" })
                {
                    responseMode = mode;
                    ((Task)typeof(DirectEthernetWindow).GetMethod("ReviewAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                    if (Field<StackPanel>("reviewPanel").IsVisible || Field<DirectServerIdentity?>("reviewed") is not null)
                        throw new Exception("Une identité de secours absente ou invalide doit être refusée : " + mode);
                }
                responseMode = "normal";
                int beforeOffline = calls.Count;
                typeof(DirectEthernetWindow).GetMethod("ReviewSavedOffline", flags)!.Invoke(dialog, null);
                if (calls.Count != beforeOffline || Field<CheckBox>("approve").IsChecked != false ||
                    Field<Button>("connect").IsEnabled || !Field<TextBlock>("identity").Text.Contains(newPin) ||
                    !Field<TextBlock>("identity").Text.Contains(new string('D', 64)) ||
                    !Field<TextBlock>("status").Text.Contains("aucune vérification réseau"))
                    throw new Exception("Le choix hors ligne exige une confirmation et affiche les deux empreintes enregistrées sans appel.");
                Field<CheckBox>("approve").IsChecked = true;
                if (!Field<Button>("connect").IsEnabled) throw new Exception("La confirmation doit autoriser la suite.");
                Exception? promptFailure = null;
                dialog.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
                {
                    var prompt = dialog.OwnedWindows.OfType<DirectoryCredentialWindow>().SingleOrDefault();
                    try
                    {
                        if (prompt?.Content is not StackPanel panel ||
                            !panel.Children.OfType<TextBlock>().Any(text =>
                                text.Text.Contains("vpn.example.test:443") && text.Text.Contains("backup.example.test:9443")))
                            throw new Exception("Le dialogue de compte doit indiquer les deux destinataires possibles.");
                    }
                    catch (Exception error) { promptFailure = error; }
                    finally { if (prompt is not null) prompt.DialogResult = false; }
                }));
                ((Task)typeof(DirectEthernetWindow).GetMethod("ConnectAsync", flags)!.Invoke(dialog, null)!).GetAwaiter().GetResult();
                if (promptFailure is not null) throw promptFailure;
                typeof(DirectEthernetWindow).GetMethod("ResetReview", flags)!.Invoke(dialog, null);
                Field<TextBox>("fallbackPort").Text = "9444";
                typeof(DirectEthernetWindow).GetMethod("ReviewSavedOffline", flags)!.Invoke(dialog, null);
                if (calls.Count != beforeOffline || Field<DirectServerIdentity?>("reviewed") is not null)
                    throw new Exception("Le choix hors ligne doit refuser un profil modifié.");
            }
            catch (Exception error) { failure = error; }
            finally { dialog.DialogResult = false; }
        }));
        dialog.ShowDialog();
        if (failure is not null) throw failure;
        Console.WriteLine("PASS WPF Ethernet direct : association TAP, revue des deux empreintes, refus d’un secours invalide, profil enregistré inchangé et destinations du dialogue de compte. Fixture uniquement.");
    }
}
