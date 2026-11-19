using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class CommercialImportUiTests
{
    const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
    static T Get<T>(object target, string name) => (T)target.GetType().GetField(name, Private)!.GetValue(target)!;
    static void Set(object target, string name, object value) => target.GetType().GetField(name, Private)!.SetValue(target, value);
    static object? Call(object target, string name) => target.GetType().GetMethod(name, Private)!.Invoke(target, null);
    internal static void Preview(Window owner)
    {
        var review = new CommercialProfileImportReview(new string('A', 64), DateTimeOffset.UtcNow.AddMinutes(2), "fixture",
            "Connexion Ethernet LAB_ONLY", "vpn.example.test", "organisation-test", "reseau-test", "DirectoryPassword", true,
            "CN=Autorité de démonstration LAB_ONLY", new string('B', 64), new string('C', 64), new string('D', 64), "http://crl.example.test/root.crl");
        var dialog = new CommercialProfileImportWindow((operation, _) => Task.FromResult(
            new Response(1, "ACTIVE_CANDIDATE", "Idle", operation == "ReviewCommercialProfile" ? "import_reviewed" : "import_refused", null,
                ImportReview: operation == "ReviewCommercialProfile" ? review : null, ImportError: operation == "ReviewCommercialProfile" ? null : "import_unavailable")))
            { Owner = owner, Title = "LAB_ONLY — Assistant d’import — aucun IPC ni VPN" };
        Get<TextBox>(dialog, "file").Text = @"C:\LAB_ONLY\profil-exemple.json";
        Get<TextBox>(dialog, "crl").Text = review.CrlUrl;
        ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
        dialog.ShowDialog();
    }
    internal static void Run(Window owner)
    {
        int checks = 0; var calls = new List<string>(); bool refuse = true;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Import WPF check {checks} failed"); }
        var review = new CommercialProfileImportReview(new string('A', 64), DateTimeOffset.UtcNow.AddMinutes(1), "fixture",
            "LAB_ONLY", "vpn.example.test", "org", "hub", "DirectoryPassword", true, "CN=LAB_ONLY root",
            new string('B', 64), new string('C', 64), new string('D', 64), "http://crl.example.test/root.crl");
        Task<Response> Send(string operation, CommercialProfileImportInput input)
        {
            input.Validate(operation); calls.Add(operation);
            if (operation == "ReviewCommercialProfile") return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: review));
            Check(input.FilePath is null && input.CrlUrl is null && input.ReviewToken == review.Token);
            return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", refuse ? "import_refused" : "profile_imported", null, ImportError: refuse ? "configuration_changed" : null));
        }
        var dialog = new CommercialProfileImportWindow(Send) { Owner = owner, Title = "LAB_ONLY — import contract — NO IPC" };
        Exception? failure = null;
        owner.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
        {
            try
            {
                Check(!Get<Button>(dialog, "import").IsEnabled);
                Get<TextBox>(dialog, "file").Text = @"C:\fixture.json";
                Get<TextBox>(dialog, "crl").Text = review.CrlUrl;
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Check(calls.SequenceEqual(new[] { "ReviewCommercialProfile" }));
                Check(Get<TextBlock>(dialog, "summary").Text.Contains(review.Server));
                Check(!Get<Button>(dialog, "import").IsEnabled);
                Check(!Get<TextBox>(dialog, "crl").IsEnabled && !Get<Button>(dialog, "browse").IsEnabled);
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
                Check(calls.Count == 1); // No consent, no import call.
                Set(dialog, "review", review with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1) });
                Call(dialog, "CheckExpiry");
                Check(!Get<Button>(dialog, "import").IsEnabled && !Get<CheckBox>(dialog, "approve").IsEnabled);
                Call(dialog, "ResetReview");
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Get<CheckBox>(dialog, "approve").IsChecked = true;
                Check(Get<Button>(dialog, "import").IsEnabled);
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
                Check(!Get<Button>(dialog, "import").IsEnabled && Get<Button>(dialog, "verify").IsVisible);
                Check(Get<CheckBox>(dialog, "approve").IsChecked == false);
                refuse = false;
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Get<CheckBox>(dialog, "approve").IsChecked = true;
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
            }
            catch (Exception error) { failure = error; dialog.DialogResult = false; }
        }));
        bool? result = dialog.ShowDialog();
        if (failure is not null) throw failure;
        Check(result == true);
        Check(calls.Count(operation => operation == "ImportCommercialProfile") == 2);
        Check(calls.All(operation => operation is "ReviewCommercialProfile" or "ImportCommercialProfile"));
        Console.WriteLine($"PASS : {checks} native import WPF checks; destination, consent, expiry, immutable review, conflict/review again, modal success; injected service only, no UAC/IPC/VPN.");
    }
}
