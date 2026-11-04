using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Kermaria.Client.Preferences;
using Kermaria.Client.Services;
using Kermaria.Client.Views;

public static class ClientShellIntegrationTests
{
    public static async Task RunAsync()
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var preferences = new ClientPreferences();
                var settings = new SettingsView(preferences);
                var notifications = new NotificationsView(preferences);
                if (!ReferenceEquals(settings.Preferences, notifications.Preferences)) throw new Exception("Preferences are not shared");
                settings.Preferences.NotificationsEnabled = false;
                if (notifications.Preferences.NotificationsEnabled) throw new Exception("Preferences changes not shared");
                var text = new TextBlock { Foreground = Brushes.Black };
                var panel = new StackPanel { Background = Brushes.White }; panel.Children.Add(text);
                using var theme = new ClientTheme();
                theme.Apply(panel, "dark");
                if (((SolidColorBrush)panel.Background).Color == Colors.White || ((SolidColorBrush)text.Foreground).Color == Colors.Black)
                    throw new Exception("Dark palette not applied");
                theme.Apply(panel, "light");
                if (((SolidColorBrush)panel.Background).Color != Colors.White || ((SolidColorBrush)text.Foreground).Color != Colors.Black)
                    throw new Exception("Palette not restored");
                done.SetResult();
            }
            catch (Exception ex) { done.SetException(ex); }
        });
        thread.SetApartmentState(ApartmentState.STA); thread.Start();
        await done.Task;
    }
}
