using Kermaria.Client.Notifications;
using Kermaria.Client.Preferences;
using UserControl = System.Windows.Controls.UserControl;
namespace Kermaria.Client.Views;
public partial class NotificationsView : UserControl
{
 public ClientPreferences Preferences { get; }
 public Localization L { get; }
 public NotificationHistory History { get; }
 public NotificationsView() : this(ClientPreferences.Load()) { }
 public NotificationsView(ClientPreferences preferences) : this(preferences, NotificationHistory.For(preferences)) { }
 public NotificationsView(ClientPreferences preferences, NotificationHistory history) { Preferences = preferences; History = history; L = new(preferences); InitializeComponent(); DataContext = this; UpdateHeaders(); L.PropertyChanged += (_, _) => UpdateHeaders(); }
 private void UpdateHeaders() { timeColumn.Header = L["Time"]; eventColumn.Header = L["Event"]; }

 private void Save_Click(object sender, System.Windows.RoutedEventArgs e) => Preferences.Save();
}
