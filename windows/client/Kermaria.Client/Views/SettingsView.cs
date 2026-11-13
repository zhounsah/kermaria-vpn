using Kermaria.Client.Preferences;
using UserControl = System.Windows.Controls.UserControl;
namespace Kermaria.Client.Views;
public partial class SettingsView : UserControl
{
 public ClientPreferences Preferences { get; }
 public Localization L { get; }
 public SettingsView() : this(ClientPreferences.Load()) { }
 public SettingsView(ClientPreferences preferences) { Preferences = preferences; L = new(preferences); InitializeComponent(); DataContext = this; }
 private void Save_Click(object sender, System.Windows.RoutedEventArgs e) => Preferences.Save();
}
