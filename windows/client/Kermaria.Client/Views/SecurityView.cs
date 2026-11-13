using Kermaria.Client.Preferences;
using UserControl = System.Windows.Controls.UserControl;
namespace Kermaria.Client.Views;
public partial class SecurityView : UserControl
{
 public ClientPreferences Preferences { get; }
 public Localization L { get; }
 public SecurityView() : this(ClientPreferences.Load()) { }
 public SecurityView(ClientPreferences preferences) { Preferences = preferences; L = new(preferences); InitializeComponent(); DataContext = this; }
}
