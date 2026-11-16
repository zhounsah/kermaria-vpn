using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Http;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using Kermaria.Configuration;
using Microsoft.Win32;

internal sealed class SetupWindow : Window {
 readonly TextBox port=new(),user=new();readonly PasswordBox password=new(),confirm=new();
 readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap};readonly Button finish=new(){Content="Configurer et ouvrir la console",Padding=new Thickness(16,9,16,9)};
 readonly string data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"KermariaVPN","Server");
 readonly string root=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,".."));
 const string Service="KermariaVpnServerManagement";
 string? readyUrl;
 public SetupWindow(){
  Title="Kermaria VPN — première configuration du serveur";Width=590;Height=580;ResizeMode=ResizeMode.NoResize;WindowStartupLocation=WindowStartupLocation.CenterScreen;
  var p=new StackPanel{Margin=new Thickness(30)};Content=p;
  p.Children.Add(new TextBlock{Text="Votre console d’administration",FontSize=25,Margin=new Thickness(0,0,0,12)});
  p.Children.Add(new TextBlock{Text="Choisissez un port local et créez votre accès. Aucun hub, profil, certificat VPN ou tunnel ne sera créé.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,14)});
  void Field(string label,Control control){p.Children.Add(new TextBlock{Text=label,Margin=new Thickness(0,10,0,4)});control.Padding=new Thickness(7);p.Children.Add(control);}
  Field("Port de gestion local (1 à 65535)",port);Field("Nom administrateur",user);Field("Mot de passe (12 à 128 caractères)",password);Field("Confirmer le mot de passe",confirm);
  try{var old=AdministratorAccess.Load(data);if(old is not null){port.Text=new Uri(old.ManagementUrl).Port.ToString();user.Text=old.AdministratorId;
    var open=new Button{Content="Démarrer et ouvrir la console existante",Padding=new Thickness(10),Margin=new Thickness(0,14,0,0)};
    p.Children.Add(open);open.Click+=async(_,_)=>{open.IsEnabled=false;try{await Task.Run(()=>{
      string expected=Path.Combine(root,"api","Kermaria.ControlApi.exe");using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Service);
      if((key?.GetValue("ImagePath") as string)?.StartsWith('"'+expected+'"',StringComparison.OrdinalIgnoreCase)!=true)throw new InvalidDataException("Service non attribué à cette installation.");
      using var controller=new ServiceController(Service);controller.Refresh();if(controller.Status==ServiceControllerStatus.Stopped)controller.Start();controller.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
    });Process.Start(new ProcessStartInfo(old.ManagementUrl){UseShellExecute=true});}catch(Exception e){status.Text="Ouverture interrompue : "+e.GetType().Name;}finally{open.IsEnabled=true;}};
  }}catch{status.Text="La configuration existante doit être vérifiée avant modification.";}
  finish.Margin=new Thickness(0,22,0,12);p.Children.Add(finish);p.Children.Add(status);finish.Click+=async(_,_)=>await Configure();
 }
 async Task Configure(){
  if(readyUrl is not null){Process.Start(new ProcessStartInfo(readyUrl){UseShellExecute=true});return;}
  if(!int.TryParse(port.Text,out int number)||number<1||number>65535){status.Text="Choisissez un port valide entre 1 et 65535.";return;}
  if(password.Password!=confirm.Password){status.Text="Les mots de passe ne correspondent pas.";return;}
  if(password.Password.Length<12||password.Password.Length>128){status.Text="Le mot de passe doit contenir entre 12 et 128 caractères.";return;}
  if(!ProductConfiguration.Id(user.Text.Trim())){status.Text="Nom administrateur : lettres, chiffres, point, tiret ou souligné (128 caractères maximum).";return;}
  bool existing=File.Exists(Path.Combine(data,"administrator-access.json"))||File.Exists(Path.Combine(data,"administrator.token"));
  if(existing&&MessageBox.Show(this,"Un accès administrateur existe déjà. Voulez-vous explicitement le remplacer ? La configuration métier et les journaux seront conservés.","Accès existant",MessageBoxButton.YesNo,MessageBoxImage.Warning)!=MessageBoxResult.Yes)return;
  string name=user.Text.Trim(),secret=password.Password,url="http://127.0.0.1:"+number;finish.IsEnabled=false;status.Text="Configuration et démarrage de la console…";
  try{
   await Task.Run(()=>{
    string expected=Path.Combine(root,"api","Kermaria.ControlApi.exe");
    using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+Service);
    string image=key?.GetValue("ImagePath") as string??throw new InvalidDataException("Service serveur non installé.");
    if(!image.StartsWith('"'+expected+'"',StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Le service présent appartient à une autre installation ; aucune modification effectuée.");
    StorageSecurity.EnsurePrivateDirectory(data,machineOwned:true);
    using var controller=new ServiceController(Service);controller.Refresh();
    bool wasRunning=controller.Status==ServiceControllerStatus.Running;
    var previous=AdministratorAccess.Load(data);
    void CheckPort(){var listener=new TcpListener(IPAddress.Loopback,number);listener.Server.ExclusiveAddressUse=true;try{listener.Start();}catch(SocketException){throw new InvalidDataException("Ce port est déjà occupé. Choisissez un autre port.");}finally{listener.Stop();}}
    var legacyUrl=System.Text.RegularExpressions.Regex.Match(image,"--management-url\\s+(?:\"([^\"]+)\"|(\\S+))");
    string? oldUrl=previous?.ManagementUrl;
    if(oldUrl is null&&legacyUrl.Success)oldUrl=legacyUrl.Groups[1].Success?legacyUrl.Groups[1].Value:legacyUrl.Groups[2].Value;
    if(!wasRunning||!string.Equals(oldUrl,url,StringComparison.OrdinalIgnoreCase))CheckPort();
    string credentialFile=Path.Combine(data,"administrator-access.json");
    byte[]? backup=File.Exists(credentialFile)?File.ReadAllBytes(credentialFile):null;
    bool written=false;
    try{
    AdministratorAccess.Provision(data,name,secret,number,existing);written=true;
    if(controller.Status!=ServiceControllerStatus.Stopped){controller.Stop();controller.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));}
    CheckPort();controller.Start();controller.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
    using var http=new HttpClient{Timeout=TimeSpan.FromSeconds(2)};bool ready=false;
    for(int i=0;i<20;i++){try{using var response=http.GetAsync(url+"/api/v1/product").GetAwaiter().GetResult();if(response.IsSuccessStatusCode){ready=true;break;}}catch(HttpRequestException){}catch(TaskCanceledException){}Thread.Sleep(300);}
    if(!ready)throw new IOException("Le service ne répond pas encore. Aucun succès de démarrage n’est présumé.");
    }catch{
     try{
      controller.Refresh();if(written){
       if(controller.Status!=ServiceControllerStatus.Stopped){controller.Stop();controller.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));}
       if(backup is null)File.Delete(credentialFile);
       else{
        string temporary=Path.Combine(data,".administrator-restore-"+Guid.NewGuid().ToString("N")+".tmp");
        using(var file=new FileInfo(temporary).Create(FileMode.CreateNew,System.Security.AccessControl.FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity())){file.Write(backup);file.Flush(true);}
        File.Move(temporary,credentialFile,true);
       }
      }
      controller.Refresh();if(wasRunning&&controller.Status==ServiceControllerStatus.Stopped){controller.Start();controller.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));}
     }catch{throw new IOException("Reprise automatique incomplète : vérifiez le service. Les données métier sont conservées.");}
     throw;
    }
   });
   password.Clear();confirm.Clear();status.Text="Console prête : "+url+". Connectez-vous avec le nom et le mot de passe choisis.";
   readyUrl=url;Process.Start(new ProcessStartInfo(url){UseShellExecute=true});finish.Content="Ouvrir la console";
  }catch(Exception e){status.Text=e is InvalidDataException||e is IOException&&e.Message.StartsWith("Reprise automatique incomplète",StringComparison.Ordinal)?e.Message:"Configuration interrompue : "+e.GetType().Name+". Vos données existantes sont conservées.";}
  finally{finish.IsEnabled=true;}
 }
 [STAThread]static void Main(){new Application().Run(new SetupWindow());}
}
