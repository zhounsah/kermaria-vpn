"""Generate private unattended installation material for one offline LAB_ONLY VM.

No password or private installation material is written to the repository.
The guest has NO network device during installation. The host is never reconfigured.
"""
from pathlib import Path
import secrets
import sys
import uuid
from xml.sax.saxutils import escape

if __name__ == "__main__":
    runtime = Path(sys.argv[1])
    target = runtime / "windows-setup-02"
    target.mkdir(mode=0o700)
    password = "Aa1!" + secrets.token_urlsafe(24)
    (runtime / "windows-admin.secret").write_text(password)
    (target / "KVPN-LAB-BOOT.txt").write_text("LAB_ONLY_OFFLINE_NATIVE_PROTOCOL_TEST_VM")
    # This setup action is fixed in the installation media, not a remote shell.
    command = r'cmd.exe /c for %d in (D E F G H) do @if exist %d:\KVPN-LAB-BOOT.txt cmd.exe /c %d:\stage.cmd'
    assert len(command) < 259
    machine_id = str(uuid.uuid4())
    (runtime / "windows-machine-id.txt").write_text(machine_id)

    xml = f'''<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
 <settings pass="windowsPE">
  <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <SetupUILanguage><UILanguage>fr-FR</UILanguage></SetupUILanguage><InputLocale>040c:0000040c</InputLocale><SystemLocale>fr-FR</SystemLocale><UILanguage>fr-FR</UILanguage><UserLocale>fr-FR</UserLocale>
  </component>
  <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <DiskConfiguration><Disk xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk><CreatePartitions>
    <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Size>600</Size></CreatePartition>
    <CreatePartition wcm:action="add"><Order>2</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
   </CreatePartitions><ModifyPartitions>
    <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Label>System</Label><Active>true</Active></ModifyPartition>
    <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID><Format>NTFS</Format><Label>LAB_ONLY</Label><Letter>C</Letter></ModifyPartition>
   </ModifyPartitions></Disk><WillShowUI>OnError</WillShowUI></DiskConfiguration>
   <ImageInstall><OSImage><InstallFrom><MetaData xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>2</Value></MetaData></InstallFrom><InstallTo><DiskID>0</DiskID><PartitionID>2</PartitionID></InstallTo><WillShowUI>OnError</WillShowUI></OSImage></ImageInstall>
   <UserData><AcceptEula>true</AcceptEula><FullName>Kermaria LAB_ONLY</FullName><Organization>LAB_ONLY</Organization></UserData>
  </component>
 </settings>
 <settings pass="specialize">
  <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><ComputerName>KVP-NATIVE-LAB</ComputerName><TimeZone>Romance Standard Time</TimeZone></component>
  <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><RunSynchronous><RunSynchronousCommand xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><Order>1</Order><Path>{escape(command)}</Path></RunSynchronousCommand></RunSynchronous></component>
 </settings>
 <settings pass="oobeSystem">
  <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><InputLocale>040c:0000040c</InputLocale><SystemLocale>fr-FR</SystemLocale><UILanguage>fr-FR</UILanguage><UserLocale>fr-FR</UserLocale></component>
  <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><OOBE><HideEULAPage>true</HideEULAPage><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>1</ProtectYourPC></OOBE><UserAccounts><AdministratorPassword><Value>{escape(password)}</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts></component>
 </settings>
</unattend>'''
    (target / "Autounattend.xml").write_text(xml, encoding="utf-8")
    (target / "stage.cmd").write_text(r'''@echo off
mkdir C:\LAB_ONLY 2>nul
copy /y "%~dp0bootstrap.ps1" C:\LAB_ONLY\bootstrap.ps1 >nul
mkdir C:\Windows\Setup\Scripts 2>nul
copy /y "%~dp0SetupComplete.cmd" C:\Windows\Setup\Scripts\SetupComplete.cmd >nul
''', encoding="utf-8")
    (target / "SetupComplete.cmd").write_text("@echo off\npowershell.exe -NoProfile -File C:\\LAB_ONLY\\bootstrap.ps1 -Install\n", encoding="utf-8")
    bootstrap = (Path(__file__).parent / "windows_bootstrap.ps1").read_text(encoding="utf-8")
    bootstrap = bootstrap.replace("__PUBLIC_XML__", (runtime / "payload-signer-public.xml").read_text()).replace("__MACHINE_ID__", machine_id).replace("__MACHINE_NAME__", "KVP-NATIVE-LAB")
    (target / "bootstrap.ps1").write_text(bootstrap, encoding="utf-8")
    print("LAB_ONLY private unattended material generated; password not printed; unique SMBIOS UUID")
