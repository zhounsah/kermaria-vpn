from pathlib import Path
import unittest, xml.etree.ElementTree as ET, json, subprocess, sys, tempfile, uuid
BASE=Path(__file__).resolve().parent
NS={'w':'http://wixtoolset.org/schemas/v4/wxs'}
class AuthoringTests(unittest.TestCase):
 def test_product_identity_and_preservation(self):
  identity=json.loads((BASE.parents[2]/'shared/packaging/product-identity.json').read_text(encoding='utf-8'))
  pkg=ET.parse(BASE/'Package.wxs').getroot()
  self.assertEqual(identity['displayName'],'Kermaria VPN'); self.assertFalse(identity['renamesInstalledInstances'])
  self.assertEqual(identity['tlsDataTcpPort'],9443); self.assertFalse(identity['automaticPortFallback'])
  self.assertEqual(identity['existingDataRoots'],'PRESERVE_ORIGINAL_ABSOLUTE_PATHS_UNTIL_QUALIFIED_MIGRATION')
  self.assertEqual(pkg.find(".//w:Directory[@Id='PRODUCTFOLDER']",NS).get('Name'),'Kermaria VPN')
  self.assertEqual(pkg.find(".//w:Directory[@Id='PRODUCTFOLDER']/w:Directory[@Id='INSTALLFOLDER']",NS).get('Name'),'Client')
  self.assertEqual(identity['editions']['client']['installRoot'],r'%ProgramFiles%\Kermaria VPN\Client')
  self.assertEqual(identity['editions']['server']['newDataRoot'],r'%ProgramData%\KermariaVPN\Server')
  roles=json.loads((BASE.parents[2]/'server/production-edition/roles.json').read_text(encoding='utf-8'))
  self.assertEqual(roles['productName'],identity['displayName'])
  self.assertEqual(roles['portPlan']['port'],identity['tlsDataTcpPort'])
  self.assertEqual(roles['newInstallation']['installRoot'],identity['editions']['server']['installRoot'])
  self.assertEqual(roles['newInstallation']['newDataRoot'],identity['editions']['server']['newDataRoot'])
  self.assertEqual(roles['persistentData']['operation'],'preserve_original_absolute_paths')
  self.assertFalse(roles['nativeRuntimeReady']); self.assertEqual(roles['status'],'PLANNED_ONLY_NO_GO')
  for role in roles['services']: self.assertNotRegex(role['plannedName'],r'(?i)lab|prod|candidate|test|qualification')
  for service in pkg.findall('.//w:ServiceInstall',NS):
   self.assertNotRegex(service.get('Name')+' '+service.get('DisplayName'),r'(?i)lab|prod|candidate|test|qualification')
 def test_block_and_upgrades(self):
  root=ET.parse(BASE/'Package.wxs').getroot(); pkg=root.find('w:Package',NS)
  self.assertNotEqual(pkg.get('UpgradeCode').upper(),'765DFBBE-AB8C-4849-BB07-126909B0BE96')
  self.assertNotIn('0',[x.get('Condition') for x in pkg.findall('w:Launch',NS)])
  guard=pkg.find("w:CustomAction[@Id='ProductionGuardCheck']",NS); self.assertEqual(guard.get('Return'),'check'); self.assertEqual(guard.get('BinaryRef'),'ProductionGuardBinary')
  self.assertIn('[OriginalDatabase]',guard.get('ExeCommand')); self.assertIn('--check',guard.get('ExeCommand'))
  step=pkg.find("w:InstallExecuteSequence/w:Custom[@Action='ProductionGuardCheck']",NS); self.assertEqual(step.get('Before'),'InstallInitialize'); self.assertIsNone(step.get('Condition'))
  self.assertEqual(pkg.find("w:Property[@Id='CandidateShippingState']",NS).get('Value'),'NO_GO')
  upgrades=pkg.findall('w:Upgrade',NS)
  self.assertIn('765DFBBE-AB8C-4849-BB07-126909B0BE96',[u.get('Id').upper() for u in upgrades])
  self.assertTrue(all(v.get('OnlyDetect')=='yes' for u in upgrades for v in u.findall('w:UpgradeVersion',NS)))
  self.assertIsNone(pkg.find('w:MajorUpgrade',NS))
  self.assertNotIn('RemoveExistingProducts',(BASE/'Package.wxs').read_text(encoding='utf-8'))
 def test_guard_cli_agrees_with_authoring(self):
  root=ET.parse(BASE/'Package.wxs').getroot()
  command=root.find(".//w:CustomAction[@Id='ProductionGuardCheck']",NS).get('ExeCommand')
  cli=(BASE.parents[2]/'shared/production-migration/Guard/Program.cs').read_text(encoding='utf-8')
  for flag in ('--check','--receipt','--receipt-sha256','--target','--edition','--version','--package'):
   self.assertIn(flag,command); self.assertIn(flag,cli)
  self.assertIn('SHA256.HashData(package)',cli)
 def test_component_isolation_and_data(self):
  pkg=ET.parse(BASE/'Package.wxs').getroot(); old=ET.parse(BASE.parent/'active-l3/Package.wxs').getroot()
  guids={c.get('Guid') for c in pkg.findall('.//w:Component',NS)}; legacy={c.get('Guid') for c in old.findall('.//w:Component',NS)}
  self.assertEqual(len(guids),5); self.assertFalse(guids & legacy)
  for g in guids: uuid.UUID(g)
  self.assertNotIn('ProgramData',ET.tostring(pkg,encoding='unicode'))
  updater=pkg.find(".//w:ServiceInstall[@Id='InstallUpdater']",NS); self.assertEqual(updater.get('Start'),'disabled')
  control=pkg.find(".//w:ServiceControl[@Name='KermariaVpnUpdater']",NS); self.assertIsNone(control.get('Start'))
  self.assertEqual({x.get('Name') for x in pkg.findall('.//w:ServiceInstall',NS)},{'KermariaVpnService','KermariaVpnPolicy','KermariaVpnTrayManager','KermariaVpnTunnel','KermariaVpnUpdater'})
 def test_payload_deterministic_and_refuses_secrets(self):
  with tempfile.TemporaryDirectory(dir=BASE.parents[2]/'.codex'/'prod-client-20261114') as tmp:
   d=Path(tmp); src=d/'payload';src.mkdir();(src/'Kermaria.L3Active.Client.exe').write_bytes(b'x');(src/'a.dll').write_bytes(b'x')
   paths=[d/'a.wxs',d/'b.wxs']
   for out in paths: subprocess.run([sys.executable,str(BASE/'payload.py'),str(src),str(out)],check=True,capture_output=True)
   self.assertEqual(paths[0].read_bytes(),paths[1].read_bytes())
   r=ET.parse(paths[0]).getroot(); ids=[c.get('Guid') for c in r.findall('.//w:Component',NS)]
   self.assertEqual(len(ids),len(set(ids))); [uuid.UUID(i) for i in ids]
   (src/'secret.pfx').write_bytes(b'not a secret')
   self.assertNotEqual(subprocess.run([sys.executable,str(BASE/'payload.py'),str(src),str(d/'bad.wxs')],capture_output=True).returncode,0)
 def test_risk_and_build_contract(self):
  m=json.loads((BASE/'risk-matrix.json').read_text(encoding='utf-8')); self.assertEqual(m['CandidateShippingState'],'NO_GO'); self.assertFalse(m['gateIntent']['receiptCreated']); self.assertIn('legacy_msi_retirement',m['gates']); self.assertEqual(m['legacy071']['productCode'],'{54EB92B8-570E-4DC5-B6F8-5502CD44014B}'); self.assertEqual(m['gateIntent']['implementation'],'GUARD_IMPLEMENTED_NATIVE_GATES_NO_GO')
  self.assertTrue(any(r.get('status')=='NATIVE_BOOTSTRAP_BLOCKED_NO_GO' for r in m['risks']))
  b=(BASE/'Build-ProductionCandidate.ps1').read_text(encoding='utf-8')
  self.assertNotIn("dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/",b)
  self.assertIn("NativeLab|LAB_ONLY|ApplyLab|",b)
  for token in ['ProductionGuard missing mandatory native clone legacy_msi_retirement gate','SourceCommit mismatch','Clean worktree required','Worktree changed during build','PROD_CANDIDATE','NO_GO','--self-contained true','77931DA59EA5084AA8538C084B816C2CBFEEA034'] : self.assertIn(token,b)
if __name__=='__main__': unittest.main()
