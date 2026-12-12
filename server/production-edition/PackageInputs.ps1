function Assert-ProductionPackageInput([string]$RelativePath,[string]$FullPath) {
 $dangerous=$RelativePath -match '(?i)(\.(pfx|p12|key|pem|pvk)$|(^|/)(policy\.(json|sig)|.*private.*|.*-key\..*|journal-key.*|kvp-port-change.*|kvp-policy-authority.*))'
 if(-not $dangerous){return}
 $name=[IO.Path]::GetFileName($FullPath)
 $runtime=@('System.Private.CoreLib.dll','System.Private.DataContractSerialization.dll','System.Private.Uri.dll','System.Private.Xml.dll','System.Private.Xml.Linq.dll')
 if($name -in $runtime -and $RelativePath -match '^(api|crl|host|guard)/System\.Private\.[A-Za-z.]+\.dll$'){
  $signature=Get-AuthenticodeSignature -LiteralPath $FullPath
  if($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -match '(^|, )O=Microsoft Corporation(,|$)'){return}
 }
 throw "Forbidden packaged file: $RelativePath"
}

function Get-ServerBuildSourcePaths {
 @('Directory.Build.props','Cargo.toml','Cargo.lock','crates/kvp-core','crates/kvp-protocol','crates/kvp-switch','crates/kvp-router','crates/kvp-transport-quic','crates/kvp-server/src','crates/kvp-server/Cargo.toml','crates/kvp-policy','shared/Kermaria.Configuration','shared/packaging','shared/production-migration/Guard','server/production-edition','server/tcp-ingress/TcpIngress','server/ssl-tls-service-host/Protection.cs','server/ssl-tls-service-host/Job.cs','server/pki/CrlService','server/pki/Kermaria.Crl','server/control-api/Kermaria.CommercialHost','server/control-api/Kermaria.ControlApi/CommercialControl.cs','server/control-api/Kermaria.ControlApi/CommercialConfigurationAuthority.cs','server/control-api/Kermaria.ControlApi/CommercialHaConfiguration.cs','server/control-api/Kermaria.ControlApi/EngineProvisionApi.cs','server/control-api/Kermaria.ControlApi/EngineAdmissionMaintenance.cs','server/control-api/Kermaria.ControlApi/CommercialSessionsApi.cs','server/control-api/Kermaria.ControlApi/IngressProvisioning.cs','server/control-api/Kermaria.ControlApi/IngressPreferenceApi.cs','server/control-api/Kermaria.ControlApi/IngressRuntimeApi.cs','server/control-api/Kermaria.ControlApi/UpdatePackageAuthenticode.cs','server/web/src','server/web/index.html','server/web/package.json','server/web/package-lock.json','server/web/tsconfig.json','server/web/vite.config.ts')
 @(
   'crates/kvp-ipsec',
   'shared/Kermaria.NetworkAccess',
   'server/control-api/Kermaria.ControlApi/CommercialConfigurationAuthority.Coordination.cs',
   'server/control-api/Kermaria.ControlApi/CommercialConfigurationAuthority.ExternalExclusion.cs',
   'server/control-api/Kermaria.ControlApi/CommercialHaExternalExclusionSettings.cs',
   'server/control-api/Kermaria.ControlApi/CommercialHaExternalExclusionClient.cs',
   'server/control-api/Kermaria.ControlApi/HaPeerHeartbeat.cs',
   'server/control-api/Kermaria.ControlApi/CommercialHaZabbixObservation.cs',
   'server/control-api/Kermaria.ControlApi/CommercialHaZabbixClient.cs',
   'server/control-api/Kermaria.ControlApi/WindowsHaObservations.cs',
   'server/control-api/Kermaria.ControlApi/CommercialDirectoryAuthenticationApi.cs',
   'server/control-api/Kermaria.ControlApi/CommercialAdPolicyMembership.cs',
   'server/control-api/Kermaria.ControlApi/CommercialDirectoryPipeService.cs',
   'server/control-api/Kermaria.ControlApi/PasswordNetworkGrantSigner.cs',
   'server/control-api/Kermaria.ControlApi/PasswordNetworkGrantPipe.cs',
   'server/control-api/Kermaria.ControlApi/CommercialPasswordNetworkSignerApi.cs',
   'server/control-api/Kermaria.ControlApi/CommercialHubProfileExport.cs',
   'server/control-api/Kermaria.ControlApi/CommercialNativeBrokerHost.cs',
   'server/control-api/Kermaria.ControlApi/NetworkGrantAuthority.cs',
   'server/control-api/Kermaria.ControlApi/EnginePolicyTransitionApi.cs',
   'server/control-api/Kermaria.ControlApi/CommercialIdentityApi.cs',
   'server/control-api/Kermaria.ControlApi/CommercialLocalRightsPublication.cs',
   'server/control-api/Kermaria.ControlApi/CommercialManagedPolicy.cs',
   'server/control-api/Kermaria.ControlApi/CommercialPolicyAuthoringApi.cs'
   'server/control-api/Kermaria.ControlApi/EnginePackageRefresh.cs'
 )
}
