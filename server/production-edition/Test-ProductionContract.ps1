$ErrorActionPreference='Stop'
$plan=& (Join-Path $PSScriptRoot 'Get-MigrationPlan.ps1')
if($plan.scope -cne 'COMMERCIAL_EMPTY_INSTALL' -or $plan.status -cne 'EMPTY_UNCONFIGURED' -or $plan.defaultDataAdmission -cne 'DENY'){throw 'Neutral installation contract missing'}
foreach($name in @('networkObjects','organizations','hubs','addressPools','routes','dns','dhcp','acl','transports','modules','pkiProviders','trustAnchors')){if(@($plan.$name).Count -ne 0){throw "Automatic business configuration: $name"}}
if($null -ne $plan.portPlan.defaultPort -or $plan.portPlan.fixedPort -ne $false -or $plan.persistentData.reset -ne $false -or $plan.persistentData.exportPrivateKeys -ne $false){throw 'Network default or security reset introduced'}
if(@($plan.services).Count -ne 1 -or $plan.services[0].role -cne 'configuration_console' -or $plan.services[0].startMode -cne 'Manual'){throw 'Unrequested data service activation'}
'PASS generic empty server contract; zero business objects, no forced endpoint/PKI and no data/trust initialization'