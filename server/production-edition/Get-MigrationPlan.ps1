[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot 'roles.json'
$plan = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if ($plan.schema -cne 'kermaria-server-production-roles-plan-v1' -or $plan.status -cne 'EMPTY_UNCONFIGURED' -or $plan.automaticDeletion -ne $false -or $plan.persistentData.exportPrivateKeys -ne $false -or $plan.persistentData.reset -ne $false -or $plan.defaultDataAdmission -cne 'DENY') { throw 'Commercial empty-install contract invalid.' }
# Returns proposals, never performs inventory, installation or modification.
$plan
