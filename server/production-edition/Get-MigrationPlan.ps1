[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot 'roles.json'
$plan = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
if ($plan.schema -cne 'kermaria-server-production-roles-plan-v1' -or $plan.status -cne 'PLANNED_ONLY_NO_GO' -or $plan.automaticDeletion -ne $false -or $plan.persistentData.exportPrivateKeys -ne $false -or $plan.persistentData.reset -ne $false) { throw 'Migration plan contract invalid.' }
# Returns proposals, never performs inventory, installation or modification.
$plan
