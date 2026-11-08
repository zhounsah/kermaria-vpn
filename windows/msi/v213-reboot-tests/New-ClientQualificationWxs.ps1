param([Parameter(Mandatory)][string]$OriginalPackagePath, [Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
$original = [IO.Path]::GetFullPath($OriginalPackagePath)
$output = [IO.Path]::GetFullPath($OutputPath)
if ($original -eq $output -or (Test-Path -LiteralPath $output)) { throw 'Copie de sortie neuve distincte requise' }
$text = [IO.File]::ReadAllText($original)
if (($text.Split('</Package>').Count -ne 2) -or $text.Contains('V213RebootInclude') -or $text.Contains('ScheduleReboot')) { throw 'Package inattendu : ajout automatique refusé' }
$marker = '    <?include $(var.V213RebootInclude) ?>' + "`r`n  </Package>"
$result = $text.Replace('</Package>', $marker.TrimStart())
$stream = [IO.FileStream]::new($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
try { $bytes = [Text.UTF8Encoding]::new($false).GetBytes($result); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
