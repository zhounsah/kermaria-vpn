[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
$encodings = @(
    [Text.Encoding]::GetEncoding(1252),
    [Text.Encoding]::GetEncoding(850)
)
$utf8 = [Text.UTF8Encoding]::new($false,$true)
function Badness([string]$value) {
    $score = 0
    foreach($ch in $value.ToCharArray()) {
        switch ([int][char]$ch) {
            195 { $score += 5 }
            194 { $score += 4 }
            226 { $score += 4 }
            9500 { $score += 7 }
            9516 { $score += 8 }
            212 { $score += 3 }
            65533 { $score += 100 }
        }
    }
    return $score
}
function Repair([string]$text) {
    $best = $text
    for($i=0; $i -lt 4; $i++) {
        if((Badness $best) -eq 0) { break }
        $candidate = $best
        foreach($enc in $encodings) {
            try {
                $bytes = $enc.GetBytes($best)
                $decoded = $utf8.GetString($bytes)
                if((Badness $decoded) -lt (Badness $candidate)) { $candidate = $decoded }
            } catch [ArgumentException] { }
        }
        if($candidate -ceq $best) { break }
        $best = $candidate
    }
    return $best
}
$rx = [regex]::new('"(?:\\.|[^"\\\r\n])*"')
$files = @(
    'server/web/src/App.tsx',
    'server/web/src/api.ts',
    'server/web/src/mock.ts',
    'windows/client/Kermaria.Client/MainWindow.xaml',
    'windows/client/Kermaria.Client/MainWindow.xaml.cs'
)
foreach($file in $files) {
    if(-not(Test-Path -LiteralPath $file)) { throw "Missing file: $file" }
    $path = (Resolve-Path -LiteralPath $file).Path
    $before = [IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
    $script:count = 0
    $after = $rx.Replace($before,[Text.RegularExpressions.MatchEvaluator] {
        param($match)
        $old = $match.Value
        $new = Repair $old
        if($old -cne $new) { $script:count++ }
        return $new
    })
    if($file -eq 'server/web/src/App.tsx') {
        $textNodes = [regex]::new('>([^<>{}\r\n]+)<')
        $after = $textNodes.Replace($after,[Text.RegularExpressions.MatchEvaluator] {
            param($m)
            $old=$m.Groups[1].Value
            $new=Repair $old
            if($old -cne $new) { $script:count++ }
            return '>'+$new+'<'
        })
    }
    Write-Output "$file : $script:count replacements"
    if($Apply -and $after -cne $before) {
        [IO.File]::WriteAllText($path,$after,[Text.UTF8Encoding]::new($false))
    }
}
