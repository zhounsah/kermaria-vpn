$ErrorActionPreference = 'Stop'
$source='D:\KermariaVPN-Speed8-20261110\client.vhdx'
$remote='F:\KermariaVPN\LAB-Speed8-20261110\client\client.vhdx'
$remoteChunk='F:\KermariaVPN\LAB-Speed8-20261110\client\transfer-block.gz'
$localChunk='D:\KermariaVPN-Speed8-20261110\transfer-block.gz'
$blockSize=64MB
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
$inputFile=[IO.File]::OpenRead($source)
try {
    $info=Invoke-Command -Session $session -ArgumentList $remote -ScriptBlock { param($p) Get-Item -LiteralPath $p | Select-Object Length,@{n='Hash';e={(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}} }
    $offset=[long]$info.Length
    if($offset -gt $inputFile.Length){throw 'Destination plus grande que la source.'}
    $hash=[Security.Cryptography.SHA256]::Create()
    try {
        $buffer=[byte[]]::new(4MB); $remaining=$offset
        while($remaining -gt 0){$n=$inputFile.Read($buffer,0,[int][Math]::Min([long]$buffer.Length,$remaining)); if($n -le 0){throw 'Source tronquée.'}; [void]$hash.TransformBlock($buffer,0,$n,$buffer,0); $remaining-=$n}
        [void]$hash.TransformFinalBlock([byte[]]::new(0),0,0)
        if([Convert]::ToHexString($hash.Hash) -cne $info.Hash){throw 'Préfixe distant différent : reprise refusée.'}
    } finally {$hash.Dispose()}
    while($offset -lt $inputFile.Length){
        $size=[int][Math]::Min([long]$blockSize,($inputFile.Length-$offset)); $data=[byte[]]::new($size); $read=0
        while($read -lt $size){$n=$inputFile.Read($data,$read,$size-$read);if($n -le 0){throw 'Source tronquée.'};$read+=$n}
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data))
        $file=[IO.File]::Create($localChunk)
        try {$gzip=[IO.Compression.GZipStream]::new($file,[IO.Compression.CompressionLevel]::Fastest,$true);try{$gzip.Write($data,0,$size)}finally{$gzip.Dispose()}}finally{$file.Dispose()}
        Copy-Item -LiteralPath $localChunk -Destination $remoteChunk -ToSession $session -Force
        Invoke-Command -Session $session -ArgumentList $remote,$remoteChunk,$offset,$size,$sha -ScriptBlock {
            param($destination,$chunk,[long]$expectedOffset,[int]$expectedSize,$expectedHash)
            $ErrorActionPreference='Stop'
            $compressed=[IO.File]::OpenRead($chunk); $plain=New-Object IO.MemoryStream
            try {$gzip=New-Object IO.Compression.GZipStream($compressed,[IO.Compression.CompressionMode]::Decompress);try{$gzip.CopyTo($plain)}finally{$gzip.Dispose()}}finally{$compressed.Dispose()}
            $bytes=$plain.ToArray(); $plain.Dispose()
            $sha256=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-','')}finally{$sha256.Dispose()}
            if($bytes.Length -ne $expectedSize -or $actual -cne $expectedHash){throw 'Bloc décompressé invalide.'}
            $out=[IO.File]::Open($destination,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try {if($out.Length -ne $expectedOffset){throw 'Offset distant différent.'};$out.Position=$expectedOffset;try{$out.Write($bytes,0,$bytes.Length);$out.Flush($true)}catch{$out.SetLength($expectedOffset);throw}}finally{$out.Dispose()}
            Remove-Item -LiteralPath $chunk -Force
        }
        $offset+=$size
        Write-Output "LAB_ONLY transfert $offset / $($inputFile.Length) octets"
    }
    $inputFile.Dispose()
    $localHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $remoteHash=Invoke-Command -Session $session -ArgumentList $remote -ScriptBlock {param($p) (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}
    if($localHash -cne $remoteHash){throw 'Empreintes finales différentes.'}
    Write-Output "LAB_ONLY SHA256 $localHash"
} finally { $inputFile.Dispose(); Remove-PSSession $session }
