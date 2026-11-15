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
