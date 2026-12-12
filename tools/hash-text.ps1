# SHA-256 of the PE .text section.
# This is the ATTEST hash and belongs in builds.sha only.
# It is NOT the value for meta.sha256 - that is the SHA-256 of the whole package.zip,
# because the launcher verifies the downloaded zip against it (Loader/update.cpp:426).

param([Parameter(Mandatory)][string]$Exe)
$b  = [IO.File]::ReadAllBytes((Resolve-Path $Exe))
$pe = [BitConverter]::ToInt32($b, 0x3C)
$n  = [BitConverter]::ToUInt16($b, $pe + 6)
$sh = $pe + 24 + [BitConverter]::ToUInt16($b, $pe + 20)
for ($i = 0; $i -lt $n; $i++) {
  $o = $sh + $i * 40
  if ([Text.Encoding]::ASCII.GetString($b, $o, 5) -ne ".text") { continue }
  $raw = [BitConverter]::ToUInt32($b, $o + 20)
  $len = [BitConverter]::ToUInt32($b, $o + 16)
  $sha = [Security.Cryptography.SHA256]::Create()
  ([BitConverter]::ToString($sha.ComputeHash($b[$raw..($raw + $len - 1)])) -replace '-','').ToLower()
  break
}
