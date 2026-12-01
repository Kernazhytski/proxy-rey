param([Parameter(Mandatory)][string]$Signed, [Parameter(Mandatory)][string]$Built,
      [Parameter(Mandatory)][string]$SignTool)
$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $Signed
$signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
    throw 'The guard needs a valid Microsoft kernel release signature.'
}
& $SignTool verify /kp $file.FullName
if ($LASTEXITCODE) { throw 'Kernel signing policy rejected the driver.' }

# The signer can change the checksum and certificate directory, and append
# the WIN_CERTIFICATE. All loaded bytes must match this build of the guard.
function Get-ImageDigest([string]$Path, [bool]$ExpectCertificate) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $pe = [BitConverter]::ToInt32($bytes, 0x3c)
    $optional = $pe + 24
    if ([BitConverter]::ToUInt32($bytes,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes,$optional) -ne 0x20b) { throw 'Invalid PE32+ image.' }
    $cert = $optional + 112 + 8 * 4
    $end = [BitConverter]::ToUInt32($bytes,$cert)
    $size = [BitConverter]::ToUInt32($bytes,($cert + 4))
    if ($ExpectCertificate) {
        if ($end -le $cert -or !$size -or ([long]$end + $size) -ne $bytes.Length) { throw 'Unexpected certificate range.' }
    } else {
        if ($end -or $size) { throw 'Expected an unsigned reference build.' }
        $end = $bytes.Length
    }
    [Array]::Clear($bytes, ($optional + 64), 4)
    [Array]::Clear($bytes, $cert, 8)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [Convert]::ToBase64String($sha.ComputeHash($bytes, 0, $end)) } finally { $sha.Dispose() }
}
if ((Get-ImageDigest $file.FullName $true) -ne (Get-ImageDigest $Built $false)) { throw 'Signed image differs from this build of ProxyReyGuard.' }
