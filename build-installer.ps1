param([string]$SignedGuard)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (!$SignedGuard -or !(Test-Path -LiteralPath $SignedGuard -PathType Leaf)) {
    throw 'Supply the Microsoft-signed ProxyReyGuard.sys via -SignedGuard to build the kill switch installer.'
}
$inputDriver = (Get-Item -LiteralPath $SignedGuard).FullName
Set-Location $PSScriptRoot
$cache = Join-Path $PSScriptRoot '.build'
$source = Join-Path $PSScriptRoot 'installer\ProxyRey.wxs'
$version = ([xml][IO.File]::ReadAllText($source)).Wix.Product.Version
$stage = Join-Path $cache ("msi-$version-" + [guid]::NewGuid().ToString('N'))
$release = Join-Path $stage 'app'
[IO.Directory]::CreateDirectory($release) | Out-Null
$stagedDriver = Join-Path $release 'ProxyReyGuard.sys'
[IO.File]::Copy($inputDriver, $stagedDriver)
$guardOutput = Join-Path $stage 'reference'
& (Join-Path $PSScriptRoot 'guard\build.ps1') -Output $guardOutput
& (Join-Path $PSScriptRoot 'guard\verify-release.ps1') -Signed $stagedDriver -Built (Join-Path $guardOutput 'ProxyReyGuard.sys') -SignTool (Join-Path $cache 'guard-tools\microsoft.windows.sdk.cpp\c\bin\10.0.26100.0\x64\signtool.exe')
$wix = Join-Path $cache 'wix3141'
$dist = Join-Path $PSScriptRoot 'dist'
if (!(Test-Path -LiteralPath (Join-Path $wix 'light.exe'))) {
    New-Item -ItemType Directory -Force $cache | Out-Null
    $archive = Join-Path $cache 'wix3141-binaries.zip'
    if (!(Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest -UseBasicParsing 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip' -OutFile $archive
    }
    if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne '6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31') {
        throw 'WiX archive checksum mismatch.'
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $wix -Force
}

& (Join-Path $PSScriptRoot 'build.ps1') -OutputDirectory $release
Copy-Item -LiteralPath (Join-Path $guardOutput 'ProxyReyGuardCtl.dll'),(Join-Path $PSScriptRoot 'guard\ProxyReyGuard.inf') -Destination $release -Force
Copy-Item -LiteralPath 'README.md' -Destination (Join-Path $release 'README.md') -Force
$object = Join-Path $stage 'ProxyRey.wixobj'
$name = "ProxyRey-Setup-x64-$version.msi"
$package = Join-Path $stage $name
$util = Join-Path $wix 'WixUtilExtension.dll'
$ui = Join-Path $wix 'WixUIExtension.dll'
& (Join-Path $wix 'candle.exe') -nologo -arch x64 -out $object "-dAppFiles=$release" $source
if ($LASTEXITCODE -ne 0) { throw 'MSI compilation failed.' }
& (Join-Path $wix 'light.exe') -nologo -ext $util -ext $ui '-cultures:ru-ru' -out $package $object
if ($LASTEXITCODE -ne 0) { throw 'MSI packaging failed.' }
[IO.Directory]::CreateDirectory($dist) | Out-Null
$destination = Join-Path $dist $name
if ([IO.File]::Exists($destination)) { [IO.File]::Replace($package, $destination, $null) }
else { [IO.File]::Move($package, $destination) }
Write-Output "Installer is ready at $destination"
