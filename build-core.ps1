param([string] $OutputDirectory = 'dist', [ValidateSet('windows','linux')][string] $TargetOS = 'windows')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location $PSScriptRoot

$cache = Join-Path $PSScriptRoot '.build'
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
New-Item -ItemType Directory -Force $cache, $output | Out-Null
$go = Join-Path $cache 'go\bin\go.exe'
if (!(Test-Path -LiteralPath $go)) {
    $fileName = 'go1.25.11.windows-amd64.zip'
    $archive = Join-Path $cache $fileName
    if (!(Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest -UseBasicParsing "https://go.dev/dl/$fileName" -OutFile $archive
    }
    if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne 'B7401F1B41517428E537493316256FB7CF03C66A130A0103AB07F3A2152E2112') { throw 'Go archive checksum mismatch.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $cache -Force
}

$env:CGO_ENABLED = '0'
$env:GOOS = $TargetOS
$env:GOARCH = 'amd64'
$env:GOCACHE = Join-Path $cache 'gocache'
$env:GOMODCACHE = Join-Path $cache 'modules'
$env:GOWORK = 'off'
$moduleJson = & $go mod download -json github.com/sagernet/sing-box
if ($LASTEXITCODE -ne 0) { throw 'Unable to retrieve the sing-box source.' }
$module = ($moduleJson -join [Environment]::NewLine) | ConvertFrom-Json
if (!$module.Version -or !(Test-Path -LiteralPath $module.Dir -PathType Container)) { throw 'Invalid sing-box module metadata.' }

# Give this app's in-process connection-owner resolver priority in a
# private copy. The module cache and every other sing-box build stay intact.
$upstream = Join-Path $cache "sing-box-$($module.Version)"
$copyComplete = Join-Path $upstream '.proxyrey-source'
if (!(Test-Path -LiteralPath $copyComplete)) {
    New-Item -ItemType Directory -Force $upstream | Out-Null
    & robocopy.exe $module.Dir $upstream /E /COPY:DT /R:2 /W:1 /NFL /NDL /NJH /NJS /NC /NS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'Unable to copy the sing-box source.' }
    New-Item -ItemType File -Force $copyComplete | Out-Null
}
$router = Join-Path $module.Dir 'route\router.go'
$source = [IO.File]::ReadAllText($router).Replace("`r`n", "`n")
$marker = 'if r.platformInterface != nil && r.platformInterface.UsePlatformConnectionOwnerFinder() {'
if (($source.Split(@($marker), [StringSplitOptions]::None)).Length -ne 2) { throw 'Unsupported sing-box router source.' }
$override = 'if searcher := service.FromContext[process.Searcher](r.ctx); searcher != nil {' + "`n`t`t`t" +
    'r.processSearcher = searcher' + "`n`t`t" + '} else ' + $marker
$patched = Join-Path $upstream 'route\router.go'
$workfile = Join-Path $cache 'build.work'
$utf8 = New-Object Text.UTF8Encoding($false)
(Get-Item -LiteralPath $patched).IsReadOnly = $false
[IO.File]::WriteAllText($patched, $source.Replace($marker, $override), $utf8)
# A reused socket tuple must be attributed to its current owner.
$ownerFile = 'route\process_cache.go'
$ownerSource = [IO.File]::ReadAllText((Join-Path $module.Dir $ownerFile))
$cached = 'r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), originDestination)'
if (($ownerSource.Split(@($cached), [StringSplitOptions]::None)).Length -ne 2) { throw 'Unsupported owner lookup source.' }
$fresh = 'process.FindProcessInfo(r.processSearcher, ctx, metadata.Network, metadata.Source.AddrPort(), originDestination)'
$ownerTarget = Join-Path $upstream $ownerFile
(Get-Item -LiteralPath $ownerTarget).IsReadOnly = $false
[IO.File]::WriteAllText($ownerTarget, $ownerSource.Replace($cached, $fresh), $utf8)
$work = "go 1.25.5`n`nuse ..`n`nreplace github.com/sagernet/sing-box => ./sing-box-$($module.Version)`n"
[IO.File]::WriteAllText($workfile, $work, $utf8)
$env:GOWORK = $workfile

# Expose the upstream socket identity so Linux can resolve the actual owning PID.
Copy-Item -Force (Join-Path $PSScriptRoot 'linux/socket_identity.go.in') (Join-Path $upstream 'common/process/proxyrey_identity_linux.go')
$binary = if ($TargetOS -eq 'linux') { 'proxyrey-core' } else { 'ProxyRey.Core.exe' }
$tags = 'with_gvisor,with_utls'
& $go build -tags $tags -buildvcs=false -trimpath -o (Join-Path $output $binary) ./core
if ($LASTEXITCODE -ne 0) { throw 'Core build failed.' }

if ($TargetOS -eq 'windows') {
    $wintun = Join-Path $cache 'wintun\wintun'
    $wintunDll = Join-Path $wintun 'bin\amd64\wintun.dll'
    if (!(Test-Path -LiteralPath $wintunDll)) {
        $archive = Join-Path $cache 'wintun-0.14.1.zip'
        Invoke-WebRequest -UseBasicParsing 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $archive
        if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') { throw 'Wintun archive checksum mismatch.' }
        Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $cache 'wintun') -Force
    }
    if ((Get-FileHash $wintunDll -Algorithm SHA256).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') {
        throw 'Wintun DLL checksum mismatch.'
    }
    Copy-Item -LiteralPath $wintunDll -Destination $output -Force
    Copy-Item -LiteralPath (Join-Path $wintun 'LICENSE.txt') -Destination (Join-Path $output 'Wintun-LICENSE.txt') -Force
}
Copy-Item -LiteralPath (Join-Path $module.Dir 'LICENSE') -Destination (Join-Path $output 'sing-box-LICENSE.txt') -Force
& (Join-Path $PSScriptRoot 'installer\write-notices.ps1') -Go $go -Tags $tags -Output (Join-Path $output 'THIRD-PARTY-NOTICES.txt')
