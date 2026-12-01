param([string]$Tools = (Join-Path $PSScriptRoot '..\.build\guard-tools'))
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Directory]::CreateDirectory($Tools) | Out-Null
function Install-Archive($Name, $File, $Url, $Expected, $Marker) {
    $target = Join-Path $Tools $Name
    if (Test-Path -LiteralPath (Join-Path $target $Marker)) { return }
    $archive = Join-Path $Tools $File
    if (!(Test-Path -LiteralPath $archive)) {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $archive
    }
    if ((Get-FileHash -LiteralPath $archive).Hash -ne $Expected) { throw "Checksum mismatch for $Name." }
    $stage = Join-Path $Tools ([guid]::NewGuid().ToString('N'))
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $stage)
    if (!(Test-Path -LiteralPath (Join-Path $stage $Marker))) { throw "Missing $Marker in $Name." }
    [IO.Directory]::Move($stage, $target)
}
$version = '10.0.26100.1'
$packages = @(
    @('microsoft.windows.sdk.cpp','B4730A467A8F29145FC0136B2B3F626767E985F6AA6E32F1352953C38D6FF5D2','c\Include\10.0.26100.0\um\Windows.h'),
    @('microsoft.windows.sdk.cpp.x64','7670843DDEE568CA1E89B0FEB36046EDE6A3DF5DBF5FA0106EC2EEE9E8224E38','c\um\x64\fwpuclnt.lib'),
    @('microsoft.windows.wdk.x64','247B2919AE451F65BA5F1CD51C7C39730FB0FC383D607F3E8AB317FDDC8A8239','c\Include\10.0.26100.0\km\ntifs.h')
)
foreach ($p in $packages) {
    $name = $p[0]
    Install-Archive $name "$name.nupkg" "https://api.nuget.org/v3-flatcontainer/$name/$version/$name.$version.nupkg" $p[1] $p[2]
}
if (!(Test-Path -LiteralPath (Join-Path $Tools 'zig\ziglang\zig.exe'))) {
    $meta = Invoke-RestMethod 'https://pypi.org/pypi/ziglang/0.14.1/json'
    $wheel = @($meta.urls | Where-Object { $_.filename -like '*-win_amd64.whl' })
    if ($wheel.Count -ne 1) { throw 'Windows x64 Zig package missing.' }
    Install-Archive 'zig' 'zig.whl' $wheel[0].url 'E4F7E089A44D5CE34181853A90CDB8456E63C6640F5D44B844A117055326C375' 'ziglang\zig.exe'
}
