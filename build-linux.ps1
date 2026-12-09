$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location $PSScriptRoot

& (Join-Path $PSScriptRoot 'build-core.ps1') -TargetOS linux -OutputDirectory '.build/linux-amd64'
$dir = Join-Path $PSScriptRoot '.build/nfpm'
New-Item -ItemType Directory -Force $dir, 'dist' | Out-Null
$version = '2.49.0'
$archive = Join-Path $dir 'tool.zip'
if (!(Test-Path -LiteralPath $archive)) {
    Invoke-WebRequest -UseBasicParsing "https://github.com/goreleaser/nfpm/releases/download/v$version/nfpm_${version}_Windows_x86_64.zip" -OutFile $archive
}
if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne 'E410472F50B580C05087ACC9A8E62BBE617A9E17226AFF274F207C3B1BD31C5F') {
    throw 'nFPM archive checksum mismatch.'
}
Expand-Archive -LiteralPath $archive -DestinationPath $dir -Force
$packages = [ordered]@{
    deb = 'proxyrey_1.0.5-1_amd64.deb'
    rpm = 'proxyrey-1.0.5-1.x86_64.rpm'
    archlinux = 'proxyrey-1.0.5-1-x86_64.pkg.tar.zst'
}
$checksums = foreach ($kind in $packages.Keys) {
    $file = $packages[$kind]
    $target = Join-Path 'dist' $file
    & (Join-Path $dir 'nfpm.exe') package -f linux/nfpm.yaml -p $kind -t $target | Out-Host
    if ($LASTEXITCODE) { throw "Unable to build $file." }
    (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $file
}
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'dist/SHA256SUMS-linux.txt'), ($checksums -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
