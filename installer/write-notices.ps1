param([Parameter(Mandatory)][string]$Go, [Parameter(Mandatory)][string]$Tags,
      [Parameter(Mandatory)][string]$Output)
$ErrorActionPreference = 'Stop'
$packages = & $Go list -buildvcs=false -tags $Tags -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}}|{{.Module.Dir}}|{{.Dir}}{{end}}{{else}}Go|{{.Root}}|{{.Dir}}{{end}}' ./core
if ($LASTEXITCODE) { throw 'Unable to list dependencies for the release notices.' }

# Include package-specific notices as well as each linked module's license.
$dirs = @{}
$notices = [Collections.Generic.List[string]]::new()
foreach ($line in ($packages | Where-Object { $_ } | Sort-Object -Unique)) {
    $module, $root, $path = $line -split '\|', 3
    while ($path -and !$dirs.ContainsKey($path)) {
        $dirs[$path] = $true
        $files = Get-ChildItem -LiteralPath $path -File | Where-Object {
            $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT|UNLICENSE|PATENTS)([._-].*)?$'
        } | Sort-Object Name
        foreach ($file in $files) {
            $relative = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
            $notices.Add("$module / $relative")
            $notices.Add([IO.File]::ReadAllText($file.FullName).TrimEnd())
            $notices.Add('')
        }
        if ($path -eq $root) { break }
        $path = Split-Path -Parent $path
    }
}
if (!$notices.Count) { throw 'The release license list is empty.' }
[IO.File]::WriteAllLines($Output, $notices, [Text.UTF8Encoding]::new($false))
