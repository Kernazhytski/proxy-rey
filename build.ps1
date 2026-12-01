param([switch] $UiOnly, [string] $OutputDirectory = 'dist')

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
New-Item -ItemType Directory -Force $output | Out-Null
if (!$UiOnly) {
    & (Join-Path $PSScriptRoot 'build-core.ps1') -OutputDirectory $output
}

$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
if (!(Test-Path -LiteralPath $compiler)) { throw 'Windows .NET Framework 4.8 is required.' }
$icons = Join-Path $PSScriptRoot '.build\icons'
& (Join-Path $PSScriptRoot 'app\build-icons.ps1') -OutputDirectory $icons
$references = @(
    'WPF\PresentationFramework.dll', 'WPF\PresentationCore.dll', 'WPF\WindowsBase.dll',
    'System.Xaml.dll', 'System.Security.dll', 'System.Web.Extensions.dll',
    'System.Windows.Forms.dll', 'System.Drawing.dll', 'Microsoft.CSharp.dll'
) | ForEach-Object { "/reference:$(Join-Path $framework $_)" }
$sources = @(Get-ChildItem (Join-Path $PSScriptRoot 'app') -Filter '*.cs' | ForEach-Object FullName)
$options = @('/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/codepage:65001',
    "/out:$(Join-Path $output 'ProxyRey.exe')", '/win32manifest:app\app.manifest',
    '/resource:app\Theme.xaml,ProxyRey.Theme', '/resource:app\Shell.xaml,ProxyRey.Shell',
    "/win32icon:$icons\ProxyRey.ico", "/resource:$icons\ProxyRey.ico,ProxyRey.Icon",
    "/resource:$icons\ProxyRey-Idle.ico,ProxyRey.IconIdle")
& $compiler @options @references @sources
if ($LASTEXITCODE -ne 0) { throw 'Desktop build failed.' }
Write-Output "ProxyRey is ready in $output"
