param(
    [string]$Tools = (Join-Path $PSScriptRoot '..\.build\guard-tools'),
    [string]$Output = (Join-Path $PSScriptRoot '..\.build\guard-bin'),
    [switch]$Tests
)
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'fetch-tools.ps1') -Tools $Tools
$v = '10.0.26100.0'
$sdk = Join-Path $Tools 'microsoft.windows.sdk.cpp\c'
$sdkLib = Join-Path $Tools "microsoft.windows.sdk.cpp.x64\c\um\x64"
$wdk = Join-Path $Tools 'microsoft.windows.wdk.x64\c'
$zig = Join-Path $Tools 'zig\ziglang\zig.exe'
[IO.Directory]::CreateDirectory($Output) | Out-Null
$base = @('--target=x86_64-pc-windows-msvc','-ffreestanding','-fms-extensions','-D_AMD64_',
    '-D_WIN32_WINNT=0x0A00','-nostdinc','-Wno-pragma-pack','-Wno-ignored-attributes','-O2',
    '-isystem',"$Tools/zig/ziglang/lib/include")
function Invoke-Tool([string[]]$Arguments) {
    & $zig @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Native build failed ($LASTEXITCODE)" }
}
$headers = @('-isystem',"$sdk/Include/$v/shared",'-isystem',"$wdk/Include/$v/km/crt",'-isystem',"$sdk/Include/$v/ucrt")
Invoke-Tool (@('clang') + $base + @('-D_KERNEL_MODE','-DNTDDI_VERSION=0x0A000008','-isystem',"$wdk/Include/$v/km") +
    $headers + @('-c',"$PSScriptRoot/driver.c",'-o',"$Output/driver.obj"))
Invoke-Tool @('lld-link','/driver','/timestamp:0','/subsystem:native','/entry:DriverEntry','/nodefaultlib','/integritycheck','/dynamicbase','/nxcompat',
    "/libpath:$wdk/Lib/$v/km/x64","/out:$Output/ProxyReyGuard.sys","$Output/driver.obj",'fwpkclnt.lib','ntoskrnl.lib')
Invoke-Tool (@('clang') + $base + @('-isystem',"$sdk/Include/$v/um") + $headers +
    @('-c',"$PSScriptRoot/control.c",'-o',"$Output/control.obj"))
Invoke-Tool @('lld-link','/dll','/noentry','/nodefaultlib','/dynamicbase','/nxcompat',"/libpath:$sdkLib",
    "/out:$Output/ProxyReyGuardCtl.dll","$Output/control.obj",'fwpuclnt.lib','kernel32.lib','advapi32.lib','iphlpapi.lib','ntdll.lib','rpcrt4.lib')
if ($Tests) {
    Invoke-Tool (@('clang') + $base + @('-isystem',"$sdk/Include/$v/um") + $headers +
        @('-c',"$PSScriptRoot/qa_rules.c",'-o',"$Output/qa.obj"))
    Invoke-Tool @('lld-link','/dll','/noentry','/nodefaultlib',"/libpath:$sdkLib",
        "/out:$Output/GuardQA.dll","$Output/qa.obj",'fwpuclnt.lib','kernel32.lib','advapi32.lib','iphlpapi.lib','ntdll.lib','rpcrt4.lib')
    Invoke-Tool @('cc','-target','x86_64-windows-gnu',"$PSScriptRoot/policy_test.c",'-o',"$Output/policy-test.exe")
    & "$Output/policy-test.exe"
    if ($LASTEXITCODE) { throw 'Policy tests failed.' }
    $qaOut = [IO.Path]::GetFullPath((Join-Path $Output 'GuardQA.exe'))
    $qaSource = Join-Path $PSScriptRoot 'GuardQA.cs'
    $app = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\app'))
    $shared = @('/r:System.Security.dll','/r:System.Web.Extensions.dll','/r:Microsoft.CSharp.dll',"$app\KillSwitch.cs","$app\Settings.cs","$app\WindowsStartup.cs")
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /platform:x64 /optimize+ /codepage:65001 "/out:$qaOut" $qaSource @shared
    if ($LASTEXITCODE) { throw 'QA build failed.' }
    $wireOut = [IO.Path]::GetFullPath((Join-Path $Output 'WireTest.exe'))
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe /platform:x64 /optimize+ /codepage:65001 "/out:$wireOut" (Join-Path $PSScriptRoot 'WireTest.cs') @shared
    if ($LASTEXITCODE) { throw 'Wire test build failed.' }
}
