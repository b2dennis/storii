# Builds the release zips of the Windows app (run on Windows, from a short path such as C:\src\storii):
#
#   powershell -ExecutionPolicy Bypass -File windows\package.ps1            # x64 and ARM64
#   powershell -ExecutionPolicy Bypass -File windows\package.ps1 -Arch x64
#
# Writes build\windows-app\storii-<version>-windows-app-<arch>.zip. Copy them to build/windows-app where `just dist`
# runs: it adds them to the release files.
param([ValidateSet('x64', 'arm64')][string[]]$Arch = @('x64', 'arm64'))
$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
$project = Join-Path $PSScriptRoot 'Storii\Storii.csproj'
$version = ([xml](Get-Content $project -Raw)).SelectSingleNode('//Version').InnerText
$out = Join-Path $root 'build\windows-app'
New-Item -ItemType Directory -Force $out | Out-Null

foreach ($a in $Arch) {
    $name = "storii-$version-windows-app-$a"
    $stage = Join-Path $out $name
    Remove-Item $stage, "$stage.zip" -Recurse -Force -ErrorAction SilentlyContinue
    $platform = if ($a -eq 'arm64') { 'ARM64' } else { 'x64' }
    # EnableMsixTooling: without it publish leaves out Storii.pri, and the app crashes at startup (0xC000027B).
    dotnet publish $project -c Release -r "win-$a" "-p:Platform=$platform" -p:DebugType=none -p:EnableMsixTooling=true -o $stage
    if ($LASTEXITCODE) { throw "dotnet publish failed for $a ($LASTEXITCODE)" }
    foreach ($f in 'Storii.exe', 'Storii.pri') {
        if (-not (Test-Path "$stage\$f")) { throw "$a has no $f" }
    }
    Copy-Item "$root\LICENSE", "$root\README.md" $stage
    # Not Compress-Archive: in Windows PowerShell it writes backslashes into the zip, which breaks other unzip tools.
    & "$env:SystemRoot\System32\tar.exe" -a -c -f "$stage.zip" -C $out $name
    if ($LASTEXITCODE) { throw "zipping failed for $a ($LASTEXITCODE)" }
    Remove-Item $stage -Recurse -Force
    Get-FileHash "$stage.zip" -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  $name.zip" }
}
