# Requires PowerShell 7+ and .NET 10 SDK
$ErrorActionPreference = "Stop"

$sampleDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $sampleDir "..\..")
$toolDll = Join-Path $repoRoot "GlobalTools\bin\Release\net9.0\publish\GlobalTools.dll"

if (-not (Test-Path $toolDll)) {
    Write-Host "Publishing Obfuscar tool..."
    dotnet publish (Join-Path $repoRoot "GlobalTools\GlobalTools.csproj") -c Release -f net9.0
}

Write-Host "Building .NET 10 sample projects..."
dotnet build (Join-Path $sampleDir "Host\Host.csproj") -c Release
dotnet build (Join-Path $sampleDir "SamplePlugin\SamplePlugin.csproj") -c Release

$hostOut = Join-Path $sampleDir "Host\bin\Release\net10.0"
$pluginOut = Join-Path $sampleDir "SamplePlugin\bin\Release\net10.0"
$obfHostOut = Join-Path $sampleDir "out\obf-host"
$obfPluginOut = Join-Path $sampleDir "out\obf-plugin"
$seed = "sample-build-seed-2026"

Write-Host "`n--- 1. Unobfuscated run ---"
$unobfResult = dotnet (Join-Path $hostOut "Host.dll") (Join-Path $pluginOut "SamplePlugin.dll")
Write-Host $unobfResult

Write-Host "`n--- 2. Obfuscating Host+Contracts and SamplePlugin in separate seeded runs ---"
New-Item -ItemType Directory -Force -Path $obfHostOut, $obfPluginOut | Out-Null
Copy-Item (Join-Path $hostOut "Host.runtimeconfig.json") $obfHostOut -Force
Copy-Item (Join-Path $hostOut "Host.deps.json") $obfHostOut -Force

$hostCfg = Join-Path $sampleDir "out\obfuscar-host.xml"
@"
<?xml version="1.0"?>
<Obfuscator>
  <Var name="InPath" value="$hostOut" />
  <Var name="OutPath" value="$obfHostOut" />
  <Var name="Seed" value="$seed" />
  <Module file="`$(InPath)\Contracts.dll" />
  <Module file="`$(InPath)\Host.dll" />
</Obfuscator>
"@ | Set-Content $hostCfg

$pluginCfg = Join-Path $sampleDir "out\obfuscar-plugin.xml"
@"
<?xml version="1.0"?>
<Obfuscator>
  <Var name="InPath" value="$pluginOut" />
  <Var name="OutPath" value="$obfPluginOut" />
  <Var name="Seed" value="$seed" />
  <AssemblySearchPath path="$hostOut" />
  <Module file="`$(InPath)\SamplePlugin.dll" />
</Obfuscator>
"@ | Set-Content $pluginCfg

$env:DOTNET_ROLL_FORWARD = "Major"
dotnet $toolDll $hostCfg
dotnet $toolDll $pluginCfg

Write-Host "`n--- 3. Obfuscated run (with matching seed verification) ---"
$obfResult = dotnet (Join-Path $obfHostOut "Host.dll") (Join-Path $obfPluginOut "SamplePlugin.dll") --seed $seed
Write-Host $obfResult

if ($unobfResult -ne $obfResult) {
    throw "Output mismatch! Unobfuscated='$unobfResult' vs Obfuscated='$obfResult'"
}

Write-Host "`n--- 4. Seed mismatch rejection check ---"
$ErrorActionPreference = "Continue"
dotnet (Join-Path $obfHostOut "Host.dll") (Join-Path $obfPluginOut "SamplePlugin.dll") --seed "wrong-seed"
if ($LASTEXITCODE -eq 0) { throw "Expected wrong seed to be rejected!" }

dotnet (Join-Path $obfHostOut "Host.dll") (Join-Path $pluginOut "SamplePlugin.dll") --seed $seed
if ($LASTEXITCODE -eq 0) { throw "Expected unobfuscated plugin to be rejected!" }
$ErrorActionPreference = "Stop"

Write-Host "`nSample verified successfully!"
