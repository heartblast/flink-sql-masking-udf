<#
.SYNOPSIS
    Build and deploy the Flink SQL masking UDF JAR (Windows / PowerShell).

.DESCRIPTION
    Runs the Maven build (unless -SkipBuild) and copies the resulting thin JAR to
    a target directory locally, or to a remote Flink host via scp when -RemoteHost
    is supplied. The JAR is referenced from Flink SQL through ADD JAR / USING JAR.

.PARAMETER UdfDir
    Target directory for the JAR. Default: /data/stream/flink/udf

.PARAMETER RemoteHost
    If set (e.g. flink@10.0.0.5), deploy over scp instead of copying locally.

.PARAMETER SkipBuild
    Skip the Maven build and deploy the existing JAR in target/.

.EXAMPLE
    powershell -File scripts/deploy.ps1

.EXAMPLE
    powershell -File scripts/deploy.ps1 -RemoteHost flink@10.0.0.5 -UdfDir /data/stream/flink/udf
#>
[CmdletBinding()]
param(
    [string]$UdfDir = "/data/stream/flink/udf",
    [string]$RemoteHost = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

if (-not $SkipBuild) {
    Write-Host "[deploy] building distribution JAR (mvn -B clean verify)"
    & mvn -B clean verify
    if ($LASTEXITCODE -ne 0) { throw "Maven build failed with exit code $LASTEXITCODE" }
}

$jar = Get-ChildItem -Path "target" -Filter "flink-sql-masking-udf-*.jar" -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($null -eq $jar) {
    throw "No distribution JAR found in target/. Build first (omit -SkipBuild)."
}
$jarName = $jar.Name

if ([string]::IsNullOrEmpty($RemoteHost)) {
    # Local copy. On Windows a POSIX-style UdfDir is typically a mounted share;
    # override -UdfDir with a Windows path (e.g. D:\flink\udf) as needed.
    Write-Host "[deploy] local: $jarName -> $UdfDir"
    New-Item -ItemType Directory -Force -Path $UdfDir | Out-Null
    Copy-Item -Force -Path $jar.FullName -Destination (Join-Path $UdfDir $jarName)
} else {
    Write-Host "[deploy] remote: $jarName -> ${RemoteHost}:$UdfDir/"
    & ssh $RemoteHost "mkdir -p '$UdfDir'"
    if ($LASTEXITCODE -ne 0) { throw "ssh mkdir failed with exit code $LASTEXITCODE" }
    & scp $jar.FullName "${RemoteHost}:$UdfDir/$jarName"
    if ($LASTEXITCODE -ne 0) { throw "scp failed with exit code $LASTEXITCODE" }
}

Write-Host "[deploy] done. JAR available at $UdfDir/$jarName"
Write-Host ""
Write-Host "Next: in the Flink SQL Client / SQL Gateway run"
Write-Host "  ADD JAR 'file://$UdfDir/$jarName';"
Write-Host "  -- then the CREATE TEMPORARY SYSTEM FUNCTION statements in sql/register-functions.sql"
