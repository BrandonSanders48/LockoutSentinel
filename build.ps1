param([switch]$Stage)
$ErrorActionPreference = 'Stop'

$sourcePath = Join-Path $PSScriptRoot 'LockoutSentinel.ps1'
$iconPath = Join-Path $PSScriptRoot 'LockoutSentinel.ico'
$outputDirectory = Join-Path $PSScriptRoot 'dist'
$outputName = if ($Stage) { 'LockoutSentinel.next.exe' } else { 'LockoutSentinel.exe' }
$outputPath = Join-Path $outputDirectory $outputName

if (-not (Get-Command Invoke-PS2EXE -ErrorAction SilentlyContinue)) {
    throw 'PS2EXE is required. Install it with: Install-Module ps2exe -Scope CurrentUser'
}

if (-not (Test-Path -LiteralPath $sourcePath)) {
    throw "Application script not found: $sourcePath"
}

$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }

$source=[IO.File]::ReadAllText($sourcePath)
if ($source -notmatch '(?m)^\$script:appVersion=''(\d+\.\d+\.\d+)''') { throw 'Expected appVersion in major.minor.patch format.' }
$version=$Matches[1]+'.0'

New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
Invoke-PS2EXE -inputFile $sourcePath -outputFile $outputPath -iconFile $iconPath -noConsole -STA -title 'Lockout Sentinel' -description 'Active Directory account lockout monitor' -company 'Brandon' -product 'Lockout Sentinel' -version $version
Write-Host "Built $outputPath"
