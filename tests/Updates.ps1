# Standalone PowerShell 5.1 checks. No network, saved settings or AD access.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\LockoutSentinel.ps1') -NoStart
$script:checks=0
function Assert-Update($Condition,$Name) {
    if (!$Condition) { throw "Failed - $Name" }
    $script:checks++
    "OK   $Name"
}
function Assert-Rejected($Operation,$Pattern) {
    $message=''
    try { & $Operation | Out-Null } catch { $message=$_.Exception.Message }
    Assert-Update ($message -match $Pattern) "Rejected $Pattern"
}
function New-SampleRelease {
    @{ tag_name='v2.10.0'; body='Improved monitoring.'; prerelease=$false; draft=$false; assets=@(@{
        name='LockoutSentinel.exe'; state='uploaded'; size=3
        browser_download_url="https://github.com/$script:releaseRepo/releases/download/v2.10.0/LockoutSentinel.exe"
        digest='sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    }) }
}
$release=New-SampleRelease
$plan=Get-ReleasePlan $release $script:releaseRepo '2.9.9'
Assert-Update ($plan.Version -eq '2.10.0') 'Compare stable versions numerically'
Assert-Update (!(Get-ReleasePlan $release $script:releaseRepo '2.10.0')) 'No reinstall'
Assert-Update (!(Get-ReleasePlan $release $script:releaseRepo '3.0.0')) 'No downgrade'
foreach ($property in 'draft','prerelease') {
    $bad=New-SampleRelease
    $bad[$property]=$true
    Assert-Rejected { Get-ReleasePlan $bad $script:releaseRepo '2.0.0' } 'stable release'
}
$bad=New-SampleRelease
$bad.tag_name='v2.10.0-rc.1'
Assert-Rejected { Get-ReleasePlan $bad $script:releaseRepo '2.0.0' } 'stable release'
$bad=New-SampleRelease
$bad.assets[0].browser_download_url='https://example.invalid/LockoutSentinel.exe'
Assert-Rejected { Get-ReleasePlan $bad $script:releaseRepo '2.0.0' } 'asset location'
$bad=New-SampleRelease
$bad.assets[0].digest=''
Assert-Rejected { Get-ReleasePlan $bad $script:releaseRepo '2.0.0' } 'digest'
$bad.assets=@()
Assert-Rejected { Get-ReleasePlan $bad $script:releaseRepo '2.0.0' } 'needs one'
Assert-Rejected { Assert-ReleaseBytes ([byte[]](97,98)) $plan } 'size'
Assert-Rejected { Assert-ReleaseBytes ([byte[]](97,98,100)) $plan } 'SHA-256'
$state.Options.Notify=$false
$script:appVersion='2.9.9'
$script:releaseTools=[scriptblock]::Create($script:releaseTools.ToString()+[Environment]::NewLine+
    'function New-SampleRelease {'+${function:New-SampleRelease}.ToString()+'}'+[Environment]::NewLine+@'
    function Read-ReleaseContent($Uri,$Asset) {
        if ($Asset) {
            if ($Uri -ne "https://github.com/$repo/releases/download/v2.10.0/LockoutSentinel.exe") { throw 'Unexpected asset URL' }
            return ,([byte[]](97,98,99))
        }
        if ($Uri -ne "https://api.github.com/repos/$repo/releases/latest") { throw 'Unexpected endpoint' }
        $script:releaseRepo=$repo
        New-SampleRelease
    }
'@
)
Start-ReleaseCheck
[void]$state.UpdateJob.Handle.AsyncWaitHandle.WaitOne(5000)
Complete-ReleaseCheck
Assert-Update ($state.Release.Version -eq '2.10.0' -and !$state.UpdateBytes) "Check without downloading. $($state.UpdateStatus)"
Assert-Update ($state.ReleaseTag -eq 'v2.10.0' -and $state.ReleaseNotes -eq 'Improved monitoring.') 'Show the latest release changelog'
Assert-Update ($state.NextUpdate -gt (Get-Date).AddHours(5.9) -and $state.NextUpdate -le (Get-Date).AddHours(6)) 'Schedule next automatic check in six hours'
Start-ReleaseCheck -Download
[void]$state.UpdateJob.Handle.AsyncWaitHandle.WaitOne(5000)
Complete-ReleaseCheck
Assert-Update ($state.UpdateBytes.Length -eq 3 -and $state.UpdateStatus -match 'matches') 'Background verification'
function Test-InstalledBuild { $true }
$state.Active['demo']=@{}
$script:ui.UpdateDialog=@{Status=@{}; Heading=@{}; Notes=@{}; Check=@{}; Install=@{}}
Start-ReleaseCheck -Download
[void]$state.UpdateJob.Handle.AsyncWaitHandle.WaitOne(5000)
Complete-ReleaseCheck
Assert-Update ($ui.UpdateDialog.Notes.Text -eq 'Improved monitoring.') 'Display changelog in the update dialog'
Assert-Update ($state.UpdateStatus -match 'temporary unlocks') 'Defer restart with temporary unlocks'
$script:ui.UpdateDialog=$null
$state.Active.Clear()
$state.Jobs.Action=@{}
Install-Release
Assert-Update ($state.UpdateStatus -match 'account operations') 'Defer restart while unlocking'
$state.Jobs.Clear()

# Test the Windows rename and rollback logic using isolated copies of local test binaries.
$folder=Join-Path $env:TEMP ("LockoutSentinel-test-"+[guid]::NewGuid())
[void][IO.Directory]::CreateDirectory($folder)
$target=Join-Path $folder 'LockoutSentinel.exe'
$candidate=Join-Path $folder 'TestRelease.exe'
try {
    foreach ($build in @(@($target,'2.9.9.0'),@($candidate,'2.10.0.0'))) {
        $program='using System.Reflection; [assembly: AssemblyProduct("Lockout Sentinel")] [assembly: AssemblyVersion("'+$build[1]+'")] public class Fixture { public static void Main() { System.Threading.Thread.Sleep(6000); } }'
        Add-Type -TypeDefinition $program -OutputAssembly $build[0] -OutputType ConsoleApplication
    }
    $before=(Get-FileHash -LiteralPath $target).Hash
    $bytes=[IO.File]::ReadAllBytes($candidate)
    $plan.Size=$bytes.Length
    $plan.Hash=(Get-FileHash -LiteralPath $candidate).Hash
    $plan.Version='2.10.1'
    Assert-Rejected { Install-ReleaseFile $target $plan $bytes } 'product or file version'
    $plan.Version='2.10.0'
    $proc=Start-Process -FilePath $target -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 250
    function Start-Process { throw 'Simulated restart failure' }
    Assert-Rejected { Install-ReleaseFile $target $plan $bytes } 'Simulated restart failure'
    Assert-Update ((Get-FileHash -LiteralPath $target).Hash -eq $before) 'Roll back after failed launch'
    function Start-Process { param($FilePath) $script:started=$FilePath }
    Install-ReleaseFile $target $plan $bytes
    $backup=Get-ChildItem -LiteralPath $folder -Filter '*.bak'
    Assert-Update (!$proc.HasExited -and $script:started -eq $target -and (Get-FileHash $target).Hash -eq $plan.Hash) 'Replace a running test executable'
    Assert-Update ((Get-FileHash $backup.FullName).Hash -eq $before) 'Keep the prior executable'
} finally {
    if ($proc) { [void]$proc.WaitForExit(10000); $proc.Dispose() }
    foreach ($file in [IO.Directory]::GetFiles($folder)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($folder)
}
"$script:checks update checks passed"
