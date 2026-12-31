param(
    [switch]$NoStart,
    [ValidateSet('Normal','Taskbar','Tray')][string]$LaunchMode='Normal'
)
$script:appVersion='2.6.4'
$script:sourceFile=$PSCommandPath
$script:startupFolder=[Environment]::GetFolderPath([Environment+SpecialFolder]::Startup,[Environment+SpecialFolderOption]::DoNotVerify)
$script:startupModes=[ordered]@{ Off='Do not start'; Taskbar='Minimized on taskbar'; Tray='System tray only' }
$script:linkDescription='Lockout Sentinel - start at Windows sign-in'
$script:releaseRepo='BrandonSanders48/LockoutSentinel'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$nativeSource = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using System.Drawing;

public sealed class SentinelColorButton : Button
{
    public Color DisabledBackground { get; set; }
    protected override void OnPaint(PaintEventArgs e)
    {
        if (Enabled) { base.OnPaint(e); return; }
        // FlatStyle still uses the system disabled foreground on a dark surface.
        e.Graphics.Clear(DisabledBackground);
        ControlPaint.DrawBorder(e.Graphics, ClientRectangle, DisabledBackground, ButtonBorderStyle.Solid);
        TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle,
            Color.White,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
    }
}

public static class LockoutSentinelCredentialStore
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeCredential
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string Comment;
        public long LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("Advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref NativeCredential credential, int flags);
    [DllImport("Advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credentialPointer);
    [DllImport("Advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr buffer);
    public static bool Write(string target, string username, string password)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(password);
        IntPtr blob = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            NativeCredential credential = new NativeCredential();
            credential.Type = 1;
            credential.TargetName = target;
            credential.UserName = username;
            credential.CredentialBlob = blob;
            credential.CredentialBlobSize = bytes.Length;
            credential.Persist = 2;
            return CredWrite(ref credential, 0);
        }
        finally
        {
            Marshal.Copy(new byte[bytes.Length], 0, blob, bytes.Length);
            Marshal.FreeHGlobal(blob);
            Array.Clear(bytes, 0, bytes.Length);
        }
    }

    public static string[] Read(string target)
    {
        IntPtr pointer;
        if (!CredRead(target, 1, 0, out pointer)) return null;
        try
        {
            NativeCredential credential = (NativeCredential)Marshal.PtrToStructure(pointer, typeof(NativeCredential));
            string password = Marshal.PtrToStringUni(credential.CredentialBlob, credential.CredentialBlobSize / 2);
            return new string[] { credential.UserName, password };
        }
        finally { CredFree(pointer); }
    }
}

'@
if (-not ('LockoutSentinelCredentialStore' -as [type])) {
    Add-Type -TypeDefinition $nativeSource -ReferencedAssemblies System.Windows.Forms,System.Drawing
}

function Show-CredentialDialog {
    $dialog = [System.Windows.Forms.Form]::new()
    $dialog.Text = 'Sign in'
    $dialog.Size = [System.Drawing.Size]::new(418, 218)
    $dialog.StartPosition = 'CenterParent'
    $dialog.FormBorderStyle = 'FixedDialog'
    $dialog.MaximizeBox = $false
    $dialog.MinimizeBox = $false

    $userLabel = [System.Windows.Forms.Label]::new()
    $userLabel.Text = 'Domain account'
    $userLabel.Location = [System.Drawing.Point]::new(16, 18)
    $userLabel.AutoSize = $true
    $dialog.Controls.Add($userLabel)
    $userBox = [System.Windows.Forms.TextBox]::new()
    $userBox.Location = [System.Drawing.Point]::new(122, 15)
    $userBox.Size = [System.Drawing.Size]::new(254, 24)
    $userBox.Text = if ($script:state.Credential) { $script:state.Credential.UserName } else { '' }
    $dialog.Controls.Add($userBox)

    $passwordLabel = [System.Windows.Forms.Label]::new()
    $passwordLabel.Text = 'Password'
    $passwordLabel.Location = [System.Drawing.Point]::new(16, 55)
    $passwordLabel.AutoSize = $true
    $dialog.Controls.Add($passwordLabel)
    $passwordBox = [System.Windows.Forms.TextBox]::new()
    $passwordBox.Location = [System.Drawing.Point]::new(122, 52)
    $passwordBox.Size = [System.Drawing.Size]::new(254, 24)
    $passwordBox.UseSystemPasswordChar = $true
    $dialog.Controls.Add($passwordBox)

    $note = [System.Windows.Forms.Label]::new()
    $note.Text = 'Credential is stored in this Windows user profile.'
    $note.Location = [System.Drawing.Point]::new(16, 88)
    $note.AutoSize = $true
    $note.ForeColor = [System.Drawing.Color]::DimGray
    $dialog.Controls.Add($note)

    $ok = [System.Windows.Forms.Button]::new()
    $ok.Text = 'Sign in'
    $ok.Location = [System.Drawing.Point]::new(205, 122)
    $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $dialog.Controls.Add($ok)
    $cancel = [System.Windows.Forms.Button]::new()
    $cancel.Text = 'Cancel'
    $cancel.Location = [System.Drawing.Point]::new(292, 122)
    $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $dialog.Controls.Add($cancel)
    $dialog.AcceptButton = $ok
    $dialog.CancelButton = $cancel

    $script:state.Editing=$true
    try {
        if ($dialog.ShowDialog($script:ui.Form) -ne [System.Windows.Forms.DialogResult]::OK) { $dialog.Dispose(); return }
    } finally { $script:state.Editing=$false }
    if (-not $userBox.Text.Trim() -or -not $passwordBox.Text) {
        [System.Windows.Forms.MessageBox]::Show('Enter both the domain account and password.', 'Sign in') | Out-Null
        $dialog.Dispose()
        return
    }

    $candidate = [pscredential]::new($userBox.Text.Trim(), (ConvertTo-SecureString $passwordBox.Text -AsPlainText -Force))
    $passwordBox.Clear()
    $dialog.Dispose()
    Start-SignIn $candidate $true
}

# These functions run in isolated PowerShell instances. Only plain data crosses the UI boundary.
$script:engine = {
    function Get-ShortHost([string]$Name) {
        return ($Name.Trim().TrimStart('\') -split '\.')[0]
    }

    function Get-AccountFromNpsEvent($Event) {
        $name = [string]$Event.Fields.SubjectUserName
        if (!$name -or $name -eq '-') { $name = [string]$Event.Fields.UserName }
        return (($name.Trim() -replace '^.*\\','') -split '@')[0]
    }

    function Get-LockoutSource($Event, $Servers) {
        # The 4740 provider labels insertion string 2 "Caller Computer Name".
        $caller = [string]$Event.Fields.TargetDomainName
        if (!$caller -or $caller -eq '-') { $caller = [string]$Event.Fields.CallerComputerName }
        $short = Get-ShortHost $caller
        $npsHost = $false
        foreach ($server in $Servers) {
            if ($short -and $short -eq (Get-ShortHost $server)) { $npsHost = $true; break }
        }
        # A DC can also host NPS. Its name only narrows the evidence search.
        [pscustomobject]@{ Caller = $caller; NpsHost = $npsHost }
    }

    function Read-SecurityEvents($Computer, $Id, $Since, $Credential, $Limit) {
        $ErrorActionPreference = 'Stop'
        $net = $Credential.GetNetworkCredential()
        $age = [long][math]::Max(60000, ([datetime]::UtcNow - $Since.ToUniversalTime()).TotalMilliseconds + 60000)
        $xpath = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=$Id) and TimeCreated[timediff(@SystemTime) <= $age]]]"
        $session = $reader = $null
        try {
            $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::new(
                $Computer, $net.Domain, $net.UserName, $Credential.Password,
                [System.Diagnostics.Eventing.Reader.SessionAuthentication]::Default)
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
                'Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
            $query.Session = $session
            $query.ReverseDirection = $true
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            # Read the complete lockout window. For NPS, one extra row detects truncation.
            for ($i = 0; !$Limit -or $i -le $Limit; $i++) {
                $record = $reader.ReadEvent()
                if (!$record) { break }
                try {
                    if ($record.TimeCreated -lt $Since) { break }
                    [xml]$xml = $record.ToXml()
                    $fields = @{}
                    foreach ($data in $xml.Event.EventData.Data) { $fields[[string]$data.Name] = [string]$data.'#text' }
                    [pscustomobject]@{
                        Key = "$Computer|$Id|$($record.RecordId)|$($record.TimeCreated.Ticks)"
                        Computer = $Computer; Time = $record.TimeCreated; Fields = $fields
                    }
                }
                finally { $record.Dispose() }
            }
        }
        finally {
            if ($reader) { $reader.Dispose() }
            if ($session) { $session.Dispose() }
        }
    }

    function New-HealthRow($Role, $Server, $Status, $Detail) {
        [pscustomobject]@{ Role=$Role; Server=$Server; Status=$Status; Detail=$Detail; Time=Get-Date }
    }

    function Test-AccountScope([string]$DN, $Request) {
        if (!$Request.OUs.Count) { return $true }
        # Remove one RDN at a time, respecting escaped commas in user and OU names.
        while ($DN -match '^(?:\\.|[^\\,])+,') {
            $DN=$DN.Substring($Matches[0].Length)
            if ($Request.OUs -contains $DN) { return $true }
            if (!$Request.Children) { break }
        }
        return $false
    }

    function Get-AccountState($Sid, $Request) {
        $user = Get-ADUser -Identity $Sid -Server $Request.Pdc -Credential $Request.Credential -Properties LockedOut -ErrorAction Stop
        if (!$user -or [string]$user.SID -ne $Sid -or $null -eq $user.LockedOut) { throw 'Could not verify account identity or lock status.' }
        if (!(Test-AccountScope $user.DistinguishedName $Request)) { throw 'Account is outside the selected organizational units.' }
        $user
    }

    function Read-DirectoryServer($Server, $Credential) {
        $ErrorActionPreference='Stop'
        $locks=@{}
        $lockError=''
        try {
            foreach ($user in (Search-ADAccount -LockedOut -UsersOnly -Server $Server -Credential $Credential -ErrorAction Stop)) {
                $sid=[string]$user.SID
                if (!$sid -or !$user.SamAccountName) { throw 'Missing account name or SID.' }
                $locks[$sid]=@{ Name=[string]$user.SamAccountName; DN=[string]$user.DistinguishedName }
            }
        } catch { $lockError=$_.Exception.Message; $locks.Clear() }
        [pscustomobject]@{ Locks=$locks; LockError=$lockError }
    }

    function Get-ControllerList($Domain,$Credential,$Info) {
        # Use the domain replica list instead of opening competing ADWS enumerations.
        if (!$Info) { $Info=Get-ADDomain -Server $Domain -Credential $Credential -ErrorAction Stop }
        $names=@{}
        foreach ($dc in (@($Info.ReplicaDirectoryServers) + @($Info.ReadOnlyReplicaDirectoryServers))) {
            if ($dc) { $names[[string]$dc]=$true }
        }
        if (!$names.Count) { throw 'No domain controllers discovered.' }
        $names.Keys | Sort-Object
    }

    function Get-LockedUsers($Request) {
        $health=[Collections.Generic.List[object]]::new()
        $servers=$Request.Controllers
        if (!$servers.Count) { throw 'Waiting for domain controller discovery.' }
        $plan=@(foreach ($server in $servers) {
            @{ Key=$server; Arguments=@($server,$Request.Credential) }
        })
        $reads=Invoke-ReadBatch $plan $Request.DirectoryPool ${function:Read-DirectoryServer}
        $locked=@{}; $excluded=@{}
        $responding=@(); $errors=@()
        foreach ($server in $servers) {
            $reply=$reads[$server]
            $result=if ($reply.Rows) { $reply.Rows[0] }
            $visibleLocks=0
            if ($reply.Failure -or !$result -or $result.LockError) {
                $message=if ($reply.Failure) { $reply.Failure } elseif ($result.LockError) { $result.LockError } else { 'No directory response.' }
                $health.Add((New-HealthRow 'Directory' $server 'Failed' $message))
                $errors+=$message
                continue
            }
            $responding+=$server
            foreach ($sid in $result.Locks.Keys) {
                if (!(Test-AccountScope $result.Locks[$sid].DN $Request)) { continue }
                $name=$result.Locks[$sid].Name
                if ($Request.Ignored -contains $name) { $excluded[$sid]=$true; continue }
                $visibleLocks++
                if (!$locked[$sid]) {
                    $locked[$sid]=[pscustomobject]@{
                        Account=$name; Sid=$sid; Key="Live|$sid"; State='Locked'
                        Servers=@(); OtherServers=@(); DN=$result.Locks[$sid].DN
                    }
                }
                if ($server -eq $Request.Pdc) { $locked[$sid].Account=$name }
                $locked[$sid].Servers+=$server
            }
            $health.Add((New-HealthRow 'Directory' $server 'Online' "$visibleLocks locked"))
        }
        foreach ($item in $locked.Values) {
            $item.OtherServers=@($responding | Where-Object { $_ -notin $item.Servers })
            if ($item.OtherServers.Count) { $item.State='Mixed' }
        }
        $partial=$responding.Count -lt $servers.Count
        $liveError=if (!$responding.Count) { "All directory checks failed. $($errors[0])" } else { '' }
        [pscustomobject]@{
            Accounts=@($locked.Values | Sort-Object Account); Excluded=$excluded.Count; Time=Get-Date
            Servers=$servers; Coverage=$responding.Count; Health=$health.ToArray()
            LiveError=$liveError; Partial=$partial
        }
    }

    function Read-EventStates($Server,$Credential,$Filter) {
        Get-ADUser -LDAPFilter $Filter -Server $Server -Credential $Credential -Properties LockedOut -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ Sid=[string]$_.SID; LockedOut=$_.LockedOut; DN=[string]$_.DistinguishedName } }
    }


    function Get-DisplayStates($Recent, $Request, $Failed, $Servers, $Reporting, $InScope=@{}) {
        # Restrict the directory query to the observed SIDs. Actions still use
        # Get-AccountState for a fresh identity check immediately before a write.
        $directory = @{}
        $filters = @{}
        foreach ($item in $Recent) {
            $sid = $item.Sid
            if ($directory.ContainsKey($sid)) { continue }
            $directory[$sid] = 'Unknown'
            try {
                if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw 'Invalid or missing SID' }
                $identity = [Security.Principal.SecurityIdentifier]::new($sid)
                $bytes = [byte[]]::new($identity.BinaryLength)
                $identity.GetBinaryForm($bytes,0)
                $hex = [BitConverter]::ToString($bytes).Replace('-','\')
                $filters[$sid] = "(objectSid=\$hex)"
            } catch { $Failed.Add("$($item.Account) - $($_.Exception.Message)") }
        }
        $ids = @($filters.Keys)
        for ($start=0; $start -lt $ids.Count; $start+=50) {
            $end=[Math]::Min($start+49,$ids.Count-1)
            $batch=@($ids[$start..$end])
            $filter='(|' + ($filters[$batch] -join '') + ')'
            $plan=@(foreach ($server in $Servers) {
                @{ Key=$server; Arguments=@($server,$Request.Credential,$filter) }
            })
            $replies=Invoke-ReadBatch $plan $Request.DirectoryPool ${function:Read-EventStates}
            $reported=@{}; $verified=@{}
            foreach ($server in $Servers) {
                $reply=$replies[$server]
                if ($reply.Failure) { $Failed.Add("$server - $($reply.Failure)"); continue }
                foreach ($user in $reply.Rows) {
                    $sid=$user.Sid
                    if ($sid -notin $batch -or $null -eq $user.LockedOut) { continue }
                    if (Test-AccountScope $user.DN $Request) { $InScope[$sid]=$true }
                    $verified[$sid]++
                    if ($user.LockedOut) { $reported[$sid]=@($reported[$sid] | Where-Object { $_ }) + $server }
                }
            }
            foreach ($sid in $batch) {
                $count=$reported[$sid].Count
                if ($count) {
                    $directory[$sid]=if ($count -lt $verified[$sid]) { 'Mixed' } else { 'Locked' }
                    $Reporting[$sid]=$reported[$sid]
                } elseif ($verified[$sid] -eq $Servers.Count -and $Servers.Count) { $directory[$sid]='Unlocked' }
                if (!$verified[$sid]) { $Failed.Add("No status returned for $sid") }
            }

        }
        return $directory
    }

    function Invoke-ReadBatch($Plan, $Pool, $Reader) {
        $jobs = @{}
        $results = @{}
        try {
            foreach ($entry in $Plan) {
                $key = $entry.Key
                try {
                    if (!$Pool -or $Plan.Count -eq 1) {
                        $arguments=$entry.Arguments
                        $results[$key] = @{ Rows=@(& $Reader @arguments) }
                        continue
                    }
                    $ps = [powershell]::Create()
                    $jobs[$key] = @{ Pipeline=$ps }
                    $ps.RunspacePool=$Pool
                    [void]$ps.AddScript($Reader.ToString(),$true)
                    foreach ($argument in $entry.Arguments) { [void]$ps.AddArgument($argument) }
                    $jobs[$key].Handle = $ps.BeginInvoke()
                } catch { $results[$key] = @{ Failure=$_.Exception.Message } }
            }
            # Submit all reads before waiting, then handle each host independently.
            foreach ($key in $jobs.Keys) {
                $job=$jobs[$key]
                if (!$job.Handle) { continue }
                try {
                    $rows = @($job.Pipeline.EndInvoke($job.Handle))
                    if ($job.Pipeline.HadErrors) { throw $job.Pipeline.Streams.Error[0] }
                    $results[$key] = @{ Rows=$rows }
                } catch { $results[$key] = @{ Failure=$_.Exception.Message } }
            }
        } finally { foreach ($job in $jobs.Values) { $job.Pipeline.Dispose() } }
        return $results
    }

    function Read-NpsRegistry($Server) {
        $ErrorActionPreference='Stop'
        $root=$key=$null
        try {
            if ([Uri]::CheckHostName($Server) -ne 'Dns') { throw 'Invalid NPS server name.' }
            $root=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$Server)
            $key=$root.OpenSubKey('SYSTEM\CurrentControlSet\Services\RemoteAccess\Parameters\AccountLockout',$false)
            if (!$key) { throw 'AccountLockout registry key unavailable.' }
            $max=$key.GetValue('MaxDenials')
            $reset=$key.GetValue('ResetTime (mins)')
            if ($max -isnot [int] -or $max -lt 0) { throw 'MaxDenials is unavailable or invalid.' }
            [pscustomobject]@{ Max=$max; Reset=$reset; Names=@($key.GetValueNames() | Where-Object { $_ -match '^[^:]+:.+$' }) }
        } finally {
            if ($key) { $key.Dispose() }
            if ($root) { $root.Dispose() }
        }
    }

    function Get-NpsRegistryRows($Request) {
        $plan=@(foreach ($server in $Request.Servers) { @{ Key=$server; Arguments=@($server) } })
        if (!$plan.Count) { return }
        $pool=[runspacefactory]::CreateRunspacePool(1,4)
        try {
            $pool.Open()
            $reads=Invoke-ReadBatch $plan $pool ${function:Read-NpsRegistry}
        } finally { $pool.Dispose() }
        foreach ($server in $Request.Servers) {
            $reply=$reads[$server]
            $info=$reply.Rows | Select-Object -First 1
            $status='Unavailable'; $detail=$reply.Failure
            $accounts=@()
            if ($info -and !$reply.Failure) {
                $skipped=0
                foreach ($entry in $info.Names) {
                    $domain,$name=$entry -split ':',2
                    if ($Request.Ignored -contains $name) { continue }
                    if ($Request.OUs.Count) {
                        if (!$domain -or $domain -notin $Request.NetBIOS,$Request.Domain) { $skipped++; continue }
                        try {
                            $user=Get-ADUser -Identity $name -Server $Request.Pdc -Credential $Request.Credential -ErrorAction Stop
                            if ($user.SamAccountName -ne $name) { throw 'Unverified account' }
                            if (!(Test-AccountScope $user.DistinguishedName $Request)) { continue }
                        } catch { $skipped++; continue }
                    }
                    $accounts+="$domain\$name"
                }
                $status=if (!$info.Max) { 'Disabled' } elseif ($accounts.Count) { 'Entries present' } else { 'No visible entries' }
                $detail='A registry entry may track failed attempts. Its presence alone does not confirm a current lockout.'
                if ($skipped) { $status='Partial'; $detail+=" $skipped entries could not be verified for the selected OUs." }
            }
            if (!$accounts.Count) { $accounts=@('--') }
            foreach ($account in $accounts) {
                [pscustomobject]@{ Key="Registry|$server|$account"; Computer=$server; Account=$account
                    Status=$status; Max=$info.Max; Reset=$info.Reset; Time=Get-Date; Detail=$detail }
            }
        }
    }

    function Get-MonitorSnapshot($Request) {
        $now = Get-Date
        $health = [Collections.Generic.List[object]]::new()
        $sources = @{}
        $cache = @{}
        try {
            $dcs=$Request.Controllers
            if (!$dcs.Count -or $Request.Cache.Count) { $dcs=@(Get-ControllerList $Request.Domain $Request.Credential) }
            foreach ($dc in $dcs) { $sources["DC|$dc"]=$dc }
        }
        catch {
            $health.Add((New-HealthRow 'Discovery' $Request.Domain 'Failed' $_.Exception.Message))
            foreach ($dc in $Request.Controllers) { $sources["DC|$dc"]=$dc }
            if (!$sources.Count) {
                foreach ($key in $Request.Cache.Keys) { if ($key -like 'DC|*') { $sources[$key] = $key.Substring(3) } }
            }
        }
        foreach ($server in $Request.Servers) { $sources["NPS|$server"] = $server }
        $events = [Collections.Generic.List[object]]::new()
        $denials = [Collections.Generic.List[object]]::new()
        $historyStart = $now.ToUniversalTime().AddHours(-$Request.Hours).ToLocalTime()
        $rejects = @{}
        $plan = @(foreach ($key in ($sources.Keys | Sort-Object)) {
            $server = $sources[$key]
            $role = ($key -split '\|')[0]
            $isDC = $role -eq 'DC'
            $id = if ($isDC) { 4740 } else { 6273 }
            $limit = if ($isDC) { 0 } else { 1500 }
            $cutoff = $historyStart
            if (!$isDC) { $cutoff=$cutoff.AddMinutes(-$Request.Correlation) }
            $last = $Request.Cache[$key]
            $since = $cutoff
            if ($last.Success -and $last.Success.AddMinutes(-2) -gt $since) { $since = $last.Success.AddMinutes(-2) }
            @{ Key=$key; Role=$role; Server=$server; Arguments=@($server,$id,$since,$Request.Credential,$limit); Limit=$limit; Cutoff=$cutoff }
        })
        $reads = Invoke-ReadBatch $plan $Request.LogPool ${function:Read-SecurityEvents}
        foreach ($entry in $plan) {
            $key=$entry.Key; $server=$entry.Server; $role=$entry.Role; $isDC=$role -eq 'DC'
            $limit=$entry.Limit; $cutoff=$entry.Cutoff; $last=$Request.Cache[$key]
            $map = @{}
            foreach ($row in $last.Rows) { if ($row.Time -ge $cutoff) { $map[$row.Key] = $row } }
            $success = $last.Success
            $truncated = $last.Truncated
            try {
                if ($reads[$key].Failure) { throw $reads[$key].Failure }
                $fresh = $reads[$key].Rows
                foreach ($row in $fresh) { if ($row.Time -ge $cutoff) { $map[$row.Key] = $row } }
                $success = $now
                if ($limit -and $map.Count -gt $limit) { $truncated = $now }
                if ($limit -and $truncated -and $truncated -ge $cutoff) {
                    $health.Add((New-HealthRow $role $server 'Limited' "Showing the newest $limit records. Earlier matches may be missing."))
                } else {
                    $health.Add((New-HealthRow $role $server 'Online' "$($map.Count) records in cache"))
                }
            }
            catch {
                $health.Add((New-HealthRow $role $server 'Failed' $_.Exception.Message))
            }
            $rows = @($map.Values | Sort-Object Time -Descending)
            if ($limit -and $rows.Count -gt $limit) { $rows = $rows[0..($limit-1)] }
            $cache[$key] = @{ Rows=$rows; Success=$success; Truncated=$truncated }
            foreach ($row in $rows) {
                if (!$isDC) {
                    $name = Get-AccountFromNpsEvent $row
                    if ($Request.Ignored -contains $name) { continue }
                    if ($row.Time -ge $historyStart) {
                        $denials.Add([pscustomobject]@{
                            Key=$row.Key; Time=$row.Time; Computer=$row.Computer; Fields=$row.Fields
                            Account=$name; Sid=[string]$row.Fields.SubjectUserSid
                        })
                    }
                    if ($name -and $name -ne '-') {
                        if (!$rejects.ContainsKey($name)) { $rejects[$name] = [Collections.Generic.List[object]]::new() }
                        $rejects[$name].Add($row)
                    }
                    continue
                }
                $name = [string]$row.Fields.TargetUserName
                if (!$name -or $name -eq '-' -or $Request.Ignored -contains $name) { continue }
                $source = Get-LockoutSource $row $Request.Servers
                $sid = [string]$row.Fields.TargetSid
                $events.Add([pscustomobject]@{
                    Account=$name; Sid=$sid; Caller=$source.Caller; Kind='AD'; NpsHost=$source.NpsHost; Key=$row.Key
                    Computer=$server; Time=$row.Time; State='Unknown'; Count=0; Matches=@(); Servers=@()
                })
            }
        }
        $recent = @($events | Sort-Object Time -Descending)
        $counts = @{}
        $failed = [Collections.Generic.List[string]]::new()
        $controllers=@($plan | Where-Object Role -eq 'DC' | ForEach-Object { $_.Server })
        $reporting=@{}
        $inScope=@{}
        $lookups=$recent
        if ($Request.OUs.Count) {
            $lookups += @($denials | Where-Object { $_.Sid -match '^S-1-5-21-\d+-\d+-\d+-\d+$' })
        }
        $directory = Get-DisplayStates $lookups $Request $failed $controllers $reporting $inScope
        if ($Request.OUs.Count) {
            $recent=@($recent | Where-Object { $inScope[$_.Sid] })
            $denials=@($denials | Where-Object { $inScope[$_.Sid] })
        }
        foreach ($item in $recent) {
            if ($item.Time -ge $now.AddMinutes(-$Request.Window)) { $counts[$item.Account]++ }
            $item.State = $directory[$item.Sid]; $item.Servers=$reporting[$item.Sid]
            if ($rejects.ContainsKey($item.Account)) {
                $item.Matches = @($rejects[$item.Account] | Where-Object {
                    [math]::Abs(($_.Time - $item.Time).TotalMinutes) -le $Request.Correlation -and
                    (!$item.NpsHost -or (Get-ShortHost $_.Computer) -eq (Get-ShortHost $item.Caller)) -and
                    (!$_.Fields.SubjectUserSid -or $_.Fields.SubjectUserSid -in '-','S-1-0-0',$item.Sid)
                } | Sort-Object { [math]::Abs(($_.Time - $item.Time).TotalSeconds) } | Select-Object -First 4)
            }
        }
        foreach ($item in $recent) { $item.Count = [int]$counts[$item.Account] }
        if ($failed.Count) {
            $health.Add((New-HealthRow 'Account status' $Request.Domain 'Failed' ($failed -join [Environment]::NewLine)))
        }
        [pscustomobject]@{ Events=$recent; Denials=@($denials | Sort-Object Time -Descending)
            Health=$health.ToArray(); Cache=$cache; Time=Get-Date; Controllers=$controllers }
    }

    function Write-ActionAudit($Request, $Item, $Action, $Result, $Detail) {
        $path = $Request.Audit
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        if ([IO.File]::Exists($path) -and [IO.FileInfo]::new($path).Length -ge 2MB) {
            [IO.File]::Copy($path, "$path.1", $true)
            [IO.File]::Delete($path)
        }
        $line = [ordered]@{
            Time=(Get-Date).ToString('o'); Operator=$Request.Credential.UserName
            WindowsUser=[Environment]::UserName; Account=$Item.Account; Sid=$Item.Sid
            Action=$Action; Result=$Result; Detail=[string]$Detail
        } | ConvertTo-Json -Compress
        [IO.File]::AppendAllText($path, $line + [Environment]::NewLine, [Text.Encoding]::UTF8)
    }

    function Invoke-AccountAction($Request) {
        foreach ($item in $Request.Items) {
            $mode = $Request.Mode
            $result = 'Failed'
            $detail = ''
            $expires = $null
            $sent = $false
            try {
                if ($mode -eq 'Recheck' -and (!$Request.Active.ContainsKey($item.Sid) -or (Get-Date) -ge $item.Expires)) { continue }
                $user = Get-AccountState $item.Sid $Request
                if ($user.SamAccountName -ne $item.Account) { throw 'Account name changed since the event. Review the current identity.' }
                if ($user.LockedOut) {
                    Write-ActionAudit $Request $item $mode 'Requested' $Request.Pdc
                    # Check cancellation and expiry again after any potentially slow work.
                    if ($mode -eq 'Recheck' -and ($Request.Active[$item.Sid] -ne $item -or (Get-Date) -ge $item.Expires)) {
                        $result = 'Skipped'
                        $detail = 'Canceled or expired'
                    } else {
                        Unlock-ADAccount -Identity $item.Sid -Credential $Request.Credential -Server $Request.Pdc -Confirm:$false -ErrorAction Stop
                        $sent = $true
                        $result = 'Unlocked'
                    }
                } else {
                    $result = 'Already clear'
                }
                if ($mode -eq 'Temporary') {
                    $expires = (Get-Date).AddMinutes(30)
                    $detail = "Monitor until $($expires.ToString('HH:mm:ss'))"
                }
            } catch { $detail = $_.Exception.Message }
            if ($mode -eq 'Recheck' -and $result -eq 'Already clear') { continue }
            try { Write-ActionAudit $Request $item $mode $result $detail }
            catch {
                $expires = $null
                $detail = "$result. Audit write failed. $($_.Exception.Message)"
                $result = 'Failed'
            }
            [pscustomobject]@{ Item=$item; Result=$result; Detail=$detail; Expires=$expires; Sent=$sent }
        }
    }
}
. $script:engine

$script:worker = {
    $ErrorActionPreference = 'Stop'
    Import-Module ActiveDirectory -ErrorAction Stop
    switch ($request.Mode) {
        'SignIn' {
            $domain = Get-ADDomain -Credential $request.Credential -ErrorAction Stop
            if (!$domain.PDCEmulator -or !$domain.DNSRoot) { throw 'Domain discovery failed.' }
            # Both readers start with the same list. Later event scans refresh it.
            try { $controllers=@(Get-ControllerList $domain.DNSRoot $request.Credential $domain) }
            catch { $controllers=@() } # Readers retry discovery and surface errors independently.
            [pscustomobject]@{ Domain=$domain.DNSRoot; NetBIOS=$domain.NetBIOSName; Pdc=$domain.PDCEmulator; Controllers=$controllers }
        }
        'Registry' { Get-NpsRegistryRows $request }
        'Scan' { Get-MonitorSnapshot $request }
        'Live' { Get-LockedUsers $request }
        'Units' {
            Get-ADOrganizationalUnit -Filter * -Properties CanonicalName -Server $request.Pdc -Credential $request.Credential -ErrorAction Stop |
                Sort-Object CanonicalName | ForEach-Object {
                    [pscustomobject]@{ DN=[string]$_.DistinguishedName; Path=[string]$_.CanonicalName }
                }
        }
        default { Invoke-AccountAction $request }
    }
}

$script:ui = @{}
$script:state = @{
    Credential=$null; Target='LockoutSentinel.DomainAdmin'
    Settings=(Join-Path $env:APPDATA 'LockoutSentinel\settings.json')
    Audit=(Join-Path $env:LOCALAPPDATA 'LockoutSentinel\actions.jsonl')
    Servers=@(); Ignored=@(); Window=15; Events=@(); Health=@(); Cache=@{}; Hidden=@{}
    Denials=@(); RegistryRows=@(); LastRegistry=$null; RegistryError=''
    Active=[hashtable]::Synchronized(@{}); Jobs=@{}; View='Locked'; NextScan=[datetime]::MaxValue
    Locked=@(); LastLive=$null; NextLive=[datetime]::MaxValue; LiveError=''; Excluded=0
    UnlockChecks=@{}; UnlockNotice=''; NoticeUntil=[datetime]::MinValue
    Records=@()
    Controllers=@(); DirectoryHealth=@(); Coverage=0; Partial=$false
    NextCheck=[datetime]::MaxValue; Message='Sign in to begin monitoring.'
    ScanError=''; ActionError=''; LastScan=$null; Initial=$true; AuditRows=@()
    NextUpdate=[datetime]::MaxValue; UpdateJob=$null; Release=$null; UpdateBytes=$null
    UpdateStatus='No release check yet.'; TourSeen=$false
    Options=@{
        OUs=@(); Children=$true; Interval=60; Hours=48; Correlation=15; Threshold=2
        Notify=$true; Sound=$true; Names=$false; LiveAlerts=$true; EventAlerts=$true
        HealthAlerts=$false; Cooldown=5; MinimizeToTray=$true; StartView='Locked'; AutoUpdates=$true; CloseMode='Ask'
    }
    Revision=0; Alerted=@{}; PriorLocks=$null; FailedHosts=$null; NotificationError=''; Units=@(); UnitError=''
}

# Release workers take only the public repository name, version and release metadata.
# They do not load AD or receive a monitoring request or credential.
$script:releaseTools = {
    function Get-ReleasePlan($Metadata,$Repo,[version]$Installed) {
        $tag=[string]$Metadata.tag_name
        if ($Metadata.draft -or $Metadata.prerelease -or $tag -cnotmatch '^v?([0-9]+\.[0-9]+\.[0-9]+)\z') {
            throw 'Expected a stable release tagged vMAJOR.MINOR.PATCH.'
        }
        $version=[version]$Matches[1]
        if ($version -le $Installed) { return }
        $assets=@($Metadata.assets | Where-Object { $_.name -ceq 'LockoutSentinel.exe' })
        if ($assets.Count -ne 1) { throw "Release $tag needs one LockoutSentinel.exe asset." }
        $asset=$assets[0]
        $url="https://github.com/$Repo/releases/download/$tag/LockoutSentinel.exe"
        if ($asset.browser_download_url -ne $url -or $asset.state -ne 'uploaded') { throw 'Unexpected release asset location or state.' }
        if ($asset.digest -notmatch '^sha256:([0-9a-f]{64})\z') { throw 'GitHub did not supply a SHA-256 digest for the executable.' }
        $hash=$Matches[1]
        if ([long]$asset.size -lt 1 -or [long]$asset.size -gt 32MB) { throw 'Unexpected release size.' }
        [pscustomobject]@{ Version=$version.ToString(); Url=$url; Hash=$hash; Size=[long]$asset.size }
    }

    function Read-ReleaseContent([uri]$Uri,[bool]$Asset) {
        Add-Type -AssemblyName System.Net.Http
        $handler=[Net.Http.HttpClientHandler]::new()
        $handler.UseDefaultCredentials=$false
        $handler.AllowAutoRedirect=$false
        $handler.UseCookies=$false
        $client=[Net.Http.HttpClient]::new($handler)
        try {
            $client.DefaultRequestHeaders.UserAgent.ParseAdd('LockoutSentinel-Updater/1.0')
            $client.Timeout=[timespan]::FromSeconds(45)
            $client.MaxResponseContentBufferSize=if ($Asset) { 32MB } else { 2MB }
            for ($i=0;$i -lt 4;$i++) {
                $reply=$client.GetAsync($Uri).GetAwaiter().GetResult()
                try {
                    $code=[int]$reply.StatusCode
                    if ($code -eq 404 -and !$Asset) { throw 'No public stable release found. The repository may still be private or unpublished.' }
                    if ($Asset -and $code -in 301,302,303,307,308) {
                        $next=$reply.Headers.Location
                        if (!$next.IsAbsoluteUri -or $next.Scheme -ne 'https' -or !$next.IsDefaultPort -or $next.UserInfo -or
                            $next.Host -notin 'release-assets.githubusercontent.com','objects.githubusercontent.com','github-releases.githubusercontent.com') {
                            throw 'Rejected an unexpected download redirect.'
                        }
                        $Uri=$next
                        continue
                    }
                    if ($code -ne 200) { throw "GitHub returned HTTP $code. Please try again later." }
                    if ($Asset) { return ,$reply.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult() }
                    return ($reply.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop)
                } finally { $reply.Dispose() }
            }
            throw 'Too many download redirects.'
        } finally { $client.Dispose() }
    }

    function Assert-ReleaseBytes([byte[]]$Bytes,$Plan) {
        if ($Bytes.Length -ne $Plan.Size) { throw 'Incomplete download. Size differs from the GitHub release.' }
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $hash=[BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') }
        finally { $sha.Dispose() }
        if ($hash -ne $Plan.Hash) { throw 'The download failed SHA-256 verification.' }
    }
}
. $script:releaseTools

$script:releaseWorker = {
    $ErrorActionPreference='Stop'
    if ($plan) {
        $bytes=Read-ReleaseContent $plan.Url $true
        Assert-ReleaseBytes $bytes $plan
        [pscustomobject]@{ Bytes=$bytes }
    } else {
        $metadata=Read-ReleaseContent "https://api.github.com/repos/$repo/releases/latest" $false
        [pscustomobject]@{
            Release=(Get-ReleasePlan $metadata $repo $version)
            Tag=[string]$metadata.tag_name
            Notes=([string]$metadata.body).Trim()
        }
    }
}

function Start-ReleaseCheck([switch]$Download) {
    $s=$script:state
    if ($s.UpdateJob) { return }
    $plan=if ($Download) { $s.Release }
    if ($Download -and !$plan) { return }
    if (!$Download) { $s.NextUpdate=(Get-Date).AddHours(6) }
    $s.UpdateStatus=if ($Download) { 'Downloading and verifying LockoutSentinel.exe...' } else { 'Checking GitHub for a stable release...' }
    $ps=[powershell]::Create()
    try {
        $code='param($repo,$version,$plan)' + [Environment]::NewLine + $script:releaseTools.ToString() + [Environment]::NewLine + $script:releaseWorker.ToString()
        [void]$ps.AddScript($code).AddArgument($script:releaseRepo).AddArgument($script:appVersion).AddArgument($plan)
        $s.UpdateJob=@{ Pipeline=$ps; Handle=$ps.BeginInvoke(); Download=[bool]$Download; Dialog=$script:ui.UpdateDialog }
    } catch {
        $ps.Dispose()
        $s.UpdateStatus=$_.Exception.Message
    }
    Update-ReleaseControls
}

function Complete-ReleaseCheck {
    $s=$script:state; $job=$s.UpdateJob
    $s.UpdateJob=$null
    try {
        $result=@($job.Pipeline.EndInvoke($job.Handle))
        if ($job.Pipeline.HadErrors) { throw $job.Pipeline.Streams.Error[0] }
        if ($result.Count -ne 1) { throw 'Unexpected GitHub update response.' }
        if ($job.Download) {
            $s.UpdateBytes=$result[0].Bytes
            $s.UpdateStatus="Version $($s.Release.Version) downloaded. SHA-256 matches GitHub. Install when you are ready to restart."
        } else {
            $old=$s.Release.Version
            $s.Release=$result[0].Release
            $s.ReleaseTag=$result[0].Tag
            $s.ReleaseNotes=$result[0].Notes
            $s.UpdateBytes=$null
            if ($s.Release) {
                $s.UpdateStatus="Version $($s.Release.Version) is available. Review the release before installing."
                if ($s.Options.Notify -and $old -ne $s.Release.Version) {
                    [void](Send-WindowsAlert 'Lockout Sentinel update available' "Open Updates to review version $($s.Release.Version)." $s.Options.Sound)
                }
            } else { $s.UpdateStatus="You're up to date. Checked $(Get-Date -Format 'g')." }
        }
    } catch {
        $s.UpdateStatus=$_.Exception.GetBaseException().Message
        if (!$job.Download) { $s.Release=$null; $s.UpdateBytes=$null }
    } finally { $job.Pipeline.Dispose() }
    Update-ReleaseControls
    if ($job.Download -and $s.UpdateBytes -and $job.Dialog -and $job.Dialog -eq $script:ui.UpdateDialog) {
        Install-Release
    }
}

function Test-InstalledBuild {
    $file=[Diagnostics.Process]::GetCurrentProcess().MainModule
    return ($file.ModuleName -eq 'LockoutSentinel.exe' -and $file.FileVersionInfo.ProductName -eq 'Lockout Sentinel')
}

function Install-ReleaseFile($Target,$Plan,[byte[]]$Bytes) {
    $ErrorActionPreference='Stop'
    Assert-ReleaseBytes $Bytes $Plan
    $dir=[IO.Path]::GetDirectoryName($Target)
    $stage=Join-Path $dir ("LockoutSentinel-{0}.exe" -f [guid]::NewGuid())
    $old=[Diagnostics.FileVersionInfo]::GetVersionInfo($Target)
    $backup=Join-Path $dir ("LockoutSentinel-{0}-{1}.exe.bak" -f $old.ProductVersion,(Get-Date -Format 'yyyyMMddHHmmss'))
    $stream=[IO.File]::Open($stage,'CreateNew','Write','None')
    try {
        try { $stream.Write($Bytes,0,$Bytes.Length) } finally { $stream.Dispose() }
        $new=[Diagnostics.FileVersionInfo]::GetVersionInfo($stage)
        $expected=[version]($Plan.Version+'.0')
        if ($new.ProductName -ne 'Lockout Sentinel' -or [version]$new.ProductVersion -ne $expected -or
            $expected -le [version]$old.ProductVersion) { throw 'The product or file version does not match a newer Lockout Sentinel release.' }
        $prior=Get-AuthenticodeSignature -LiteralPath $Target
        $signature=Get-AuthenticodeSignature -LiteralPath $stage
        if ($prior.Status -ne 'NotSigned' -and ($prior.Status -ne 'Valid' -or $signature.Status -ne 'Valid' -or
            $signature.SignerCertificate.Thumbprint -ne $prior.SignerCertificate.Thumbprint)) {
            throw 'The update must have the same valid signing certificate as the installed app.'
        }
        if ($signature.Status -notin 'Valid','NotSigned') { throw 'Invalid Authenticode signature on update.' }
        if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $Plan.Hash) { throw 'Staged file changed before installation.' }

        # Rename the running image in the same directory. Never overwrite an existing backup.
        [IO.File]::Move($Target,$backup)
        try {
            [IO.File]::Move($stage,$Target)
            try { Start-Process -FilePath $Target -WorkingDirectory $dir -PassThru -ErrorAction Stop | Out-Null }
            catch { [IO.File]::Move($Target,$stage); throw }
        } catch {
            [IO.File]::Move($backup,$Target)
            throw
        }
    } finally { if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) } }
}

function Install-Release {
    $s=$script:state; $u=$script:ui
    if (!$s.UpdateBytes -or $s.UpdateJob -or !(Test-InstalledBuild)) { return }
    if ($s.Active.Count -or $s.Jobs.Action -or $s.Jobs.SignIn -or $s.UnlockChecks.Count) {
        $s.UpdateStatus='Wait for account operations to finish and cancel any temporary unlocks before installing.'
        Update-ReleaseControls
        return
    }
    $question="Install $($s.Release.Version) from github.com/$script:releaseRepo and restart Lockout Sentinel? Monitoring will pause briefly. A backup will be kept beside the app."
    $target=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ((Get-AuthenticodeSignature -LiteralPath $target).Status -eq 'NotSigned') {
        $question+=[Environment]::NewLine+[Environment]::NewLine+'This installation is unsigned. The SHA-256 check verifies the GitHub download only. Install only if you trust the repository and release.'
    }
    $wasBusy=$s.Busy
    $s.Busy=$true
    try {
        if ([Windows.Forms.MessageBox]::Show($u.UpdateDialog.Form,$question,'Install update','YesNo','Warning','Button2') -ne 'Yes') { return }
        Install-ReleaseFile $target $s.Release $s.UpdateBytes
        $u.UpdateDialog.Form.DialogResult='OK'
    } catch {
        $s.UpdateStatus="Installation failed. $($_.Exception.GetBaseException().Message)"
        Update-ReleaseControls
    } finally { $s.Busy=$wasBusy }
}

function Update-ReleaseControls {
    $s=$script:state; $u=$script:ui
    if ($u.Updates) {
        $u.Updates.Text=if ($s.Release) { "Update $($s.Release.Version)" } else { 'Updates' }
        $u.Updates.BackColor=if ($s.Release) { $script:colors.Teal } else { $script:colors.Navy }
    }
    $p=$u.UpdateDialog
    if (!$p) { return }
    $p.Status.Text=$s.UpdateStatus
    $p.Check.Enabled=!$s.UpdateJob
    $p.Heading.Text=if ($s.ReleaseTag) { "Changelog   /   $($s.ReleaseTag)" } else { 'Changelog' }
    $p.Notes.Text=if ($s.ReleaseNotes) { $s.ReleaseNotes -replace '\r?\n', [Environment]::NewLine }
        elseif ($s.ReleaseTag) { 'No release notes were published for this version.' }
        else { 'Release notes will appear after a successful check.' }
    $p.Install.Text=if ($s.UpdateBytes) { 'Install and restart' } else { 'Update now' }
    $p.Install.Enabled=$s.Release -and !$s.UpdateJob -and (Test-InstalledBuild)
}

function Show-Updates {
    $u=$script:ui; $c=$script:colors
    $form=[Windows.Forms.Form]::new()
    $u.UpdateDialog=$p=@{Form=$form}
    $form.Text='Lockout Sentinel   /   Updates'
    $form.ClientSize=[Drawing.Size]::new(590,492)
    $form.StartPosition='CenterParent'; $form.FormBorderStyle='FixedDialog'
    $form.MaximizeBox=$form.MinimizeBox=$form.ShowInTaskbar=$false
    $form.BackColor='White'; $form.Font=$u.Form.Font; $form.Icon=$u.Form.Icon
    $head=New-Box $form 0 0 590 72 $c.Navy
    [void](New-Text $head 'GitHub releases' 22 13 300 44 16 White Bold)
    (New-Text $head "Installed  $script:appVersion" 319 15 247 40 10 $c.Mint Bold).TextAlign='MiddleRight'
    [void](New-Text $form $script:releaseRepo 22 82 545 34 11 $c.Ink Bold)
    $p.Status=New-Text $form '' 22 117 545 75 10 $c.Ink
    $note=if (!(Test-InstalledBuild)) { 'Run LockoutSentinel.exe to install updates. Source files stay unchanged.' }
        elseif ($script:state.Options.AutoUpdates) { 'Checking on startup and every six hours. Installation requires confirmation.' }
        else { 'Automatic checks are off. Enable them in Settings under Monitoring.' }
    [void](New-Text $form $note 22 195 545 48 9 $c.Slate)
    $p.Heading=New-Text $form 'Changelog' 22 245 545 28 11 $c.Ink Bold
    $p.Notes=[Windows.Forms.TextBox]::new()
    $p.Notes.SetBounds(22,275,545,145)
    $p.Notes.Multiline=$true; $p.Notes.ReadOnly=$true; $p.Notes.ScrollBars='Vertical'
    $form.Controls.Add($p.Notes)
    $p.Check=New-ControlButton $form 'Check now' 22 438 126 { Start-ReleaseCheck }
    [void](New-ControlButton $form 'View releases' 158 438 142 {
        try { Start-Process -FilePath "https://github.com/$script:releaseRepo/releases" -ErrorAction Stop }
        catch { $script:ui.UpdateDialog.Status.Text=$_.Exception.Message }
    })
    $p.Install=New-ControlButton $form 'Update now' 383 438 183 {
        if ($script:state.UpdateBytes) { Install-Release } else { Start-ReleaseCheck -Download }
    } $c.Teal White $c.Teal
    Update-ReleaseControls
    try {
        if ($form.ShowDialog($u.Form) -eq 'OK') { Close-Dashboard }
    } finally { $u.UpdateDialog=$null; $form.Dispose() }
}

function New-LogPool {
    $pool = [runspacefactory]::CreateRunspacePool(1,4)
    $pool.Open()
    return $pool
}

function New-DirectoryPool {
    # Load the AD type adapters in every worker before the first parallel read.
    $init=[System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $init.ImportPSModule([string[]]@('ActiveDirectory'))
    $pool=[runspacefactory]::CreateRunspacePool(1,4,$init,$Host)
    $pool.Open()
    return $pool
}

function New-Request($Mode) {
    $s = $script:state
    @{
        Mode=$Mode; Credential=$s.Credential; Pdc=$s.Pdc; Domain=$s.Domain; Audit=$s.Audit
        Active=$s.Active; Cache=$s.Cache; Ignored=$s.Ignored; Servers=$s.Servers; Window=$s.Window; LogPool=$s.LogPool
        DirectoryPool=$s.DirectoryPool; Controllers=$s.Controllers
        OUs=$s.Options.OUs; Children=$s.Options.Children; Hours=$s.Options.Hours; Correlation=$s.Options.Correlation
        Revision=$s.Revision; NetBIOS=$s.NetBIOS
    }
}

function Start-Work($Slot, $Request) {
    $s = $script:state
    if ($s.Jobs[$Slot]) { return }
    $ps = [powershell]::Create()
    try {
        [void]$ps.AddScript('param($request)' + [Environment]::NewLine + $script:engine.ToString() + [Environment]::NewLine + $script:worker.ToString()).AddArgument($Request)
        $s.Jobs[$Slot] = @{ Pipeline=$ps; Handle=$ps.BeginInvoke(); Request=$Request; Start=Get-Date }
    } catch {
        $ps.Dispose()
        throw
    }
}

function Start-SignIn($Candidate, $Save) {
    $s = $script:state
    if ($s.Jobs.Count -or $s.Active.Count) { return }
    Start-Work 'SignIn' @{ Mode='SignIn'; Credential=$Candidate; Save=$Save }
    Update-Footer
}

function Start-Live {
    $s=$script:state
    if (!$s.Credential -or $s.Jobs.Live -or $s.Jobs.SignIn) { return }
    $s.NextLive=(Get-Date).AddSeconds($s.Options.Interval)
    Start-Work 'Live' (New-Request 'Live')
}

function Start-RegistryCheck {
    $s=$script:state
    if ($s.View -ne 'Registry' -or !$s.Credential -or !$s.Servers.Count -or $s.Jobs.Registry -or $s.Jobs.SignIn) { return }
    Start-Work Registry (New-Request Registry)
}

function Start-Scan {
    $s = $script:state
    if (!$s.Credential -or $s.Jobs.SignIn) { return }
    Start-Live
    Start-RegistryCheck
    if ($s.Jobs.Scan) { return }
    $s.NextScan = (Get-Date).AddSeconds($s.Options.Interval)
    Start-Work 'Scan' (New-Request 'Scan')
    Update-Footer
}

function New-ToastXml([string]$Title,[string]$Body,[bool]$Sound) {
    [xml]$xml='<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>'
    $labels=$xml.GetElementsByTagName('text')
    $labels[0].InnerText=$Title
    $labels[1].InnerText=$Body
    if (!$Sound) {
        $audio=$xml.CreateElement('audio')
        $audio.SetAttribute('silent','true')
        [void]$xml.DocumentElement.AppendChild($audio)
    }
    return $xml.OuterXml
}

function Get-WindowsNotifier {
    if ($script:ui.Notifier) { return $script:ui.Notifier }
    $id='LockoutSentinel.Desktop'
    $folder=Join-Path $env:LOCALAPPDATA 'LockoutSentinel'
    [void][IO.Directory]::CreateDirectory($folder)
    $logo=Join-Path $folder 'notification.png'
    $bitmap=$script:ui.Form.Icon.ToBitmap()
    try { $bitmap.Save($logo,[Drawing.Imaging.ImageFormat]::Png) }
    finally { $bitmap.Dispose() }
    # Register an identity for this unpackaged desktop app under the current profile.
    $key=[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\AppUserModelId\$id")
    try {
        $key.SetValue('DisplayName','Lockout Sentinel')
        $key.SetValue('IconUri',$logo)
        $key.SetValue('ShowInSettings',1,[Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $key.Dispose() }
    $null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
    $null=[Windows.UI.Notifications.ToastNotification,Windows.UI.Notifications,ContentType=WindowsRuntime]
    $null=[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
    $script:ui.Notifier=[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id)
    return $script:ui.Notifier
}

function Send-WindowsAlert([string]$Title,[string]$Body,[bool]$Sound) {
    $ErrorActionPreference='Stop'
    try {
        $notifier=Get-WindowsNotifier
        # WinRT may omit Setting for unpackaged clients. Windows still applies
        # the user's notification policy when Show is called.
        $setting=[string]$notifier.Setting
        if ($setting -and $setting -notin 'Enabled','0') { throw "Windows notifications are disabled ($setting)." }
        $doc=[Windows.Data.Xml.Dom.XmlDocument]::new()
        $doc.LoadXml((New-ToastXml $Title $Body $Sound))
        $toast=[Windows.UI.Notifications.ToastNotification]::new($doc)
        $notifier.Show($toast)
        $script:state.NotificationError=''
        return $true
    } catch {
        $script:state.NotificationError="Windows notification failed. $($_.Exception.Message)"
        return $false
    }
}

function Send-LockAlerts($Items) {
    $s=$script:state
    if (!$s.Options.Notify -or !$Items.Count) { return }
    $now=Get-Date
    foreach ($key in @($s.Alerted.Keys)) {
        if ($s.Alerted[$key] -le $now.AddMinutes(-$s.Options.Cooldown)) { $s.Alerted.Remove($key) }
    }
    $pending=@{}
    foreach ($item in $Items) {
        $key=if ($item.Sid -and $item.Sid -ne '-') { $item.Sid } else { $item.Account }
        if ($key -and !$s.Alerted[$key]) { $pending[$key]=$item.Account }
    }
    if (!$pending.Count) { return }
    $title=if ($pending.Count -eq 1) { 'New account lockout' } else { "$($pending.Count) account lockouts" }
    $body='Open Lockout Sentinel to review the affected accounts.'
    if ($s.Options.Names) {
        $body=($pending.Values | Sort-Object | Select-Object -First 5) -join ', '
        if ($pending.Count -gt 5) { $body+=" and $($pending.Count-5) more" }
    }
    if (Send-WindowsAlert $title $body $s.Options.Sound) {
        foreach ($key in $pending.Keys) { $s.Alerted[$key]=$now }
    }
}

function Update-LiveAlerts($Data) {
    $s=$script:state
    if ($Data.LiveError) { return }
    $current=@{}
    $fresh=@(foreach ($item in $Data.Accounts) {
        $current[$item.Sid]=$true
        if ($null -ne $s.PriorLocks -and !$s.PriorLocks[$item.Sid]) { $item }
    })
    if ($Data.Partial -and $null -ne $s.PriorLocks) {
        foreach ($sid in $s.PriorLocks.Keys) { $current[$sid]=$true }
    }
    $s.PriorLocks=$current
    if ($s.Options.LiveAlerts) { Send-LockAlerts $fresh }
}

function Update-HealthAlerts {
    $s=$script:state
    if (!$s.Options.Notify -or !$s.Options.HealthAlerts -or $s.Jobs.Scan -or $s.Jobs.Live) { return }
    $failures=@{}
    foreach ($row in ($s.DirectoryHealth+$s.Health)) {
        if ($row.Status -ne 'Online') { $failures["$($row.Role)|$($row.Server)"]=$true }
    }
    if ($s.LiveError) { $failures['Live']=$true }
    if ($s.ScanError) { $failures['Scan']=$true }
    $new=@($failures.Keys | Where-Object { !$s.FailedHosts -or !$s.FailedHosts[$_] })
    if ($new.Count) {
        [void](Send-WindowsAlert 'Monitoring coverage reduced' "$($new.Count) new issues. Open Servers in Lockout Sentinel for details." $s.Options.Sound)
    } elseif (!$failures.Count -and $s.FailedHosts.Count) {
        [void](Send-WindowsAlert 'Monitoring restored' 'All directory and event log checks are healthy.' $s.Options.Sound)
    }
    $s.FailedHosts=$failures
}

function Get-LockoutSummary($Events) {
    # Use one row per security principal, even after a successful sign-in clears lockoutTime.
    $byAccount=@{}
    foreach ($item in $Events) {
        $id=if ($item.Sid -match '^S-1-5-21-\d+-\d+-\d+-\d+$') { $item.Sid } else { "Name|$($item.Account)" }
        $row=$byAccount[$id]
        if (!$row) {
            $row=[pscustomobject]@{ Key="History|$id"; Latest=$item; Total=0 }
            $byAccount[$id]=$row
        }
        $row.Total++
        if ($item.Time -gt $row.Latest.Time) { $row.Latest=$item }
    }
    $byAccount.Values | Sort-Object @{Expression={$_.Latest.Time};Descending=$true},Key
}

function Reset-AlertHistory {
    $s=$script:state
    $s.Initial=$true; $s.PriorLocks=$null; $s.FailedHosts=$null
    $s.Alerted=@{}; $s.NotificationError=''
    $s.UnlockChecks=@{}; $s.UnlockNotice=''; $s.LiveStarted=$null
}

function Request-UnlockCheck($Results) {
    $s=$script:state
    $targets=@{}
    foreach ($row in $Results) {
        if ($row.Sent -or $row.Result -eq 'Already clear') {
            $targets[$row.Item.Sid]=$true
            $s.UnlockChecks[$row.Item.Sid]=3
        }
    }
    if (!$targets.Count) { return }
    # Never apply a pre-unlock query after a successful action.
    foreach ($slot in 'Live','Scan') {
        if ($s.Jobs[$slot]) { $s.Jobs[$slot].Stale=$true }
    }
    foreach ($item in (@($s.Locked) + @($s.Events))) {
        if ($targets[$item.Sid]) { $item.State='Checking' }
    }
    $s.UnlockNotice=''
    $s.NextLive=$s.NextScan=Get-Date
}

function Sync-LiveStatus($Current,$Partial) {
    # Last lockouts references the same event objects as AD events.
    $s=$script:state
    foreach ($item in $s.Events) {
        $lock=$Current[$item.Sid]
        if ($lock) {
            $item.State=$lock.State
            $item.Servers=$lock.Servers
        } elseif ($item.State -in 'Locked','Mixed','Checking' -or $s.UnlockChecks.ContainsKey($item.Sid)) {
            $item.State=if ($Partial) { 'Unknown' } else { 'Unlocked' }
            $item.Servers=@()
        }
    }
}

function Update-UnlockChecks($Current,$Partial) {
    $s=$script:state
    if (!$s.UnlockChecks.Count) { $s.UnlockNotice=''; return }
    $clear=0; $locked=0; $unknown=0
    foreach ($sid in @($s.UnlockChecks.Keys)) {
        if ($Current[$sid]) { $locked++ }
        elseif ($Partial) { $unknown++ }
        else { $clear++; $s.UnlockChecks.Remove($sid); continue }
        # Retry reads only. A remaining lock may be replication delay or a new lockout.
        if ($s.UnlockChecks[$sid] -gt 0) { $s.UnlockChecks[$sid]-- }
        else { $s.UnlockChecks.Remove($sid) }
    }
    $parts=@(
        if ($clear) { "$clear confirmed unlocked" }
        if ($locked) { "$locked still reported locked" }
        if ($unknown) { "$unknown unverified" }
        if ($s.UnlockChecks.Count) { 'Checking again in 5 seconds' }
    )
    $s.UnlockNotice=$parts -join '  /  '
    $s.NoticeUntil=(Get-Date).AddSeconds(12)
    if ($s.UnlockChecks.Count) { $s.NextLive=(Get-Date).AddSeconds(5) }
}

function Set-Snapshot($Data) {
    $s = $script:state
    $known = @{}
    foreach ($item in $s.Events) { $known[$item.Key] = $true }
    $s.Cache = $Data.Cache
    if ($Data.Controllers.Count -and ($Data.Controllers -join '|') -ne ($s.Controllers -join '|')) {
        $s.Controllers=$Data.Controllers
        if ($s.LastLive -or $s.Jobs.Live -or $s.LiveError) { $s.NextLive=Get-Date }
    }
    $s.Health = $Data.Health
    $s.LastScan = $Data.Time
    $s.ScanError = ''
    $s.Events = $Data.Events
    $s.Records = @(Get-LockoutSummary $s.Events)
    $s.Denials = $Data.Denials
    $live = @{}
    $newEvents = @()
    foreach ($item in $s.Events) {
        $live[$item.Key] = $true
        if (!$s.Initial -and !$known[$item.Key] -and $item.Time -ge (Get-Date).AddMinutes(-5)) { $newEvents += $item }
    }
    foreach ($key in @($s.Hidden.Keys)) { if (!$live[$key]) { $s.Hidden.Remove($key) } }
    if ($s.Options.EventAlerts) { Send-LockAlerts $newEvents }
    $s.Initial = $false
}

function Complete-Work($Slot) {
    $s = $script:state
    $job = $s.Jobs[$Slot]
    $s.Jobs.Remove($Slot)
    try {
        # A settings save can narrow scope while a scan is running. Never render
        # stale data or send its notifications after the change.
        if ($slot -eq 'Registry' -and $job.Request.Revision -ne $s.Revision) {
            Start-RegistryCheck
            return
        }
        if ($Slot -in 'Scan','Live' -and ($job.Stale -or $job.Request.Revision -ne $s.Revision)) {
            if ($Slot -eq 'Scan') { $s.NextScan=Get-Date } else { $s.NextLive=Get-Date }
            return
        }
        $data = @($job.Pipeline.EndInvoke($job.Handle))
        if ($job.Pipeline.HadErrors) { throw $job.Pipeline.Streams.Error[0] }
        switch ($Slot) {
            'SignIn' {
                if ($job.Request.Save) {
                    $cred = $job.Request.Credential
                    if (![LockoutSentinelCredentialStore]::Write($s.Target, $cred.UserName, $cred.GetNetworkCredential().Password)) {
                        throw 'Windows Credential Manager could not save this account.'
                    }
                }
                $s.Credential = $job.Request.Credential
                $s.Domain = $data[0].Domain
                $s.NetBIOS=$data[0].NetBIOS
                $s.Denials=@(); $s.RegistryRows=@(); $s.LastRegistry=$null; $s.RegistryError=''
                $s.Pdc = $data[0].Pdc
                $s.Cache = @{}; $s.Events = @(); $s.Health = @(); $s.Hidden = @{}
                $s.Locked=@(); $s.LastLive=$null; $s.LiveError=''; $s.Excluded=0
                $s.Records=@()
                $s.Controllers=$data[0].Controllers; $s.DirectoryHealth=@(); $s.Coverage=0; $s.Partial=$false
                Reset-AlertHistory
                $s.Units=@(); $s.UnitError=''
                $s.LastScan = $null; $s.ScanError = ''; $s.ActionError = ''
                $s.NextScan = Get-Date
                $s.Message = ''
            }
            'Units' { $s.Units=$data; $s.UnitError='' }
            'Registry' { $s.RegistryRows=$data; $s.LastRegistry=Get-Date; $s.RegistryError='' }
            'Live' {
                if ($data.Count -ne 1 -or !$data[0].Time) { throw 'Unexpected directory response.' }
                Update-LiveAlerts $data[0]
                $s.Locked=$data[0].Accounts
                $s.Excluded=$data[0].Excluded
                $s.LastLive=$data[0].Time
                $s.LiveError=$data[0].LiveError
                $s.DirectoryHealth=$data[0].Health
                $s.Coverage=$data[0].Coverage
                $s.Partial=$data[0].Partial
                $s.LiveStarted=$job.Start
                $current=@{}
                foreach ($item in $s.Locked) { $current[$item.Sid]=$item }
                $incomplete=$s.Partial -or $s.LiveError -or !$s.Coverage
                Sync-LiveStatus $current $incomplete
                Update-UnlockChecks $current $incomplete
            }
            'Scan' {
                if ($data.Count -ne 1) { throw 'Unexpected scan response.' }
                Set-Snapshot $data[0]
                if ($s.LiveStarted -gt $job.Start -and !$s.LiveError) {
                    $current=@{}
                    foreach ($item in $s.Locked) { $current[$item.Sid]=$item }
                    Sync-LiveStatus $current $s.Partial
                }
            }
            'Action' {
                $failures = @()
                foreach ($row in $data) {
                    $item = $row.Item
                    if ($row.Expires) {
                        $s.Active[$item.Sid] = [pscustomobject]@{ Sid=$item.Sid; Account=$item.Account; Expires=$row.Expires }
                    }
                    if ($row.Result -eq 'Failed') {
                        $failures += "$($item.Account) - $($row.Detail)"
                        if ($job.Request.Mode -eq 'Recheck') { $s.Active.Remove($item.Sid) }
                    }
                }
                if ($data.Count) {
                    if ($failures.Count) { $s.ActionError = "$($failures.Count) failed. $($failures[0])" }
                    elseif ($job.Request.Mode -ne 'Recheck') { $s.ActionError = '' }
                    $s.Message=''
                    Request-UnlockCheck $data
                }
                if ($job.Request.Mode -eq 'Temporary' -and $s.NextCheck -gt (Get-Date).AddMinutes(1)) {
                    $s.NextCheck=(Get-Date).AddMinutes(1)
                }
                if ($s.View -eq 'Audit') { Read-Audit }
            }
        }
    } catch {
        if ($slot -eq 'Registry') {
            $s.RegistryRows=@(); $s.LastRegistry=$null; $s.RegistryError=$_.Exception.Message
        } elseif ($slot -eq 'Units') {
            $s.UnitError=$_.Exception.Message
        } elseif ($slot -eq 'Live') {
            $s.LiveError = "Current locks unavailable for $($s.Domain). $($_.Exception.Message)"
            $s.DirectoryHealth=@(); $s.Coverage=0; $s.Partial=$true
            $s.Locked=@(); $s.Excluded=0
            $s.NextLive=(Get-Date).AddSeconds($s.Options.Interval)
            Sync-LiveStatus @{} $true
            Update-UnlockChecks @{} $true
        } elseif ($slot -eq 'Scan') {
            $s.ScanError = "Scan failed. $($_.Exception.Message)"
            $s.NextScan = (Get-Date).AddSeconds($s.Options.Interval)
            foreach ($item in $s.Events) { $item.State = 'Unknown' }
        } else {
            $s.ActionError = "$Slot failed. $($_.Exception.Message)"
            if ($slot -eq 'SignIn' -and $script:ui.StartingMinimized) { Show-Dashboard }
            if ($slot -eq 'Action' -and $job.Request.Mode -eq 'Recheck') { Stop-Temporary @($s.Active.Values) 'Check failed' }
        }
    } finally { $job.Pipeline.Dispose() }
    if ($slot -eq 'Units') {
        if ($script:ui.Prefs) { Update-UnitList }
        return
    }
    if ($slot -in 'Scan','Live') { Update-HealthAlerts }
    Update-View
}

function Stop-Temporary($Items, $Reason) {
    $s = $script:state
    foreach ($item in $Items) {
        if (!$s.Active.ContainsKey($item.Sid)) { continue }
        $s.Active.Remove($item.Sid)
        try { Write-ActionAudit (New-Request 'Temporary') $item 'Temporary' $Reason '' }
        catch { $s.ActionError = "Audit write failed. $($_.Exception.Message)" }
    }
    if (!$s.Active.Count) { $s.NextCheck=[datetime]::MaxValue }
    if ($s.View -eq 'Audit') { Read-Audit }
}

function Invoke-Tick {
    $s = $script:state
    if ($s.Busy) { return }
    $s.Busy = $true
    try {
        foreach ($slot in @($s.Jobs.Keys)) {
            if ($s.Jobs[$slot].Handle.IsCompleted) { Complete-Work $slot }
        }
        $now = Get-Date
        if ($s.UpdateJob -and $s.UpdateJob.Handle.IsCompleted) { Complete-ReleaseCheck }
        if ($s.Options.AutoUpdates -and !$s.UpdateJob -and $now -ge $s.NextUpdate) { Start-ReleaseCheck }
        $expired = @($s.Active.Values | Where-Object { $_.Expires -le $now })
        if ($expired.Count) { Stop-Temporary $expired 'Expired'; Update-View }
        if ($s.Active.Count -and !$s.Jobs.Action -and $now -ge $s.NextCheck) {
            $req = New-Request 'Recheck'
            $req.Items = @($s.Active.Values)
            $s.NextCheck = $now.AddMinutes(1)
            Start-Work 'Action' $req
        }
        if (!$s.Editing -and $now -ge $s.NextScan -and !$s.Jobs.Scan) { Start-Scan }
        if (!$s.Editing -and $now -ge $s.NextLive -and !$s.Jobs.Live) { Start-Live }
        if ($s.View -eq 'Temporary') {
            foreach ($row in $script:ui.Grid.Rows) { $row.Cells[2].Value = Get-Remaining $row.Tag.Expires }
        }
        if ($s.Jobs.Count -or $s.FooterSecond -ne $now.Second) {
            $s.FooterSecond=$now.Second
            Update-Footer
        }
    } catch { $script:ui.Status.Text = "Monitor error. $($_.Exception.Message)" }
    finally { $s.Busy = $false }
}

$script:colors = @{
    Navy='#12273B'; Ink='#192F44'; Teal='#08796E'; Mint='#54E3C4'; Slate='#526981'
    Red='#B5363B'; Gold='#9A5A08'; Blue='#315FA0'; Line='#DAE3EB'; Paper='#F2F6FA'
}

function New-Box($Parent, $X, $Y, $Width, $Height, $Color='White') {
    $panel = [Windows.Forms.Panel]::new()
    $panel.SetBounds($X,$Y,$Width,$Height)
    $panel.BackColor = $Color
    $Parent.Controls.Add($panel)
    return $panel
}

function New-Text($Parent, $Text, $X, $Y, $Width, $Height, $Size=10, $Color=$script:colors.Ink, $Style='Regular') {
    $label = [Windows.Forms.Label]::new()
    $label.SetBounds($X,$Y,$Width,$Height)
    $label.Font = [Drawing.Font]::new('Segoe UI', [single]$Size, [Drawing.FontStyle]$Style)
    $label.ForeColor = $Color
    $label.Text = $Text
    $label.TextAlign = 'MiddleLeft'
    $label.UseMnemonic = $false
    $label.AutoEllipsis = $true
    $Parent.Controls.Add($label)
    return $label
}

function New-ControlButton($Parent,$Text,$X,$Y,$Width,$Click,$Bg='White',$Fg=$script:colors.Ink,$Border=$script:colors.Line) {
    $button = if ($Bg -ne 'White') { [SentinelColorButton]::new() } else { [Windows.Forms.Button]::new() }
    if ($button -is [SentinelColorButton]) {
        $button.DisabledBackground=if ($Parent -eq $script:ui.Header) { '#2A4155' } else { '#586E7D' }
        $Fg='White'
    }
    $button.SetBounds($X,$Y,$Width,36)
    $button.Text = $Text
    $button.FlatStyle = 'Flat'
    $button.UseVisualStyleBackColor = $false
    $button.Font = [Drawing.Font]::new('Segoe UI',9,[Drawing.FontStyle]::Bold)
    $button.BackColor = $Bg
    $button.ForeColor = $Fg
    $button.FlatAppearance.BorderColor = $Border
    $button.Cursor = 'Hand'
    $button.Add_Click($Click)
    $Parent.Controls.Add($button)
    return $button
}

function Get-Remaining($Expires) {
    $seconds = [math]::Max(0,[int][math]::Ceiling(($Expires - (Get-Date)).TotalSeconds))
    return '{0:00}:{1:00}' -f [math]::Floor($seconds/60),($seconds%60)
}

function Get-EventDetails($Item) {
    "Account             $($Item.Account)"
    "Status              $($Item.State)"
    if ($Item.Servers) { "Locked on           $($Item.Servers -join ', ')" }
    "Account SID         $($Item.Sid)"
    "Event 4740          $($Item.Time.ToString('yyyy-MM-dd HH:mm:ss'))"
    "Domain controller   $($Item.Computer)"
    "Caller computer     $($Item.Caller)"
    "Recent events       $($Item.Count) in $($script:state.Window) minutes"
    ''
    'NPS evidence   /   Security event 6273'
    'Nearby rejections are clues. They do not prove which device caused the lockout.'
    if (!$Item.Matches.Count) { 'No matching rejection in the available records. Check Servers for coverage.' }
    foreach ($match in $Item.Matches) { Get-DenialDetails $match }
}

function Get-DenialDetails($match) {
        $f = $match.Fields
        ''
        "$($match.Time.ToString('yyyy-MM-dd HH:mm:ss'))    $($match.Computer)"
        "User                $($f.SubjectUserName) $($f.UserName)"
        "Calling station     $($f.CallingStationID)"
        if ($f.CallingStationID -match '^([0-9A-F]{2}[:-]){5}[0-9A-F]{2}$|^[0-9A-F]{12}$') {
            "Reported MAC        $($f.CallingStationID)"
        }
        "Called station      $($f.CalledStationID)"
        "RADIUS client       $($f.ClientName)   $($f.ClientIPAddress)"
        "Network access      $($f.NASIdentifier)   $($f.NASIPv4Address) $($f.NASIPv6Address)"
        "Authentication      $($f.AuthenticationType)   $($f.EAPType)"
        "Policy              $($f.NetworkPolicyName)"
        "Reason              $($f.ReasonCode)   $($f.Reason)"
}

function Show-Row {
    $u = $script:ui
    if (!$u.Grid.SelectedRows.Count) { return }
    $item = $u.Grid.SelectedRows[0].Tag
    $lines = switch ($script:state.View) {
        'NPS' {
            'NPS denied access (Security event 6273). A denial alone does not establish a lockout.'
            Get-DenialDetails $item
        }
        'Registry' {
            "NPS server          $($item.Computer)"
            "Checked             $($item.Time)"
            "Status              $($item.Status)"
            "Account entry       $($item.Account)"
            "MaxDenials          $($item.Max)"
            "ResetTime (mins)    $($item.Reset)"
            ''
            'HKLM\SYSTEM\CurrentControlSet\Services\RemoteAccess\Parameters\AccountLockout'
            $item.Detail
        }
        'Records' {
            "Lockout events      $($item.Total) in the last $($script:state.Options.Hours) hours"
            'One incident can generate multiple records. Open AD events for the full list.'
            ''
            'Most recent lockout'
            Get-EventDetails $item.Latest
        }
        'Locked' {
            "Account             $($item.Account)"
            "AD status           $($item.State)"
            if ($item.State -eq 'Mixed' -and $script:state.Pdc -in $item.OtherServers) {
                'The PDC reports this account clear. Other controllers still report a lock.'
            }
            "Locked on           $($item.Servers -join ', ')"
            "Directory path      $($item.DN)"
            if ($item.OtherServers) { "Not reported by     $($item.OtherServers -join ', ')" }
            if ($script:state.Partial) { 'Some controller results are unavailable. See Servers for details.' }
            "Verified            $($script:state.LastLive)"
            "Account SID         $($item.Sid)"
            ''
            $latest=$script:state.Events | Where-Object Sid -eq $item.Sid | Select-Object -First 1
            if ($latest) {
                'Latest available event and its scan results'
                Get-EventDetails $latest
            } else { 'No matching 4740 event is available in the selected time range. Check Servers for coverage.' }
        }
        'Servers' { $item.Server; $item.Status; $item.Detail }
        'Audit' { $item | Format-List * | Out-String }
        'Temporary' { $item.Account; "Active until $($item.Expires)"; 'Cancel in Temporary to stop future checks.' }
        default { Get-EventDetails $item }
    }
    $dialog = [Windows.Forms.Form]::new()
    $dialog.Text='Lockout Sentinel   /   Details'
    $dialog.ClientSize = [Drawing.Size]::new(780,530)
    $dialog.StartPosition = 'CenterParent'
    $dialog.Padding = [Windows.Forms.Padding]::new(20)
    $dialog.BackColor = 'White'
    $box = [Windows.Forms.TextBox]::new()
    $box.Multiline=$true; $box.ReadOnly=$true; $box.ScrollBars='Vertical'; $box.Dock='Fill'
    $box.Font=[Drawing.Font]::new('Consolas',10)
    $box.BackColor='White'; $box.ForeColor=$script:colors.Ink; $box.BorderStyle='None'
    $box.Text = $lines -join [Environment]::NewLine
    $box.Select(0,0)
    $dialog.Controls.Add($box)
    [void]$dialog.ShowDialog($u.Form)
    $dialog.Dispose()
}

function Read-Audit {
    $s = $script:state
    $rows = @()
    try {
        foreach ($path in @($s.Audit, "$($s.Audit).1")) {
            if (![IO.File]::Exists($path)) { continue }
            $lines = @(Get-Content -LiteralPath $path -Encoding UTF8 -Tail (300-$rows.Count) -ErrorAction Stop)
            [array]::Reverse($lines)
            foreach ($line in $lines) { $rows += ($line | ConvertFrom-Json -ErrorAction Stop) }
            if ($rows.Count -ge 300) { break }
        }
    } catch { $s.ActionError = "Audit read failed. $($_.Exception.Message)" }
    $s.AuditRows = $rows
}

function Set-GridLayout {
    $s=$script:state; $u=$script:ui
    $grid=$u.Grid
    $grid.Rows.Clear()
    $grid.Columns.Clear()
    $columns = switch ($s.View) {
        'NPS' { [ordered]@{ 'Date and time'=16; Account=18; 'NPS server'=14; 'RADIUS client'=17; 'Calling station'=20; 'Reason code'=13; 'Policy'=18 } }
        'Registry' { [ordered]@{ 'NPS server'=16; 'Registry status'=22; 'Account entry'=24; 'Max denials'=14; 'Reset (min)'=14; 'Checked'=14 } }
        'Records' { [ordered]@{ Account=17; 'AD status'=12; 'Last lockout (local)'=21; Events=9; 'Event logged by'=19; 'Caller computer'=18; 'Locked on'=16 } }
        'Locked' { [ordered]@{ Account=19; 'AD status'=12; 'Locked on'=29; 'Last 4740'=16; Source=10; 'Caller computer'=19; 'NPS clues'=12 } }
        'Temporary' { [ordered]@{ Account=30; 'Ends at'=25; Remaining=20; 'Account SID'=48 } }
        'Servers' { [ordered]@{ Server=25; Role=16; Status=13; Checked=13; Details=43 } }
        'Audit' { [ordered]@{ Time=18; Operator=18; Account=16; Action=12; Result=16; Details=25 } }
        default { [ordered]@{ 'Date and time'=16; Account=17; 'AD status'=13; Source=10; 'Caller computer'=18; 'Domain controller'=21; Recent=9; 'NPS clues'=11 } }
    }
    foreach ($key in $columns.Keys) {
        $col = $grid.Columns[$grid.Columns.Add($key,$key)]
        $col.SortMode = 'NotSortable'
        $col.FillWeight = $columns[$key]
        $col.MinimumWidth = 78
    }
}

function Add-GridRow($Item, [object[]]$Values, $ColorColumn=-1, $Color) {
    $grid=$script:ui.Grid
    $filter = $script:ui.Search.Text.Trim()
    if ($filter -and ($Values -join ' ').IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -lt 0) { return }
    $row = $grid.Rows[$grid.Rows.Add($Values)]
    $row.Tag = $Item
    if ($ColorColumn -ge 0) { $row.Cells[$ColorColumn].Style.ForeColor = $Color }
    return $row
}

function Update-View {
    $s=$script:state; $u=$script:ui; $c=$script:colors
    $grid=$u.Grid
    $selected = @{}
    $scroll = $grid.FirstDisplayedScrollingRowIndex
    if ($grid.Tag -eq $s.View) {
        foreach ($r in $grid.SelectedRows) { $selected["$($r.Tag.Key)|$($r.Tag.Sid)"] = $true }
    } else {
        $grid.Tag=$s.View
        $scroll=0
        Set-GridLayout
    }
    $isEvents = $s.View -eq 'AD'
    $latest=@{}; $repeat=@{}
    foreach ($item in $s.Events) {
        if (!$latest.ContainsKey($item.Sid)) { $latest[$item.Sid]=$item }
        if ($item.Count -ge $s.Options.Threshold) { $repeat[$item.Account]=$true }
    }
    $online = @($s.Health | Where-Object { $_.Role -in 'DC','NPS' -and $_.Status -eq 'Online' }).Count
    $total = @($s.Health | Where-Object { $_.Role -in 'DC','NPS' }).Count
    $issues = @(($s.DirectoryHealth + $s.Health) | Where-Object Status -ne 'Online').Count
    $s.Issues=$issues
    $hasDC = @($s.Health | Where-Object { $_.Role -eq 'DC' -and $_.Status -ne 'Failed' }).Count -gt 0
    $u.Metrics[0].Text = if ($s.LastLive -and !$s.LiveError) { "$($s.Locked.Count)" } else { '--' }
    $u.Captions[0].Text = if ($s.LiveError) { 'Directory check failed' }
        elseif ($s.LastLive) {
            $suffix=if ($s.Excluded) { "  /  $($s.Excluded) ignored" } else { '' }
            "$($s.Coverage) / $($s.Controllers.Count) DCs checked$suffix"
        } else { 'Waiting for directory checks' }
    $u.Metrics[1].Text = if ($hasDC -and !$s.ScanError) { "$($repeat.Count)" } else { '--' }
    $u.Metrics[2].Text = "$($s.Active.Count)"
    $u.Metrics[3].Text = if ($s.LastScan -and !$s.ScanError) { "$online / $total" } else { '--' }
    $u.Metrics[3].ForeColor = if ($issues -or $s.ScanError) { $c.Red } else { $c.Teal }
    $u.Captions[1].Text = "$($s.Options.Threshold)+ events in $($s.Window) min"
    $u.Captions[3].Text = if ($issues) { "$issues issues - check Servers" } else { 'DC and NPS log reads' }
    foreach ($btn in $u.Nav.Values) {
        $active = $btn.Tag -eq $s.View
        $btn.BackColor = if ($active) { $c.Navy } else { 'White' }
        $btn.ForeColor = if ($active) { 'White' } else { $c.Slate }
    }
    $u.Nav.Temporary.Text = "Temporary ($($s.Active.Count))"
    $u.Nav.Servers.Text = if ($issues) { "Servers ($issues)" } else { 'Servers' }
    $u.Nav.Records.Text = if ($s.LastScan -and ($hasDC -or $s.Records.Count)) { "Last lockouts ($($s.Records.Count))" } else { 'Last lockouts' }
    $u.Rendering=$true
    $grid.SuspendLayout()
    try {
        $grid.Rows.Clear()
        switch ($s.View) {
            'NPS' {
                foreach ($item in $s.Denials) {
                    $f=$item.Fields
                    $name=if ($f.SubjectUserName -and $f.SubjectUserName -ne '-') { $f.SubjectUserName } elseif ($f.UserName) { $f.UserName } else { 'Unknown' }
                    $client=if ($f.ClientName -and $f.ClientName -ne '-') { $f.ClientName } else { $f.ClientIPAddress }
                    [void](Add-GridRow $item @($item.Time.ToString('MM/dd HH:mm:ss'),$name,$item.Computer,$client,$f.CallingStationID,$f.ReasonCode,$f.NetworkPolicyName) 5 $c.Gold)
                }
            }
            'Registry' {
                foreach ($item in $s.RegistryRows) {
                    $color=switch ($item.Status) { 'Unavailable' { $c.Red } 'No visible entries' { $c.Teal } default { $c.Gold } }
                    [void](Add-GridRow $item @($item.Computer,$item.Status,$item.Account,$item.Max,$item.Reset,$item.Time.ToString('HH:mm:ss')) 1 $color)
                }
            }
            'Records' {
                foreach ($record in $s.Records) {
                    $item=$record.Latest
                    $color = switch ($item.State) { Locked { $c.Red } Mixed { $c.Gold } Unlocked { $c.Teal } default { $c.Slate } }
                    $names=($item.Servers | ForEach-Object { Get-ShortHost $_ }) -join ', '
                    $caller=if ($item.Caller) { $item.Caller } else { 'Unknown' }
                    [void](Add-GridRow $record @($item.Account,$item.State,$item.Time.ToString('yyyy-MM-dd HH:mm:ss'),$record.Total,$item.Computer,$caller,$names) 1 $color)
                }
            }
            'Locked' {
                foreach ($item in $s.Locked) {
                    $event=$latest[$item.Sid]
                    $stamp=if ($event) { $event.Time.ToString('MM/dd HH:mm:ss') } else { '--' }
                    $kind=if ($event) { $event.Kind } else { '--' }
                    $caller=if ($event.Caller) { $event.Caller } else { '--' }
                    $color=if ($item.State -in 'Mixed','Checking') { $c.Gold } else { $c.Red }
                    $status=if ($item.State -eq 'Mixed' -and $s.Pdc -in $item.OtherServers) { 'PDC clear' } else { $item.State }
                    $names=($item.Servers | ForEach-Object { Get-ShortHost $_ }) -join ', '
                    [void](Add-GridRow $item @($item.Account,$status,$names,$stamp,$kind,$caller,$event.Matches.Count) 1 $color)
                }
            }
            'Temporary' {
                foreach ($item in ($s.Active.Values | Sort-Object Expires)) {
                    [void](Add-GridRow $item @($item.Account,$item.Expires.ToString('HH:mm:ss'),(Get-Remaining $item.Expires),$item.Sid) 2 $c.Gold)
                }
            }
            'Servers' {
                foreach ($item in ($s.DirectoryHealth + $s.Health)) {
                    $color = if ($item.Status -eq 'Online') { $c.Teal } else { $c.Red }
                    [void](Add-GridRow $item @($item.Server,$item.Role,$item.Status,$item.Time.ToString('HH:mm:ss'),$item.Detail) 2 $color)
                }
            }
            'Audit' {
                foreach ($item in $s.AuditRows) {
                    $color = if ($item.Result -eq 'Failed') { $c.Red } else { $c.Teal }
                    [void](Add-GridRow $item @(([datetime]$item.Time).ToLocalTime().ToString('MM-dd HH:mm:ss'),$item.Operator,$item.Account,$item.Action,$item.Result,$item.Detail) 4 $color)
                }
            }
            default {
                foreach ($item in $s.Events) {
                    if ($s.Hidden[$item.Key]) { continue }
                    $color = switch ($item.State) { Locked { $c.Red } Mixed { $c.Gold } Unlocked { $c.Teal } default { $c.Slate } }
                    $caller = if ($item.Caller) { $item.Caller } else { 'Unknown' }
                    $stamp=$item.Time.ToString('MM/dd HH:mm:ss')
                    $row = Add-GridRow $item @($stamp,$item.Account,$item.State,$item.Kind,$caller,$item.Computer,$item.Count,$item.Matches.Count) 2 $color
                    if ($row -and $item.Count -ge $s.Options.Threshold) { $row.Cells[6].Style.ForeColor=$c.Gold; $row.Cells[6].Style.Font=$u.Bold }
                }
            }
        }
        $grid.ClearSelection()
        if ($selected.Count -and ($isEvents -or $s.View -in 'Locked','Records','Temporary','NPS','Registry')) {
            foreach ($r in $grid.Rows) { if ($selected["$($r.Tag.Key)|$($r.Tag.Sid)"]) { $r.Selected=$true } }
        }
        if ($scroll -gt 0 -and $scroll -lt $grid.Rows.Count) { $grid.FirstDisplayedScrollingRowIndex = $scroll }
    } finally { $grid.ResumeLayout(); $u.Rendering=$false }
    $u.Empty.Visible = !$grid.Rows.Count
    $u.Empty.Text = if ($u.Search.Text) { 'No rows match this search.' }
        elseif ($s.View -eq 'Temporary') { 'No temporary unlocks are active.' }
        elseif ($s.View -eq 'Audit') { 'No local unlock activity recorded.' }
        elseif (!$s.Credential) { 'Sign in to monitor account lockouts.' }
        elseif ($s.View -in 'NPS','Registry' -and !$s.Servers.Count) { 'Add NPS servers in Settings to begin monitoring.' }
        elseif ($s.View -eq 'Registry' -and $s.RegistryError) { "Registry check failed. $($s.RegistryError)" }
        elseif ($s.View -eq 'Registry') { 'Reading NPS registry settings...' }
        elseif ($s.View -eq 'Locked' -and $s.LiveError) { 'Could not check current locks. See the status below.' }
        elseif ($s.View -eq 'Locked' -and !$s.LastLive) { 'Checking Active Directory for locked accounts...' }
        elseif ($s.View -eq 'Records' -and ($s.ScanError -or ($s.LastScan -and !$hasDC))) { 'AD lockout history unavailable. Check Servers for coverage.' }
        elseif ($s.View -eq 'Records' -and !$s.LastScan) { 'Reading lockout events from domain controllers...' }
        elseif ($s.View -eq 'Records' -and $issues) { 'No visible lockout events. Check Servers for incomplete coverage.' }
        elseif ($s.View -eq 'Records') { "No AD lockout events in scope in the last $($s.Options.Hours) hr." }
        elseif ($s.View -eq 'Locked' -and $s.Partial) { 'No visible locks on responding controllers. Coverage is incomplete.' }
        elseif ($s.View -eq 'Locked' -and $s.Excluded) { "All $($s.Excluded) locked users are on the ignored list in Settings." }
        elseif ($s.View -eq 'Locked' -and $s.Records.Count) { "No current locks reported by $($s.Coverage) DCs. Last lockouts shows $($s.Records.Count) accounts in the last $($s.Options.Hours) hr." }
        elseif ($s.View -eq 'Locked') { "No locked users reported by $($s.Coverage) DCs." }
        elseif ($s.ScanError -or $issues) { 'Coverage is incomplete. Check Servers and the status below.' }
        elseif (!$s.LastScan) { 'Waiting for the first scan...' }
        elseif ($s.View -eq 'NPS') { "No visible NPS denials in the last $($s.Options.Hours) hr." }
        else { "No visible lockouts in the last $($s.Options.Hours) hr." }
    $u.Hide.Visible=$isEvents; $u.Unlock.Visible=$u.Temp.Visible=($isEvents -or $s.View -eq 'Locked')
    $u.Cancel.Visible=$s.View -eq 'Temporary'
    $u.Restore.Visible=$isEvents -and $s.Hidden.Count -gt 0
    if ($s.View -in 'Records','NPS','Registry') { $u.Scope.SetBounds(330,16,744,36) }
    elseif ($isEvents) { $u.Scope.SetBounds(532,16,130,36) }
    else { $u.Scope.SetBounds(330,16,310,36) }
    $u.Scope.Text = switch ($s.View) {
        'NPS' { "$($grid.Rows.Count) access denials in $($s.Options.Hours) hr (6273). Denials alone do not establish a lockout." }
        'Registry' { 'Read-only under your Windows account. An entry can track attempts below the lockout threshold.' }
        'Records' {
            if ($s.ScanError -or ($s.LastScan -and !$hasDC)) { 'AD event history is unavailable. Any rows shown are from an earlier scan.' }
            elseif (!$s.LastScan) { 'Waiting for the first AD event scan.' }
            else { "$($s.Options.Hours) hr  /  $($s.Records.Count) accounts  /  $($s.Events.Count) AD lockout events. One row per account, newest first." }
        }
        'Locked' { 'Current AD locks' }
        'Servers' { 'Directory checks and event log reads' }
        'Audit' { 'Last 300 entries' }
        'Temporary' { '1 min checks' }
        default { "$($s.Options.Hours) hr  /  $($grid.Rows.Count) events" }
    }
    Update-Footer
}

function Update-Footer {
    $s=$script:state; $u=$script:ui; $c=$script:colors
    $u.SignIn.Enabled = !$s.Jobs.Count -and !$s.Active.Count
    $u.SignIn.Text = if ($s.Credential) { 'Switch user' } else { 'Sign in' }
    $u.Identity.Text = if (!$s.Credential) { 'Not signed in' }
        elseif ($s.Options.OUs.Count) { "$($s.Options.OUs.Count) OUs   /   $($s.Credential.UserName)" }
        else { $s.Credential.UserName }
    $u.Settings.Enabled = !$s.Jobs.SignIn
    $checking=if ($s.View -eq 'Locked') { $s.Jobs.Live } elseif ($s.View -eq 'Registry') { $s.Jobs.Registry } else { $s.Jobs.Scan }
    $u.Refresh.Enabled = $s.Credential -and !$checking -and !$s.Jobs.SignIn
    $u.Refresh.Text = if ($checking) { 'Scanning...' } else { 'Refresh' }
    $last=if ($s.View -eq 'Locked') { $s.LastLive } elseif ($s.View -eq 'Registry') { $s.LastRegistry } else { $s.LastScan }
    $u.Checked.Text = if ($last) { "Last scan   $($last.ToString('HH:mm:ss'))" } else { 'No scan yet' }
    $selected=$u.Grid.SelectedRows.Count
    $u.Selection.Text="$selected selected"
    $u.Hide.Enabled=$u.Details.Enabled=$u.Cancel.Enabled=($selected -gt 0)
    $canUnlock=$s.View -in 'Locked','AD' -and $selected -and $s.Credential -and !$s.Jobs.Action -and !$s.Jobs.SignIn
    if ($canUnlock) {
        foreach ($row in $u.Grid.SelectedRows) {
            if ($row.Tag.State -eq 'Checking') { $canUnlock=$false; break }
        }
    }
    $u.Unlock.Enabled=$u.Temp.Enabled=$canUnlock
    $warnings=@()
    if ($s.NotificationError) { $warnings += $s.NotificationError }
    if ($s.LiveError) { $warnings += $s.LiveError }
    if ($s.Jobs.Live -and ((Get-Date)-$s.Jobs.Live.Start).TotalSeconds -gt 30) { $warnings += 'Directory query delayed. Previous results may be stale.' }
    if ($s.ActionError) { $warnings += $s.ActionError }
    if ($s.ScanError) { $warnings += $s.ScanError }
    if ($s.Issues) { $warnings += "Incomplete coverage. Check Servers ($($s.Issues))." }
    if ($s.Jobs.Scan -and ((Get-Date)-$s.Jobs.Scan.Start).TotalSeconds -gt 60) { $warnings += 'Scan delayed. Previous results may be stale.' }
    $u.Status.ForeColor = if ($warnings.Count) { $c.Red } else { $c.Slate }
    $u.Status.Text = if ($warnings.Count) { $warnings -join '   /   ' }
        elseif ($s.Jobs.SignIn) { 'Verifying domain account...' }
        elseif ($s.Jobs.Action) { 'Checking account status and processing unlocks...' }
        elseif ($s.UnlockNotice -and (Get-Date) -lt $s.NoticeUntil) { $s.UnlockNotice }
        elseif ($s.UnlockChecks.Count) { 'Verifying unlock status with domain controllers...' }
        elseif ($s.Jobs.Live) { 'Checking current locks in Active Directory...' }
        elseif ($s.Jobs.Scan) { 'Reading domain controller and NPS logs...' }
        elseif ($s.Message) { $s.Message }
        elseif ($s.Credential -and $s.NextScan -ne [datetime]::MaxValue) {
            $remaining=[math]::Max(0,[int][math]::Ceiling(($s.NextScan-(Get-Date)).TotalSeconds))
            "Monitoring   /   Next scan in $remaining s"
        }
        else { 'Monitoring   /   Refreshes every minute' }
    if ($u.Tip.GetToolTip($u.Status) -ne $u.Status.Text) { $u.Tip.SetToolTip($u.Status,$u.Status.Text) }
}

function Start-SelectedAction($Mode) {
    $s=$script:state; $u=$script:ui
    if ($s.View -notin 'Locked','AD') { return }
    if ($s.Jobs.Action -or $s.Jobs.SignIn -or !$s.Credential) { return }
    $targets=@{}
    foreach ($r in $u.Grid.SelectedRows) {
        $item=$r.Tag
        if ($item.State -eq 'Checking') {
            [void][Windows.Forms.MessageBox]::Show('Wait for the current unlock check to finish.','Unlock')
            return
        }
        if ($item.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') {
            [void][Windows.Forms.MessageBox]::Show('Selection includes an unverified account SID. Choose verified accounts only.','Unlock')
            return
        }
        $targets[$item.Sid]=$item
    }
    if (!$targets.Count) { return }
    if ($Mode -eq 'Temporary' -and @($targets.Keys | Where-Object { $s.Active.ContainsKey($_) }).Count) {
        [void][Windows.Forms.MessageBox]::Show('A selected account already has a timer. Cancel it in Temporary before starting a new one.','Temporary unlock')
        return
    }
    $names = ($targets.Values.Account | Sort-Object) -join ', '
    $question = if ($Mode -eq 'Temporary') {
        "Unlock now and automatically unlock again for 30 minutes? This can mask ongoing bad-password attempts. Only use during supervised troubleshooting. Cancel from Temporary."
    } else { 'Unlock the selected accounts if currently locked?' }
    $question += [Environment]::NewLine + "Unlocks are checked and sent only to $($s.Pdc)." + [Environment]::NewLine + $names
    $s.Busy=$true
    try {
        if ([Windows.Forms.MessageBox]::Show($u.Form,$question,'Confirm unlock','YesNo','Warning','Button2') -ne 'Yes') { return }
        $req=New-Request $Mode
        $req.Items=@($targets.Values)
        Start-Work 'Action' $req
        Update-Footer
    } finally { $s.Busy=$false }
}

$script:ranges=@{
    Interval=@(15,300); Hours=@(1,48); RepeatMinutes=@(5,60)
    Threshold=@(2,20); Correlation=@(1,60); Cooldown=@(1,60)
}
$script:startViews=[ordered]@{ Locked='AD locks'; Records='Last lockouts'; AD='AD events'; NPS='NPS denials'; Registry='NPS registry'; Servers='Servers' }
$script:closeModes=[ordered]@{ Ask='Ask each time'; Tray='Stay in tray'; Exit='Close completely' }

function Set-Configuration($Config) {
    $s=$script:state
    if ($Config.TourSeen -is [bool]) { $s.TourSeen=$Config.TourSeen }
    $s.Servers=@($Config.NpsServers | Where-Object { $_ })
    $s.Ignored=@($Config.IgnoredUsers | Where-Object { $_ })
    $s.Options.OUs=@($Config.OUs | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($name in $script:ranges.Keys) {
        $v=$Config.$name
        $range=$script:ranges[$name]
        if ($null -ne $v -and [int]$v -ge $range[0] -and [int]$v -le $range[1]) {
            if ($name -eq 'RepeatMinutes') { $s.Window=[int]$v }
            else { $s.Options[$name]=[int]$v }
        }
    }
    foreach ($name in @($s.Options.Keys)) {
        if ($s.Options[$name] -is [bool] -and $Config.$name -is [bool]) { $s.Options[$name]=$Config.$name }
    }
    if ($Config.StartView -and $script:startViews.Contains([string]$Config.StartView)) { $s.Options.StartView=$Config.StartView }
    if ($Config.StartView -eq 'All') { $s.Options.StartView='AD' }
    if ($Config.CloseMode -and $script:closeModes.Contains([string]$Config.CloseMode)) { $s.Options.CloseMode=$Config.CloseMode }
}

function New-PreferenceCheck($Panel,$Key,$Label,$Y,$Checked) {
    $control=[Windows.Forms.CheckBox]::new()
    $control.SetBounds(22,$Y,624,28)
    $control.Text=$Label
    $control.Checked=$Checked
    $control.ForeColor=$script:colors.Ink
    $Panel.Controls.Add($control)
    $script:ui.Prefs[$Key]=$control
}

function New-PreferenceNumber($Panel,$Key,$Label,$Y,$Value) {
    $p=$script:ui.Prefs
    [void](New-Text $Panel $Label 22 $Y 466 30)
    $control=[Windows.Forms.NumericUpDown]::new()
    $control.SetBounds(508,$Y,124,28)
    $control.Minimum=$script:ranges[$Key][0]
    $control.Maximum=$script:ranges[$Key][1]
    $control.Value=$Value
    $control.AccessibleName=$Label
    $Panel.Controls.Add($control)
    $p[$Key]=$control
}

function Start-UnitLookup {
    $p=$script:ui.Prefs; $s=$script:state
    if (!$s.Credential -or $s.Jobs.Units) { Update-UnitList; return }
    $s.UnitError=''
    Start-Work 'Units' (New-Request 'Units')
    Update-UnitList
}

function Update-UnitSummary {
    $p=$script:ui.Prefs
    $p.Count.Text=if ($p.All.Checked) { 'Entire domain' } else { "$($p.Chosen.Count) selected" }
    $p.Children.Enabled=!$p.All.Checked
}

function Update-UnitList {
    $p=$script:ui.Prefs; $s=$script:state
    if (!$p) { return }
    $p.Loading=$true
    $list=$p.List
    $list.BeginUpdate()
    try {
        $list.Items.Clear()
        $filter=$p.Filter.Text.Trim()
        $known=@{}
        foreach ($ou in $s.Units) {
            $known[$ou.DN]=$true
            if ($filter -and $ou.Path.IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            $row=[Windows.Forms.ListViewItem]::new($ou.Path)
            $row.Tag=$ou.DN; $row.ToolTipText=$ou.DN
            $row.Checked=$p.Chosen.ContainsKey($ou.DN)
            [void]$list.Items.Add($row)
        }
        foreach ($dn in @($p.Chosen.Keys)) {
            if ($known[$dn] -or ($filter -and $dn.IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -lt 0)) { continue }
            $row=[Windows.Forms.ListViewItem]::new("Saved OU  /  $dn")
            $row.Tag=$dn; $row.ToolTipText=$dn; $row.Checked=$true; $row.ForeColor=$script:colors.Gold
            [void]$list.Items.Add($row)
        }
        $p.Fetch.Enabled=$s.Credential -and !$s.Jobs.Units
        $p.UnitStatus.Text=if ($s.Jobs.Units) { 'Loading organizational units...' }
            elseif ($s.UnitError) { "OU search failed. $($s.UnitError)" }
            elseif (!$s.Credential) { 'Sign in to load organizational units.' }
            else { "$($list.Items.Count) shown  /  $($s.Units.Count) available" }
        Update-UnitSummary
    } finally { $list.EndUpdate(); $p.Loading=$false }
}

function Get-PreferenceValues {
    $p=$script:ui.Prefs
    $cfg=@{}
    $cfg.NpsServers=@($p.Servers.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $cfg.IgnoredUsers=@($p.Ignored.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    if (@($cfg.NpsServers | Where-Object { [Uri]::CheckHostName($_) -ne 'Dns' }).Count) {
        $p.Tabs.SelectedIndex=3
        throw 'Enter a DNS host name for each NPS server.'
    }
    $cfg.OUs=@()
    if (!$p.All.Checked) {
        $cfg.OUs=@($p.Chosen.Keys | Sort-Object)
        if (!$cfg.OUs.Count) {
            $p.Tabs.SelectedIndex=1
            throw 'Select at least one organizational unit or check Entire domain.'
        }
    }
    foreach ($name in $script:ranges.Keys) { $cfg[$name]=[int]$p[$name].Value }
    foreach ($name in $script:state.Options.Keys) {
        if ($script:state.Options[$name] -is [bool]) { $cfg[$name]=$p[$name].Checked }
    }
    $cfg.StartView=@($script:startViews.Keys)[$p.StartView.SelectedIndex]
    $cfg.CloseMode=@($script:closeModes.Keys)[$p.CloseMode.SelectedIndex]
    $cfg.TourSeen=$script:state.TourSeen
    return $cfg
}

function Get-StartupLinkPath {
    if (!$script:startupFolder) { throw 'Windows could not locate your Startup folder.' }
    Join-Path $script:startupFolder 'Lockout Sentinel.lnk'
}

function Get-StartupMode {
    $path=Get-StartupLinkPath
    if (![IO.File]::Exists($path)) { return 'Off' }
    $shell=New-Object -ComObject WScript.Shell -ErrorAction Stop
    $link=$null
    try {
        $link=$shell.CreateShortcut($path)
        if ($link.Description -ne $script:linkDescription -or $link.Arguments -notmatch '(?:^| )-LaunchMode (Taskbar|Tray)$') {
            throw 'A different shortcut named Lockout Sentinel already exists in your Startup folder.'
        }
        return $Matches[1]
    } finally {
        if ($link) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link) }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

function Set-StartupMode([ValidateSet('Off','Taskbar','Tray')][string]$Mode) {
    $path=Get-StartupLinkPath
    $previous=Get-StartupMode
    if ($Mode -eq 'Off') {
        if ($previous -ne 'Off') { [IO.File]::Delete($path) }
        return
    }
    $exe=[Diagnostics.Process]::GetCurrentProcess().MainModule
    if ($exe.FileVersionInfo.ProductName -eq 'Lockout Sentinel') {
        $target=$exe.FileName
        $folder=[IO.Path]::GetDirectoryName($target)
        $arguments="-LaunchMode $Mode"
        $icon=$target
    } else {
        if (![IO.File]::Exists($script:sourceFile)) { throw 'Open the saved script or executable before enabling startup.' }
        $target=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $folder=[IO.Path]::GetDirectoryName($script:sourceFile)
        $arguments='-NoProfile -STA -WindowStyle Hidden -File "' + $script:sourceFile + '" -LaunchMode ' + $Mode
        $icon=Join-Path $folder 'LockoutSentinel.ico'
    }
    [void][IO.Directory]::CreateDirectory($script:startupFolder)
    $shell=New-Object -ComObject WScript.Shell -ErrorAction Stop
    $link=$null
    try {
        $link=$shell.CreateShortcut($path)
        $link.TargetPath=$target
        $link.WorkingDirectory=$folder
        $link.Arguments=$arguments
        $link.Description=$script:linkDescription
        $link.IconLocation="$icon,0"
        $link.Save()
    } finally {
        if ($link) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link) }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
    if ((Get-StartupMode) -ne $Mode) { throw 'Windows could not save the Startup shortcut.' }
}

function Save-Preferences {
    $p=$script:ui.Prefs; $s=$script:state
    try {
        $cfg=Get-PreferenceValues
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($s.Settings))
        $mode=@($script:startupModes.Keys)[$p.Startup.SelectedIndex]
        $changed=$p.Startup.Enabled -and $mode -ne $p.InitialStartup
        if ($changed) { Set-StartupMode $mode }
        try { $cfg | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $s.Settings -Encoding UTF8 -ErrorAction Stop }
        catch {
            if ($changed) { Set-StartupMode $p.InitialStartup }
            throw
        }
        if ($cfg.AutoUpdates -and !$s.Options.AutoUpdates) { $s.NextUpdate=Get-Date }
        Set-Configuration $cfg
        $s.Revision++
        Reset-AlertHistory
        $s.Cache=@{}; $s.Events=@(); $s.Locked=@(); $s.Records=@(); $s.Hidden=@{}
        $s.Denials=@(); $s.RegistryRows=@(); $s.LastRegistry=$null; $s.RegistryError=''
        $s.LastLive=$null; $s.LastScan=$null; $s.Excluded=0; $s.Health=@(); $s.DirectoryHealth=@()
        $s.Message=if ($s.Credential) { '' } else { 'Sign in to begin monitoring.' }
        $p.Form.DialogResult='OK'
    } catch { $p.Error.Text=$_.Exception.Message }
}

function New-SettingsDialog {
    $s=$script:state; $c=$script:colors; $o=$s.Options
    $p=@{ Chosen=@{}; Loading=$false }
    $script:ui.Prefs=$p
    foreach ($dn in $o.OUs) { $p.Chosen[$dn]=$true }
    $dialog=[Windows.Forms.Form]::new()
    $p.Form=$dialog
    $dialog.Text='Lockout Sentinel   /   Settings'
    $dialog.ClientSize=[Drawing.Size]::new(736,606)
    $dialog.StartPosition='CenterParent'; $dialog.FormBorderStyle='FixedDialog'
    $dialog.MaximizeBox=$false; $dialog.MinimizeBox=$false; $dialog.ShowInTaskbar=$false
    $dialog.BackColor=$c.Paper; $dialog.Font=$script:ui.Form.Font
    $dialog.Icon=$script:ui.Form.Icon
    $head=New-Box $dialog 0 0 736 68 $c.Navy
    [void](New-Text $head 'Settings' 22 11 220 44 18 White Bold)
    $domain=if ($s.Domain) { $s.Domain } else { 'Lockout Sentinel' }
    (New-Text $head $domain 300 16 410 36 10 $c.Mint Bold).TextAlign='MiddleRight'
    $tabs=[Windows.Forms.TabControl]::new()
    $tabs.SetBounds(20,84,696,442)
    $tabs.Padding=[Drawing.Point]::new(17,8)
    $p.Tabs=$tabs
    $dialog.Controls.Add($tabs)
    foreach ($title in @('Monitoring','Organizational units','Notifications','Servers and users')) {
        $tab=[Windows.Forms.TabPage]::new($title)
        $tab.BackColor='White'
        $tabs.TabPages.Add($tab)
    }
    $monitor=$tabs.TabPages[0]
    [void](New-Text $monitor 'Dashboard and polling' 20 10 620 34 13 $c.Ink Bold)
    New-PreferenceNumber $monitor Interval 'Refresh interval in seconds (15 to 300)' 48 $o.Interval
    New-PreferenceNumber $monitor Hours 'Event history in hours (1 to 48)' 86 $o.Hours
    New-PreferenceNumber $monitor Threshold 'Events that flag a repeat account (2 to 20)' 124 $o.Threshold
    New-PreferenceNumber $monitor RepeatMinutes 'Repeat window in minutes (5 to 60)' 162 $s.Window
    New-PreferenceNumber $monitor Correlation 'NPS matching window in minutes (1 to 60)' 200 $o.Correlation
    [void](New-Text $monitor 'View on startup' 22 238 240 30)
    $view=[Windows.Forms.ComboBox]::new()
    $view.DropDownStyle='DropDownList'; $view.SetBounds(405,238,227,30)
    foreach ($name in $script:startViews.Values) { [void]$view.Items.Add($name) }
    $view.SelectedItem=$script:startViews[$o.StartView]
    $monitor.Controls.Add($view); $p.StartView=$view
    [void](New-Text $monitor 'At Windows sign-in' 22 276 340 30)
    $startup=[Windows.Forms.ComboBox]::new()
    $startup.AccessibleName='At Windows sign-in'
    $startup.DropDownStyle='DropDownList'; $startup.SetBounds(405,276,227,30)
    foreach ($label in $script:startupModes.Values) { [void]$startup.Items.Add($label) }
    try { $p.InitialStartup=Get-StartupMode }
    catch { $startup.Enabled=$false; $p.StartupError=$_.Exception.Message }
    if ($startup.Enabled) { $startup.SelectedItem=$script:startupModes[$p.InitialStartup] }
    $monitor.Controls.Add($startup); $p.Startup=$startup
    New-PreferenceCheck $monitor MinimizeToTray 'When I minimize the dashboard, show only the tray icon' 315 $o.MinimizeToTray
    New-PreferenceCheck $monitor AutoUpdates 'Check for updates on startup and every six hours' 349 $o.AutoUpdates
    $monitor.AutoScroll=$true
    [void](New-Text $monitor 'When I close the dashboard' 22 382 340 30)
    $p.CloseMode=[Windows.Forms.ComboBox]::new()
    $p.CloseMode.AccessibleName='When I close the dashboard'
    $p.CloseMode.DropDownStyle='DropDownList'; $p.CloseMode.SetBounds(405,382,227,30)
    foreach ($label in $script:closeModes.Values) { [void]$p.CloseMode.Items.Add($label) }
    $p.CloseMode.SelectedItem=$script:closeModes[$o.CloseMode]
    $monitor.Controls.Add($p.CloseMode)
    $startup.Add_SelectedIndexChanged({
        $pref=$script:ui.Prefs
        if ($pref.Startup.SelectedIndex -gt 0) { $pref.MinimizeToTray.Checked=($pref.Startup.SelectedIndex -eq 2) }
    })

    $units=$tabs.TabPages[1]
    New-PreferenceCheck $units All 'Entire domain, including built-in containers' 9 (!$o.OUs.Count)
    $p.All.Width=416
    $p.Count=New-Text $units '' 450 8 212 30 10 $c.Teal Bold
    $p.Count.TextAlign='MiddleRight'
    New-PreferenceCheck $units Children 'Include child OUs of each selected OU' 38 $o.Children
    [void](New-Text $units 'Find' 19 77 48 28 9 $c.Slate Bold)
    $p.Filter=[Windows.Forms.TextBox]::new()
    $p.Filter.SetBounds(64,77,342,28); $p.Filter.AccessibleName='Search organizational units'
    $units.Controls.Add($p.Filter)
    $p.Fetch=New-ControlButton $units 'Reload' 416 72 94 { Start-UnitLookup }
    [void](New-ControlButton $units 'Clear selection' 520 72 144 {
        $pref=$script:ui.Prefs
        $pref.Chosen.Clear(); $pref.All.Checked=$true; Update-UnitList
    })
    $list=[Windows.Forms.ListView]::new()
    $p.List=$list; $list.View='Details'; $list.HeaderStyle='None'
    $list.CheckBoxes=$true; $list.FullRowSelect=$true; $list.ShowItemToolTips=$true
    $list.SetBounds(22,116,642,213)
    [void]$list.Columns.Add('Organizational unit',615)
    $units.Controls.Add($list)
    $p.UnitStatus=New-Text $units '' 20 332 646 24 9 $c.Slate
    [void](New-Text $units 'Check an OU to limit monitoring and alerts. Search keeps earlier selections.' 20 358 650 28 9 $c.Slate)
    $p.All.Add_CheckedChanged({
        $pref=$script:ui.Prefs
        if ($pref.All.Checked) { $pref.Chosen.Clear(); Update-UnitList }
        else { Update-UnitSummary }
    })
    $p.Filter.Add_TextChanged({ Update-UnitList })
    $list.Add_ItemChecked({
        param($sender,$evt)
        $pref=$script:ui.Prefs
        if (!$pref -or $pref.Loading -or !$evt.Item.Tag) { return }
        if ($evt.Item.Checked) {
            $pref.Chosen[$evt.Item.Tag]=$true
            $pref.All.Checked=$false
        } else { $pref.Chosen.Remove($evt.Item.Tag) }
        Update-UnitSummary
    })
    Update-UnitList

    $alerts=$tabs.TabPages[2]
    New-PreferenceCheck $alerts Notify 'Enable Windows notifications' 14 $o.Notify
    $p.Notify.Font=$script:ui.Bold
    New-PreferenceCheck $alerts LiveAlerts 'Newly locked accounts reported by Active Directory' 55 $o.LiveAlerts
    New-PreferenceCheck $alerts EventAlerts 'New lockout events, including short-lived lockouts' 90 $o.EventAlerts
    New-PreferenceCheck $alerts HealthAlerts 'Failed or limited monitoring checks and recovery' 125 $o.HealthAlerts
    New-PreferenceCheck $alerts Sound 'Allow Windows notification sounds' 160 $o.Sound
    New-PreferenceCheck $alerts Names 'Include account names in Windows notifications' 195 $o.Names
    New-PreferenceNumber $alerts Cooldown 'Suppress duplicate alerts per user for minutes (1 to 60)' 238 $o.Cooldown
    [void](New-Text $alerts 'Lockout alerts start after the first scan. Windows Do not disturb settings apply.' 22 274 643 34 9 $c.Slate)
    [void](New-ControlButton $alerts 'Test notification' 22 321 162 {
        $pref=$script:ui.Prefs
        $sent=Send-WindowsAlert 'Lockout Sentinel' 'Test notification. Monitoring settings are unchanged.' $pref.Sound.Checked
        $pref.TestResult.Text=if ($sent) { 'Submitted to Windows. Check Notification Center.' } else { $script:state.NotificationError }
    } $c.Teal White $c.Teal)
    $p.TestResult=New-Text $alerts '' 198 311 460 62 9 $c.Slate

    $lists=$tabs.TabPages[3]
    foreach ($spec in @(@('Servers','NPS server DNS names',16),@('Ignored','Ignored users (sAMAccountName)',186))) {
        $y=$spec[2]
        [void](New-Text $lists $spec[1] 22 $y 500 28 10 $c.Ink Bold)
        (New-Text $lists 'One per line' 510 $y 153 28 9 $c.Slate).TextAlign='MiddleRight'
        $box=[Windows.Forms.TextBox]::new()
        $box.Multiline=$true; $box.ScrollBars='Vertical'; $box.WordWrap=$false
        $box.SetBounds(22,($y+32),642,122)
        $box.Lines=[string[]]$s[$spec[0]]
        $lists.Controls.Add($box); $p[$spec[0]]=$box
    }
    [void](New-Text $lists 'Use Temporary to cancel active timers. Ignoring an account does not cancel its timer.' 22 348 644 38 9 $c.Slate)
    $p.Error=New-Text $dialog '' 20 532 436 58 9 $c.Red
    if ($p.StartupError) { $p.Error.Text=$p.StartupError }
    $cancel=New-ControlButton $dialog 'Cancel' 465 546 108 {}
    $cancel.DialogResult='Cancel'; $dialog.CancelButton=$cancel
    [void](New-ControlButton $dialog 'Save settings' 584 546 132 { Save-Preferences } $c.Teal White $c.Teal)
    $tabs.Add_SelectedIndexChanged({
        if ($script:ui.Prefs.Tabs.SelectedIndex -eq 1 -and !$script:state.Units.Count) { Start-UnitLookup }
    })
    return $dialog
}

function Show-Settings {
    $s=$script:state
    try {
        $dialog=New-SettingsDialog
        if ($dialog.ShowDialog($script:ui.Form) -eq 'OK') {
            Update-View
            Start-Scan
        }
    } catch { $s.ActionError="Settings failed. $($_.Exception.Message)" }
    finally {
        $script:ui.Prefs=$null
        if ($dialog) { $dialog.Dispose() }
    }
}


function Switch-View($View) {
    if ($View -eq 'All') { $View='AD' }
    $script:state.View=$View
    if ($View -eq 'Registry') { Start-RegistryCheck }
    if ($View -eq 'Audit') { Read-Audit }
    $script:ui.Search.Clear()
    Update-View
}

function Update-TourStep {
    $u=$script:ui; $tour=$u.Tour
    if (!$tour -or $u.Form.WindowState -eq 'Minimized') { return }
    $step=$tour.Steps[$tour.Index]
    $target=$step.Target
    $point=$u.Form.PointToClient($target.PointToScreen([Drawing.Point]::Empty))
    $tour.Marker.SetBounds($point.X,($point.Y+$target.Height),$target.Width,4)
    $tour.Marker.BringToFront()
    $card=$tour.Card
    $x=[Math]::Max(8,[Math]::Min($point.X,$u.Form.ClientSize.Width-$card.Width-8))
    $y=$point.Y+$target.Height+10
    if ($y+$card.Height -gt $u.Form.ClientSize.Height-8) { $y=$point.Y-$card.Height-8 }
    $card.Location=[Drawing.Point]::new($x,[Math]::Max(8,$y))
    $tour.Progress.Text="Dashboard tour   /   $($tour.Index+1) of $($tour.Steps.Count)"
    $tour.Title.Text=$step.Title
    $tour.Body.Text=$step.Body
    $tour.Back.Enabled=$tour.Index -gt 0
    $tour.Next.Text=if ($tour.Index -eq $tour.Steps.Count-1) { 'Finish' } else { 'Next' }
    $card.BringToFront()
}

function Close-DashboardTour {
    $u=$script:ui
    $tour=$u.Tour
    $u.Tour=$null
    $tour.Card.Dispose(); $tour.Marker.Dispose()
    [void]$u.TourButton.Focus()
    if (!$script:state.TourSeen) {
        $script:state.TourSeen=$true
        try { Save-SettingValue TourSeen $true } catch { $script:state.ActionError="Could not save tour preference. $($_.Exception.Message)" }
    }
}

function Show-DashboardTour {
    $u=$script:ui; $c=$script:colors
    $u.TourPending=$false
    if ($u.Tour) { [void]$u.Tour.Next.Focus(); return }
    $steps=@(
        @{Target=$u.SignIn; Title='Connect your domain account'; Body='Use Sign in to start monitoring Active Directory. Once connected, this button becomes Switch user.'}
        @{Target=$u.Nav.Locked; Title='See who is locked out'; Body='AD locks lists accounts currently reported locked. Double-click a row for details. Last lockouts shows recent incidents, including accounts already unlocked.'}
        @{Target=$u.Search; Title='Trace a lockout'; Body='Search filters the current view. To investigate an account, open AD events or NPS denials and enter the account name here.'}
        @{Target=$u.Nav.Temporary; Title='Follow a temporary unlock'; Body='If you start a 30-minute unlock, Temporary shows its remaining time and lets you cancel future checks. Audit records account actions.'}
        @{Target=$u.Nav.Servers; Title='Check monitoring coverage'; Body='Open Servers to see which hosts responded. Double-click a failed check to read its message before interpreting an empty lockout list.'}
        @{Target=$u.Settings; Title='Choose what to monitor'; Body='In Settings, choose organizational units, add NPS servers, and configure notifications. Monitoring also controls what happens when you close the dashboard.'}
        @{Target=$u.Updates; Title='Review updates'; Body='Open Updates for release notes and the update button. To revisit these steps later, select Take a tour at the bottom of the dashboard.'}
    )
    $marker=New-Box $u.Form 0 0 1 4 $c.Teal
    $card=New-Box $u.Form 0 0 418 204 White
    $card.BorderStyle='FixedSingle'
    $u.Tour=$tour=@{Index=0; Steps=$steps; Card=$card; Marker=$marker}
    $tour.Progress=New-Text $card '' 16 9 385 23 9 $c.Teal Bold
    $tour.Title=New-Text $card '' 16 34 385 34 14 $c.Ink Bold
    $tour.Body=New-Text $card '' 16 70 384 76 10 $c.Ink
    [void](New-ControlButton $card 'Skip tour' 14 152 100 { Close-DashboardTour })
    $tour.Back=New-ControlButton $card 'Back' 212 152 83 { $script:ui.Tour.Index--; Update-TourStep }
    $tour.Next=New-ControlButton $card 'Next' 304 152 97 {
        $t=$script:ui.Tour
        if ($t.Index -eq $t.Steps.Count-1) { Close-DashboardTour }
        else { $t.Index++; Update-TourStep }
    } $c.Teal White $c.Teal
    Update-TourStep
    [void]$tour.Next.Focus()
}

function New-Dashboard {
    $u=$script:ui; $c=$script:colors
    $form=[Windows.Forms.Form]::new()
    $u.Form=$form
    $u.Tip=[Windows.Forms.ToolTip]::new()
    $form.Icon=if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'LockoutSentinel.ico'))) {
        [Drawing.Icon]::new((Join-Path $PSScriptRoot 'LockoutSentinel.ico'),32,32)
    } else { [Drawing.Icon]::ExtractAssociatedIcon([Windows.Forms.Application]::ExecutablePath) }
    $form.Text='Lockout Sentinel'
    $form.StartPosition='CenterScreen'
    $form.Font=[Drawing.Font]::new('Segoe UI',10)
    $u.Bold=[Drawing.Font]::new('Segoe UI',10,[Drawing.FontStyle]::Bold)
    $form.ClientSize=[Drawing.Size]::new(1152,712)
    $form.MinimumSize=[Drawing.Size]::new(1060,640)
    $form.BackColor=$c.Paper
    $head=New-Box $form 0 0 1152 82 $c.Navy
    $u.Header=$head
    $head.Anchor='Top,Left,Right'
    $mark=New-Box $head 23 16 48 50 $c.Navy
    $mark.Add_Paint({
        param($sender,$e)
        $g=$e.Graphics; $g.SmoothingMode='AntiAlias'
        $brush=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#54E3C4'))
        $pen=[Drawing.Pen]::new($sender.BackColor,3)
        $g.FillPolygon($brush,[Drawing.Point[]]@('24,3','43,10','42,26','36,37','24,46','12,37','6,26','5,10'))
        $g.DrawArc($pen,18,14,12,14,180,180)
        $g.FillRectangle($pen.Brush,14,21,20,12)
        $g.FillEllipse($brush,22,24,4,6)
        $pen.Dispose(); $brush.Dispose()
    })
    [void](New-Text $head 'Lockout Sentinel' 84 10 248 37 19 White Bold)
    [void](New-Text $head "ACTIVE DIRECTORY   /   v$script:appVersion" 86 45 246 24 8.5 $c.Mint Bold)
    $u.Updates=New-ControlButton $head 'Updates' 345 23 132 { Show-Updates } $c.Navy White '#4D6579'
    $u.Tip.SetToolTip($u.Updates,"Lockout Sentinel $script:appVersion  /  Check GitHub releases")
    $u.Identity=New-Text $head '' 586 22 166 38 10 '#CEE0EF'
    $u.Identity.TextAlign='MiddleRight'
    $u.SignIn=New-ControlButton $head 'Sign in' 774 23 112 { Show-CredentialDialog } $c.Navy White '#4D6579'
    $u.Settings=New-ControlButton $head 'Settings' 896 23 104 { Show-Settings } $c.Navy White '#4D6579'
    $u.Refresh=New-ControlButton $head 'Refresh' 1010 23 118 { Start-Scan } $c.Teal White '#39BCAA'
    foreach ($btn in @($u.Updates,$u.SignIn,$u.Settings,$u.Refresh)) {
        $btn.FlatAppearance.MouseOverBackColor='#166B71'
        $btn.FlatAppearance.MouseDownBackColor='#0C5558'
    }
    foreach ($ctrl in @($u.Identity,$u.SignIn,$u.Settings,$u.Refresh)) { $ctrl.Anchor='Top,Right' }

    $cards=[Windows.Forms.TableLayoutPanel]::new()
    $cards.SetBounds(18,96,1116,110)
    $cards.Anchor='Top,Left,Right'; $cards.ColumnCount=4; $cards.RowCount=1
    $form.Controls.Add($cards)
    $u.Metrics=@(); $u.Captions=@()
    $titles=@('Current AD locks','Repeat accounts','Temporary unlocks','Servers online')
    $notes=@('AD users  /  all lockout times','','Active for up to 30 min','')
    $accents=@($c.Red,$c.Gold,$c.Blue,$c.Teal)
    for ($i=0;$i -lt 4;$i++) {
        [void]$cards.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent',25))
        $card=New-Box $cards 0 0 260 100
        $card.Margin=[Windows.Forms.Padding]::new(6,3,6,3)
        $card.Dock='Fill'
        [void](New-Box $card 0 0 4 104 $accents[$i])
        [void](New-Text $card $titles[$i] 18 8 220 24 10 $c.Ink Bold)
        $u.Metrics+=New-Text $card '--' 16 29 210 43 23 $accents[$i] Bold
        $u.Captions+=New-Text $card $notes[$i] 18 72 224 24 9 $c.Slate
    }
    $main=New-Box $form 24 220 1104 444
    $main.Anchor='Top,Bottom,Left,Right'
    $u.Nav=@{}
    $x=16
    foreach ($entry in @(@('Locked','AD locks',78),@('Records','Last lockouts',144),@('AD','AD events',88),@('NPS','NPS denials',98),@('Registry','NPS registry',105),@('Temporary','Temporary',120),@('Servers','Servers',94),@('Audit','Audit',58))) {
        $btn=New-ControlButton $main $entry[1] $x 14 $entry[2] { param($sender,$eventArgs) Switch-View $sender.Tag }
        $btn.Tag=$entry[0]; $btn.FlatAppearance.BorderSize=0
        $u.Nav[$entry[0]]=$btn
        $x+=$entry[2]+2
    }
    $label=New-Text $main 'Search' 837 14 60 36 9 $c.Slate Bold
    $label.Anchor='Top,Right'
    $u.Search=[Windows.Forms.TextBox]::new()
    $u.Search.SetBounds(898,19,187,26)
    $u.Search.Anchor='Top,Right'; $u.Search.AccessibleName='Search current view'
    $u.Search.Add_TextChanged({ Update-View })
    $main.Controls.Add($u.Search)

    $grid=[Windows.Forms.DataGridView]::new()
    $u.Grid=$grid
    $grid.SetBounds(0,64,1104,313)
    $grid.Anchor='Top,Bottom,Left,Right'
    $grid.BackgroundColor='White'; $grid.BorderStyle='None'; $grid.CellBorderStyle='SingleHorizontal'
    $grid.GridColor=$c.Line; $grid.RowHeadersVisible=$false
    $grid.SelectionMode='FullRowSelect'; $grid.MultiSelect=$true
    $grid.ReadOnly=$true; $grid.AllowUserToAddRows=$false; $grid.AllowUserToDeleteRows=$false
    $grid.AllowUserToResizeRows=$false; $grid.AutoSizeColumnsMode='Fill'
    $grid.EnableHeadersVisualStyles=$false; $grid.ColumnHeadersBorderStyle='None'
    $grid.ColumnHeadersHeightSizeMode='DisableResizing'; $grid.ColumnHeadersHeight=40
    $grid.ColumnHeadersDefaultCellStyle.BackColor='#E5EDF4'
    $grid.ColumnHeadersDefaultCellStyle.ForeColor=$c.Slate
    $grid.ColumnHeadersDefaultCellStyle.Font=[Drawing.Font]::new('Segoe UI',9,[Drawing.FontStyle]::Bold)
    $grid.ColumnHeadersDefaultCellStyle.Padding=[Windows.Forms.Padding]::new(8,0,0,0)
    $grid.RowTemplate.Height=40
    $grid.DefaultCellStyle.ForeColor=$c.Ink
    $grid.DefaultCellStyle.Padding=[Windows.Forms.Padding]::new(8,0,0,0)
    $grid.DefaultCellStyle.SelectionBackColor='#C9F2EA'
    $grid.DefaultCellStyle.SelectionForeColor=$c.Navy
    $grid.AlternatingRowsDefaultCellStyle.BackColor='#F8FAFC'
    $grid.Add_CellDoubleClick({ param($sender,$args2) if ($args2.RowIndex -ge 0) { Show-Row } })
    $grid.Add_SelectionChanged({ if ($script:ui.Selection -and !$script:ui.Rendering) { Update-Footer } })
    $main.Controls.Add($grid)
    $u.Empty=New-Text $main '' 32 147 1040 106 12 $c.Slate
    $u.Empty.Anchor='Top,Left,Right'; $u.Empty.TextAlign='MiddleCenter'
    $u.Empty.BringToFront()
    $bar=New-Box $main 0 377 1104 67
    $bar.Anchor='Left,Right,Bottom'
    (New-Box $bar 0 0 1104 1 $c.Line).Anchor='Top,Left,Right'
    $u.Selection=New-Text $bar '' 18 16 106 36 9 $c.Slate Bold
    $u.Scope=New-Text $bar '' 330 16 310 36 9 $c.Slate
    [void](New-ControlButton $bar 'Select all' 124 16 91 { $script:ui.Grid.SelectAll() })
    $u.Details=New-ControlButton $bar 'Details' 224 16 86 { Show-Row }
    $u.Hide=New-ControlButton $bar 'Hide' 319 16 75 {
        foreach ($r in $script:ui.Grid.SelectedRows) { $script:state.Hidden[$r.Tag.Key]=$true }
        Update-View
    }
    $u.Restore=New-ControlButton $bar 'Show hidden' 403 16 122 { $script:state.Hidden=@{}; Update-View }
    $u.Temp=New-ControlButton $bar 'Unlock for 30 min' 764 16 174 { Start-SelectedAction 'Temporary' } $c.Gold White $c.Gold
    $u.Tip.SetToolTip($u.Temp,'Recheck once per minute. Cancel future checks from Temporary.')
    $u.Tip.SetToolTip($u.Metrics[0],'Users reported locked by any DC. Mixed means the responding controllers disagree.')
    $u.Metrics[0].Cursor='Hand'
    $u.Metrics[0].Add_Click({ Switch-View 'Locked' })
    $u.Tip.SetToolTip($u.Metrics[1],'Accounts meeting the repeat threshold in Settings.')
    $u.Unlock=New-ControlButton $bar 'Unlock now' 948 16 138 { Start-SelectedAction 'Unlock' } $c.Teal White $c.Teal
    $u.Cancel=New-ControlButton $bar 'Cancel selected' 912 16 174 {
        $items=@($script:ui.Grid.SelectedRows | ForEach-Object { $_.Tag })
        Stop-Temporary $items 'Canceled'
        $script:state.Message='Future checks canceled. An unlock already sent may complete.'
        Update-View
    } $c.Red White $c.Red
    foreach ($btn in @($u.Temp,$u.Unlock,$u.Cancel)) { $btn.Anchor='Top,Right' }
    $u.Status=New-Text $form '' 24 669 760 36 9 $c.Slate
    $u.Status.Anchor='Bottom,Left,Right'
    $u.Checked=New-Text $form '' 928 669 200 36 9 $c.Slate Bold
    $u.Checked.Anchor='Bottom,Right'; $u.Checked.TextAlign='MiddleRight'
    $u.TourButton=New-ControlButton $form 'Take a tour' 800 669 118 { Show-DashboardTour }
    $u.TourButton.Anchor='Bottom,Right'
    $form.Add_Resize({ if ($script:ui.Tour) { Update-TourStep } })
    Update-View
}

function Close-Dashboard {
    $script:ui.ExplicitExit=$true
    try { $script:ui.Form.Close() } finally { $script:ui.ExplicitExit=$false }
}

function Show-CloseChoice {
    $dialog=[Windows.Forms.Form]::new()
    try {
        $dialog.Text='Close Lockout Sentinel'
        $dialog.StartPosition='CenterParent'; $dialog.FormBorderStyle='FixedDialog'
        $dialog.MinimizeBox=$dialog.MaximizeBox=$dialog.ShowInTaskbar=$false
        $dialog.Icon=$script:ui.Form.Icon; $dialog.Font=$script:ui.Form.Font
        $dialog.ClientSize=[Drawing.Size]::new(450,166)
        [void](New-Text $dialog 'Keep monitoring in the system tray, or close Lockout Sentinel and stop monitoring?' 18 12 412 54)
        $remember=[Windows.Forms.CheckBox]::new()
        $remember.Text='Remember my choice'; $remember.SetBounds(20,70,285,28)
        $dialog.Controls.Add($remember)
        $tray=New-ControlButton $dialog 'Stay in tray' 18 113 192 {}
        $exit=New-ControlButton $dialog 'Close completely' 224 113 207 {}
        $tray.DialogResult='Yes'; $exit.DialogResult='No'
        $result=$dialog.ShowDialog($script:ui.Form)
        $mode=switch ($result) { 'Yes' { 'Tray' }; 'No' { 'Exit' }; default { 'Cancel' } }
        return @{Mode=$mode; Remember=$remember.Checked}
    } finally { $dialog.Dispose() }
}

function Save-SettingValue($Name,$Value) {
    $s=$script:state
    $config=if ([IO.File]::Exists($s.Settings)) {
        [IO.File]::ReadAllText($s.Settings) | ConvertFrom-Json -ErrorAction Stop
    } else { [pscustomobject]@{} }
    $config | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($s.Settings))
    $temp=$s.Settings+'.'+[guid]::NewGuid()+'.tmp'
    try {
        [IO.File]::WriteAllText($temp,($config | ConvertTo-Json -Depth 4),[Text.Encoding]::UTF8)
        if ([IO.File]::Exists($s.Settings)) { [IO.File]::Replace($temp,$s.Settings,[NullString]::Value) }
        else { [IO.File]::Move($temp,$s.Settings) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Resolve-DashboardClose($Closing) {
    if ($script:ui.ExplicitExit -or $Closing.CloseReason -ne 'UserClosing') { return }
    $mode=$script:state.Options.CloseMode
    if ($mode -eq 'Ask') {
        $choice=Show-CloseChoice
        $mode=$choice.Mode
        if ($mode -ne 'Cancel' -and $choice.Remember) {
            try { Save-SettingValue CloseMode $mode; $script:state.Options.CloseMode=$mode } catch {
                [void][Windows.Forms.MessageBox]::Show($script:ui.Form,$_.Exception.Message,'Could not remember close preference')
            }
        }
    }
    if ($mode -ne 'Exit') { $Closing.Cancel=$true }
    if ($mode -eq 'Tray') { $script:ui.Form.Hide() }
}

function Show-Dashboard {
    $form=$script:ui.Form
    # Windows can restore the previous minimized state when a hidden form is shown.
    $form.Show()
    $form.WindowState='Normal'
    $script:ui.StartingMinimized=$false
    $form.Activate()
}

function Initialize-WindowMode([string]$Mode) {
    $u=$script:ui
    $u.StartingMinimized=$Mode -in 'Taskbar','Tray'
    $u.StartInTray=$Mode -eq 'Tray'
    if ($u.StartingMinimized) { $u.Form.WindowState='Minimized' }
    $u.Form.Add_Resize({
        $ui=$script:ui
        if ($ui.Form.WindowState -ne 'Minimized') {
            $ui.StartingMinimized=$false
        } elseif (!$ui.StartingMinimized -and $script:state.Options.MinimizeToTray -and $ui.Form.Visible) {
            $ui.Form.Hide()
        }
    })
    $u.Form.Add_Shown({
        if ($script:ui.StartInTray) { $script:ui.Form.Hide() }
    })
}

function Start-InitialSignIn($Saved) {
    if ($Saved -and $Saved[0] -and $Saved[1]) {
        $cred=[pscredential]::new($Saved[0],(ConvertTo-SecureString $Saved[1] -AsPlainText -Force))
        $Saved[1]=$null
        Start-SignIn $cred $false
    } else {
        if ($script:ui.StartingMinimized) { Show-Dashboard }
        Show-CredentialDialog
    }
}

function Start-Dashboard {
    if (!(Get-Module -ListAvailable -Name ActiveDirectory)) { throw 'Install the RSAT Active Directory PowerShell module.' }
    $s=$script:state; $u=$script:ui
    if (Test-Path -LiteralPath $s.Settings) {
        try {
            $config=Get-Content -LiteralPath $s.Settings -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            Set-Configuration $config
        } catch { $s.ActionError="Settings read failed. $($_.Exception.Message)" }
    }
    $s.View=$s.Options.StartView
    New-Dashboard
    $s.LogPool=New-LogPool
    $s.DirectoryPool=New-DirectoryPool
    $u.Timer=[Windows.Forms.Timer]::new()
    # Keep a single fixed timer throughout the WinForms message loop.
    $u.Timer.Interval=250
    $u.Timer.Add_Tick({ Invoke-Tick })
    $u.Timer.Add_Tick({
        $ui=$script:ui
        if ($ui.TourPending -and $ui.Form.Visible -and $ui.Form.ContainsFocus -and $ui.Form.WindowState -ne 'Minimized') {
            Show-DashboardTour
        }
    })
    $u.Tray=[Windows.Forms.NotifyIcon]::new()
    $u.Tray.Icon=$u.Form.Icon
    $u.Tray.Text='Lockout Sentinel'
    $u.Tray.ContextMenuStrip=[Windows.Forms.ContextMenuStrip]::new()
    $open=$u.Tray.ContextMenuStrip.Items.Add('Open Lockout Sentinel')
    $open.Add_Click({ Show-Dashboard })
    $updates=$u.Tray.ContextMenuStrip.Items.Add('Updates')
    $updates.Add_Click({ Show-Dashboard; if ($script:ui.Form.Enabled) { Show-Updates } })
    $quit=$u.Tray.ContextMenuStrip.Items.Add('Exit')
    $quit.Add_Click({ Close-Dashboard })
    $u.Tray.Add_DoubleClick({ Show-Dashboard })
    $u.Tray.Visible=$true
    Initialize-WindowMode $script:LaunchMode
    $u.Form.Add_Shown({
        $script:ui.Timer.Start()
        if ($script:state.Options.AutoUpdates) { Start-ReleaseCheck }
        Start-InitialSignIn ([LockoutSentinelCredentialStore]::Read($script:state.Target))
        $script:ui.TourPending=!$script:state.TourSeen -and !$script:ui.Tour
    })
    $u.Form.Add_FormClosing({
        param($sender,$closing)
        Resolve-DashboardClose $closing
        if ($closing.Cancel) { return }
        if ($script:state.Jobs.Action) {
            $closing.Cancel=$true
            $script:state.Message='Wait for the current account operation before exiting.'
            Show-Dashboard
            return
        }
        if ($script:state.Active.Count) {
            $script:state.Busy=$true
            try {
                if ([Windows.Forms.MessageBox]::Show('Stop all temporary unlocks and exit?','Lockout Sentinel','YesNo','Warning','Button2') -ne 'Yes') {
                    $closing.Cancel=$true
                    return
                }
                Stop-Temporary @($script:state.Active.Values) 'App closed'
            } finally { $script:state.Busy=$false }
        }
    })
    try { [Windows.Forms.Application]::Run($u.Form) }
    finally {
        $u.Timer.Stop(); $u.Timer.Dispose()
        $u.Tray.Visible=$false; $u.Tray.ContextMenuStrip.Dispose(); $u.Tray.Dispose()
        if ($s.UpdateJob) { [void]$s.UpdateJob.Pipeline.BeginStop($null,$null) }
        foreach ($job in $s.Jobs.Values) { [void]$job.Pipeline.BeginStop($null,$null) }
        [void]$s.LogPool.BeginClose($null,$null)
        [void]$s.DirectoryPool.BeginClose($null,$null)
        $u.Tip.Dispose(); $u.Form.Dispose()
    }
}

if (!$NoStart) {
    try {
        [Windows.Forms.Application]::EnableVisualStyles()
        Start-Dashboard
    } catch {
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'Lockout Sentinel could not start')
    }
}
