# Lockout Sentinel 2.6.4

A Windows PowerShell 5.1 desktop dashboard for Active Directory administrators investigating account lockouts. It reads domain controller and Network Policy Server (NPS) Security logs, checks all discovered domain controllers for currently locked users, and supports supervised unlocks.

![Dashboard with synthetic accounts and servers](preview.png)

## Getting started

Use Windows PowerShell 5.1 with the RSAT Active Directory module installed. The workstation needs AD connectivity and Remote Event Log access over RPC to the monitored hosts. Use a delegated account with permission to read the relevant accounts and Security logs. Unlocking requires separate rights on the target accounts. Domain Admin is unnecessary.

Double-click `LockoutSentinelSetup.exe`, choose **Install**, then open **Lockout Sentinel** from Start. Setup installs for your Windows account under `%LOCALAPPDATA%\Programs\Lockout Sentinel`. You can remove it from **Settings > Apps > Installed apps**. The RSAT Active Directory module is a separate prerequisite.

For portable use, run `dist\LockoutSentinel.exe`. To run the source under your organization's script execution policy, use Windows PowerShell.

```powershell
powershell.exe -NoProfile -STA -File .\LockoutSentinel.ps1
```

1. Sign in using your domain account. Once AD accepts the credential, the app saves it in Windows Credential Manager under the existing target `LockoutSentinel.DomainAdmin`. Use **Switch user** to change it, or remove the entry in Credential Manager after exiting.
2. In **Settings**, enter NPS DNS names and ignored sAMAccountNames, one per line. The repeat window defaults to 15 minutes and supports 5 to 60 minutes. Existing lists in `%APPDATA%\LockoutSentinel\settings.json` are retained.
3. Check **Servers** for failed or limited reads. Double-click a row for the full message. A successful read only confirms log access. Verify that the relevant auditing is enabled on the hosts.
4. When you close the dashboard, choose **Stay in tray** to keep monitoring or **Close completely** to quit. Select **Remember my choice** to use the same action next time. Change it under **Settings > Monitoring > When I close the dashboard**. Double-click the tray shield to reopen the dashboard, or choose **Exit** from its menu to quit.

On your first visit to the dashboard, a short walkthrough highlights the controls as you go. Use **Next** and **Back** to explore or **Skip tour** to dismiss it. Select **Take a tour** at the bottom of the dashboard to replay it anytime.

### Start with Windows

Open **Settings > Monitoring > At Windows sign-in**, choose **Minimized on taskbar** and select **Save settings**. The dashboard starts minimized the next time you sign in to Windows. Select **System tray only** if you prefer just the shield near the clock. **Do not start** is the default and removes the app's startup shortcut when saved.

Selecting either startup location also sets the default behavior for manual minimization. You can change the checkbox below the dropdown independently. Opening the app manually still opens the dashboard normally. If your saved domain credential is missing or sign-in fails, the dashboard opens so you can sign in.

The app manages a single `Lockout Sentinel.lnk` in the [current user's Startup folder](https://support.microsoft.com/en-us/windows/configure-startup-applications-in-windows-115a420a-0bff-4a6f-90e0-1934c844e473). The shortcut points to the executable or script used to enable startup. It contains no credentials. If you move that file, save **Do not start** and then re-enable startup from the new location.

## Settings

Settings are stored per Windows user. **Save settings** refreshes monitoring, discards any older scan still in progress and starts a new alert baseline. **Cancel** leaves the previous preferences in effect. Existing server, ignored account and repeat window settings carry forward.

| Tab | Controls |
| --- | --- |
| [Monitoring](docs/settings-0.png) | Refresh every 15 to 300 seconds, keep 1 to 48 hours of events, flag repeats after 2 to 20 events in 5 to 60 minutes, match NPS evidence within 1 to 60 minutes, select the startup view and minimize behavior. |
| [Organizational units](docs/settings-1.png) | Search canonical OU paths and check any number of OUs. Selections survive search changes. Include child OUs or restrict monitoring to direct members. **Entire domain** restores all visible OUs and built-in containers. |
| [Notifications](docs/settings-2.png) | Choose new AD locks, new 4740 events and optional monitoring failures and recovery. Configure sound, account name visibility and duplicate suppression from 1 to 60 minutes. **Test notification** sends a generic local test using the sound setting shown. |
| [Servers and users](docs/settings-3.png) | Manage NPS DNS names and ignored account names, one entry per line. |

### OU selection

The default is the entire domain. The picker loads visible OUs from the PDC in the background. Use **Reload** after directory changes. Saved paths remain selected if an OU is missing. Reselect renamed or moved OUs. Clearing the selection returns to the entire domain.

The app filters results locally by the user's distinguished name. Directory and log collection still queries each server. A scoped event needs a SID that resolves to an account in scope. Unresolved events are omitted. This filter applies to current locks, last lockouts, event rows, counts and lockout notifications. Audit history and existing timers remain visible. The PDC identity check rejects actions outside the selected OUs, including automatic rechecks. Directory permissions remain the access control.

### Windows notifications

The first live and event scans establish a baseline. Later scans alert for newly locked users or new 4740 events up to five minutes old. Alerts from multiple DCs and both sources share a five-minute per-user cooldown by default. Account names are hidden by default. Coverage alerts are opt-in.

On first use or test, the app registers **Lockout Sentinel** under the current user's Windows notification settings and stores its notification icon under `%LOCALAPPDATA%\LockoutSentinel`. No extra PowerShell notification module is required. Check **Windows Settings > System > Notifications** and Do not disturb if banners do not appear. Notifications are informational. Open the dashboard from the tray to take action.

## Investigating a lockout

**Last lockouts** summarizes the AD lockout events in the selected history window (48 hours by default). Each account appears once, newest first. **Events** counts all 4740 records for that account in the window, including any rows hidden in **AD events**. Multiple controllers can record the same incident. **Event logged by** identifies the DC that wrote the latest record. **Caller computer** is the caller that DC reported. AD status and **Locked on** reflect the directory check at scan time. Double-click for details of the latest event. Use **AD events** to see individual records and **AD locks** for current locks.

**AD events** lists all visible [4740 lockout events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740), including those where the caller also hosts NPS. The caller comes from `TargetDomainName` with a fallback to `CallerComputerName`. A server name alone cannot establish the cause of a lockout.

**NPS denials** lists individual [6273 access denials](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-network-policy-server), including those without a nearby AD lockout. Double-click for details. When OU filtering is active, only denials with a verified in-scope user SID appear. Both event views default to 48 hours, newest first. Change this in **Settings > Monitoring > Event history in hours**.

**NPS registry** reads the [remote access account lockout key](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-remote-access-client-account-lockout) on each configured NPS server when opened and during refreshes while selected. The read uses the current Windows session and requires Remote Registry access. It shows the failure threshold, reset period in minutes and visible `Domain:User` entries. Zero maximum denials means the policy is disabled. An unavailable server has unknown status. An entry alone is insufficient to confirm an active lockout. This snapshot is independent of the event history window. Neither NPS view offers unlock actions or writes server settings.

- **AD locks** opens by default. At the configured interval, on sign-in and on refresh, a separate pool of four workers queries discovered DCs for current user locks. The directory and log workers share the domain replica list, including read-only replicas. Directory queries cover the domain subtree visible to the signed-in account. Each SID appears once, even if multiple controllers report the lock. The ignored-user list still applies.
- **Locked on** names the reporting DCs. **Mixed** means only some responding DCs reported a lock. Double-click to see the full names. Timing, replication and read permissions can affect results. A failed query is excluded from comparisons. Check the DC count and **Servers** for incomplete coverage. If every current-lock query fails the card shows --.
- **Servers** lists directory checks separately from DC and NPS log reads. The Servers online card counts log reads only. Event rows also check the observed SIDs across the DCs.
- **Recent** counts events for that account in the configured window. **Repeat accounts** counts names meeting the configured threshold. Separate DC records may describe the same incident.
- **NPS clues** counts up to four nearby 6273 rejections. Double-click for the calling station or reported MAC, RADIUS client and NAS addresses, authentication policy and reason when available. These addresses can belong to network infrastructure. A matching rejection alone cannot identify the exact endpoint, application or stored password.
- The app normalizes domain-qualified and UPN forms of `SubjectUserName`, checks the SID when available, and searches within the configured matching window (15 minutes by default). For NPS callers it also matches the reporting host. A UPN prefix can differ from an account's sAMAccountName.
- Search filters visible columns. **Hide** is available on AD event rows and only changes the current session's view. **Show hidden** restores rows. The metrics include hidden rows. Ignored accounts are excluded from the next scan.

Scans run in the background about once a minute by default, with two minutes of overlap. The scanner reads up to four servers concurrently and checks lock status in batches of up to 50 distinct SIDs. A slow server can still delay the final results. Check the last scan time and coverage warnings before relying on a count.

The first scan reads available lockouts throughout the selected window. Later scans merge new events, remove duplicates and expire rows outside the rolling window. Windows log retention can limit how far back events are available. Supporting NPS evidence is capped at the newest 1,500 rejections per server over the configured history period plus the matching window. Failed reads can leave earlier evidence visible until it ages out. **Servers** flags incomplete coverage.

## Unlock controls

After an unlock request, **AD locks** shows **Checking** while the dashboard refreshes the controller results. A confirmed clear account leaves the live list. **Last lockouts** and **AD events** retain its history and show **Unlocked**. An unlock performed outside the app appears on the next refresh.

**PDC clear** means the primary domain controller reports the account clear while another controller still reports a lock. Check **Locked on** for the remaining servers. The dashboard retries the directory read up to three times at five-second intervals when a lock remains or the read is incomplete. These checks never send another unlock. An incomplete read cannot confirm an unlock.

Select one or more current accounts or history rows and confirm the account names. The app checks the SID, current account name and lock status on the PDC emulator before sending an unlock. **Unlock now** skips accounts already clear on the PDC. If only other DCs report a lock, inspect the discrepancy. The app never sends duplicate unlocks to those controllers.

**Unlock for 30 min** also starts a timer for each successful or already clear account. This can mask ongoing bad-password attempts. Use it only during supervised troubleshooting. It leaves the domain lockout policy unchanged.

- **Temporary** shows the countdown. **Cancel selected** stops future checks. An operation already sent to AD may complete. Hiding or ignoring a row does not cancel a timer.
- About once per minute a separate worker checks the active accounts and unlocks those that have relocked. Failed automatic checks stop monitoring for the affected account. Switching credentials requires stopping the timers first. Timers end on exit and do not resume on restart.
- **Audit** shows the latest 300 local entries, including the operator, target, action and result. The app records requests before sending unlocks and skips the operation if it cannot write the request. A request without a result needs verification against AD.
- `%LOCALAPPDATA%\LockoutSentinel\actions.jsonl` rotates at 2 MiB with one previous file. The files contain account identifiers and may include error details. Treat them as sensitive, user-editable troubleshooting records. Use domain auditing for independent verification.

## GitHub updates

The desktop app checks [BrandonSanders48/LockoutSentinel](https://github.com/BrandonSanders48/LockoutSentinel/releases) on startup and every six hours while running. Turn automatic checks off under **Settings > Monitoring**. The **Updates** button and tray menu let you check manually. No GitHub account or token is needed for public releases. The release worker receives no AD credentials or lockout data.

Open **Updates** to read the latest stable release changelog. When a newer version is available, select **Update now**. The app downloads and verifies the executable, then asks you to confirm the restart. Installation waits for your confirmation and is blocked during account operations, unlock verification and temporary unlock timers. Keep the name `LockoutSentinel.exe` and run it in a directory where your Windows account can write files. The PowerShell source can check for updates, but it does not replace scripts or the PowerShell host.

The app checks the asset size (up to 32 MiB), GitHub SHA-256 digest, product name and embedded version. A signed installation also requires a valid update with the same signing certificate. A matching checksum alone cannot authenticate a publisher if the repository is compromised. Review unsigned releases carefully.

During installation the previous executable is renamed to a dated `.exe.bak` beside the app. If launching the new executable fails, the updater restores the original filename. For a later startup problem, close the app, move the new file aside and rename the backup to `LockoutSentinel.exe`. Settings, credentials and audit history stay in the user profile.

### Publishing a release

1. Use the public repository `BrandonSanders48/LockoutSentinel`. The update source is fixed in `$script:releaseRepo` near the top of the source.
2. For a new version, increment `$script:appVersion` in `LockoutSentinel.ps1` using three numbers such as `2.6.4`. Run the offline checks and build below. The build uses this number for the executable version.
3. Commit the source, tests and documentation. Leave `dist` and local data out of Git. Sign the finished executable before uploading if you use code signing.
4. [Create a GitHub release](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository) with a matching tag such as `v2.6.4`. Attach `dist\LockoutSentinel.exe` as **LockoutSentinel.exe**, publish it as the latest stable release and verify the download. Drafts, prereleases and source archives do not trigger an update.

Versions before 2.6.0 need a one-time manual upgrade. Each later release must be newer than the installed version. An unpublished or private repository cannot supply updates through the public endpoint.

For first-time installs, also attach `dist\LockoutSentinelSetup.exe` to the release. Build the installer after signing the app if you use code signing, then sign the installer itself.

## Offline checks and build

Run from Windows PowerShell 5.1. Tests use synthetic events, mocked directory operations, and a temporary audit file. They do not load saved credentials or connect to the domain. Add `-Preview "$PWD\preview.png"` to refresh the screenshot.

```powershell
.\tests\Offline.ps1
.\tests\Preferences.ps1  # Scope, preferences and simulated notification delivery
.\tests\Parallel.ps1   # Four simultaneous directory reads with simulated DCs
.\tests\Updates.ps1    # Simulated releases, replacement and rollback
.\tests\Startup.ps1    # WinForms startup and restore with simulated credentials
.\tests\Benchmark.ps1  # Simulated delays for six servers and ten accounts
Install-Module ps2exe -Scope CurrentUser  # Once, if needed
.\build.ps1
```

To package the built executable, open `installer.iss` in Inno Setup 6 and choose **Build > Compile**, or run `ISCC.exe installer.iss` from the repository root with the compiler on your PATH. The installer takes its version from `dist\LockoutSentinel.exe` and writes `dist\LockoutSentinelSetup.exe`.

Keep `LockoutSentinel.ico` beside the source when running or building from PowerShell. The build embeds the green shield icon, validates PowerShell syntax and packages the script as a standalone GUI executable in `dist`. RSAT remains a runtime dependency. Sign the executable with your organization's code-signing certificate before broad deployment. Verify log reads, NPS matching, permissions and one supervised unlock with a designated test account before operational use.
