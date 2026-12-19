<#
.SYNOPSIS
    Creates the Contoso starter set of Microsoft Defender XDR custom detection rules
    (Section 6 of "MITRE ATT&CK Coverage and Agentic Attack Disruption - Contoso").

.DESCRIPTION
    New-CT-XDR-CustomDetections.ps1 builds the eight custom detection rules of the starter set
    from the KQL queries in the document, fills in the tenant-specific values through selection
    dialogs, tests every query in Advanced Hunting and creates the rules through the Microsoft
    Graph security API (beta: /security/rules/detectionRules).

    Rules
      CT-XDR-01  Break-glass account sign-in                     T1078.004  EntraIdSignInEvents   Every hour
      CT-XDR-02  Administrator sign-in from a non-Contoso device T1078.004  EntraIdSignInEvents   Every hour
      CT-XDR-03  Defender Antivirus exclusion added              T1685      DeviceRegistryEvents  Continuous (NRT)
      CT-XDR-04  Privileged role assigned outside PIM            T1098.003  CloudAppEvents        Continuous (NRT)
      CT-XDR-05  Local administrator added on a server           T1098.007  DeviceEvents          Every hour
      CT-XDR-06  Inbox rule that forwards or hides mail          T1114.003  CloudAppEvents        Continuous (NRT)
      CT-XDR-07  Consent to an application by a user             T1528      CloudAppEvents        Continuous (NRT)
      CT-XDR-08  Defender settings changed with PowerShell       T1685      DeviceProcessEvents   Continuous (NRT)

    Dialogs (all skipped with -NonInteractive; then the matching parameters are used)
      1. Disclaimer                         Accept or Decline.
      2. Rules to create                    Checked list of the eight rules.
      3. Break-glass accounts (rule 1)      Every user with a PERMANENT Global Administrator
                                            assignment (direct or through a role-assignable group).
      4. Privileged roles (rule 2)          All directory roles; the six roles of the document are preselected.
      5. Approved exclusion writers (rule 3) Processes that wrote Defender exclusions in the last 30 days.
      6. Approved role assigners (rule 4)   Actors that added role members in the last 30 days; MS-PIM preselected.
      7. ActionType values (rules 4 and 7)  ActionType values observed in CloudAppEvents.
      8. Confirm changes                    Every rule that will be created, with Apply or Cancel.

    Safety
      - Read-only until the confirmation dialog. Only new custom detection rules are created;
        existing rules with the same name are never changed (Skipped, ExistsAlready).
      - Rules are created WITHOUT automatic response actions, as the document requires a tuning
        period first. Severity, category, ATT&CK techniques and recommended actions are set.
      - Every query is run in Advanced Hunting first. A query that fails is not created.
      - Every rule definition is written to JSON in the log folder before it is created.
      - -WhatIfOnly writes the JSON definitions and the report and creates nothing.

    Sign-in
      Microsoft.Graph.Authentication 2.x with Web Account Manager (WAM) on Windows.
      Delegated scopes: CustomDetection.ReadWrite.All, ThreatHunting.Read.All,
      RoleManagement.Read.Directory, RoleAssignmentSchedule.Read.Directory, User.Read.All,
      GroupMember.Read.All. The signed-in account needs the Security Administrator role
      (or Defender unified RBAC permission to manage detection rules) and consent for these scopes.

.PARAMETER TenantId
    Tenant ID or primary domain. Optional.

.PARAMETER UserPrincipalName
    Account hint for the sign-in. Optional.

.PARAMETER RuleNumbers
    Rules to create (1..8). Default: all. In interactive mode the dialog preselects these.

.PARAMETER RulePrefix
    Prefix of every rule name. Default: "CT-XDR".

.PARAMETER Disabled
    Create the rules in disabled state. Default: enabled (alert only, no automatic actions).

.PARAMETER BreakGlassObjectIds
    Object IDs for rule 1 (required with -NonInteractive when rule 1 is selected).

.PARAMETER PrivilegedRoles
    Role display names for rule 2. Default: the six roles of the document.

.PARAMETER ApprovedExclusionProcesses
    Process names for rule 3 that legitimately write Defender exclusions.
    Default: MsMpEng.exe, omadmclient.exe.

.PARAMETER ApprovedRoleAssigners
    Actor display names for rule 4 that legitimately assign roles. Default: MS-PIM.

.PARAMETER RoleActionTypes / ConsentActionTypes
    ActionType values for rules 4 and 7. Defaults from the document.

.PARAMETER NonInteractive
    No dialogs. Sign-in stays interactive. The planned changes are listed and YES must be typed,
    unless -Force is also given.

.PARAMETER Force
    With -NonInteractive: create without typed confirmation. Use only after a reviewed -WhatIfOnly run.

.PARAMETER WhatIfOnly
    Build, test and export the rule definitions, create nothing.

.PARAMETER LogFolder
    Folder for transcript, JSON definitions and report. Default: .\CT-XDR-CustomDetections-<timestamp>

.EXAMPLE
    .\New-CT-XDR-CustomDetections.ps1 -WhatIfOnly
    Shows all dialogs, tests the queries and exports the definitions without creating rules.

.EXAMPLE
    .\New-CT-XDR-CustomDetections.ps1 -RuleNumbers 1,3,4
    Creates the three rules that Table 9 step 5 enables first.

.NOTES
    Script       : New-CT-XDR-CustomDetections.ps1
    Version      : 1.1
    Date         : 2026-12-19
    Author       : Daniel Metzger, Cloud Solution Architect, Microsoft
    Requires     : Windows PowerShell 5.1 or PowerShell 7.x on Windows; Microsoft.Graph.Authentication 2.x
    Source       : MITRE ATT&CK Coverage and Agentic Attack Disruption - Contoso, v1.1, Section 6
    Disclaimer   : Sample code, provided AS IS without warranty of any kind. Test in a non-production
                   tenant first. Review every query and its result before enabling automatic actions.
#>

[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$UserPrincipalName,
    [ValidateRange(1, 8)][int[]]$RuleNumbers = @(1, 2, 3, 4, 5, 6, 7, 8),
    [string]$RulePrefix = 'CT-XDR',
    [switch]$Disabled,
    [string[]]$BreakGlassObjectIds,
    [string[]]$PrivilegedRoles = @('Global Administrator', 'Privileged Role Administrator', 'Security Administrator',
        'Exchange Administrator', 'Intune Administrator', 'Conditional Access Administrator'),
    [string[]]$ApprovedExclusionProcesses = @('MsMpEng.exe', 'omadmclient.exe'),
    [string[]]$ApprovedRoleAssigners = @('MS-PIM'),
    [string[]]$RoleActionTypes = @('Add member to role.', 'Add member to role'),
    [string[]]$ConsentActionTypes = @('Consent to application.', 'Consent to application'),
    [switch]$NonInteractive,
    [switch]$Force,
    [switch]$WhatIfOnly,
    [string]$LogFolder
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ScriptName    = 'New-CT-XDR-CustomDetections.ps1'
$ScriptVersion = '1.1'
$GlobalAdminRoleId = '62e90394-69f5-4237-9190-012177145e10'
$GraphScopes = @('CustomDetection.ReadWrite.All', 'ThreatHunting.Read.All', 'RoleManagement.Read.Directory',
    'RoleAssignmentSchedule.Read.Directory', 'User.Read.All', 'GroupMember.Read.All')

#region Logging -------------------------------------------------------------------------------
if (-not $LogFolder) { $LogFolder = Join-Path (Get-Location) ("CT-XDR-CustomDetections-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')) }
New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
$TranscriptPath = Join-Path $LogFolder 'Transcript.log'
try { Start-Transcript -Path $TranscriptPath -Force | Out-Null } catch { Write-Warning "Transcript not started: $($_.Exception.Message)" }

$Results = New-Object System.Collections.Generic.List[object]
$PendingActions = New-Object System.Collections.Generic.List[string]

function Write-CTLog {
    param([string]$Message, [ValidateSet('Info', 'Ok', 'Warn', 'Error', 'Step')][string]$Level = 'Info')
    $color = @{ Info = 'Gray'; Ok = 'Green'; Warn = 'Yellow'; Error = 'Red'; Step = 'Cyan' }[$Level]
    $prefix = @{ Info = '   '; Ok = '[+]'; Warn = '[!]'; Error = '[x]'; Step = '==>' }[$Level]
    Write-Host ("{0} {1} {2}" -f (Get-Date -Format 'HH:mm:ss'), $prefix, $Message) -ForegroundColor $color
}

function Add-CTResult {
    param([string]$Rule, [string]$Name, [string]$Result, [string]$Detail)
    $Results.Add([pscustomobject]@{ Rule = $Rule; Name = $Name; Result = $Result; Detail = $Detail })
}
#endregion

#region Dialogs ------------------------------------------------------------------------------
$Interactive = -not $NonInteractive
if ($Interactive) {
    if ($env:OS -ne 'Windows_NT') { throw 'The dialogs need Windows. Use -NonInteractive with all values as parameters.' }
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    if (-not ('CTNative.CTWin' -as [type])) {
        Add-Type -Namespace 'CTNative' -Name 'CTWin' -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);
'@
    }
}
$CTBlue = $null
if ($Interactive) { $CTBlue = [System.Drawing.Color]::FromArgb(15, 95, 215) }
$CTFont = 'Segoe UI'

function New-CTForm {
    param([string]$Title, [string]$Header, [string]$Text, [int]$Width = 900, [int]$Height = 600)
    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title; $form.Width = $Width; $form.Height = $Height
    $form.StartPosition = 'CenterScreen'; $form.TopMost = $true; $form.ShowInTaskbar = $true
    $form.Font = New-Object System.Drawing.Font($CTFont, 9.5)
    $form.BackColor = [System.Drawing.Color]::White; $form.MinimumSize = New-Object System.Drawing.Size(640, 420)

    $band = New-Object System.Windows.Forms.Panel
    $band.Dock = 'Top'; $band.Height = 52; $band.BackColor = $CTBlue
    $hl = New-Object System.Windows.Forms.Label
    $hl.Text = $Header; $hl.ForeColor = [System.Drawing.Color]::White; $hl.AutoSize = $false
    $hl.Dock = 'Fill'; $hl.TextAlign = 'MiddleLeft'; $hl.Padding = New-Object System.Windows.Forms.Padding(14, 0, 0, 0)
    $hl.Font = New-Object System.Drawing.Font($CTFont, 13, [System.Drawing.FontStyle]::Bold)
    $band.Controls.Add($hl)

    $info = New-Object System.Windows.Forms.Label
    $info.Text = $Text; $info.Dock = 'Top'; $info.Height = 70; $info.AutoSize = $false
    $info.Padding = New-Object System.Windows.Forms.Padding(14, 8, 14, 4)

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Bottom'; $buttons.Height = 52; $buttons.FlowDirection = 'RightToLeft'
    $buttons.Padding = New-Object System.Windows.Forms.Padding(10, 8, 10, 8)

    $form.Controls.Add($buttons); $form.Controls.Add($info); $form.Controls.Add($band)
    $form.Add_Shown({ $this.Activate(); [CTNative.CTWin]::ShowWindow($this.Handle, 5) | Out-Null; [CTNative.CTWin]::SetForegroundWindow($this.Handle) | Out-Null
        $t = New-Object System.Windows.Forms.Timer; $t.Interval = 3000; $f = $this
        $t.Add_Tick({ $f.TopMost = $false; $t.Stop() }.GetNewClosure()); $t.Start() })
    [pscustomobject]@{ Form = $form; Info = $info; Buttons = $buttons }
}

function New-CTButton {
    param([string]$Text, [System.Windows.Forms.DialogResult]$Result, [switch]$Primary)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text; $b.Width = 130; $b.Height = 32; $b.DialogResult = $Result; $b.FlatStyle = 'Flat'
    if ($Primary) { $b.BackColor = $CTBlue; $b.ForeColor = [System.Drawing.Color]::White; $b.FlatAppearance.BorderColor = $CTBlue }
    $b
}

function Show-CTDisclaimer {
    $text = @"
$ScriptName  Version $ScriptVersion

This script creates Microsoft Defender XDR custom detection rules in the tenant you sign in to. It reads directory roles, role assignments and 30 days of Advanced Hunting data to offer selections, tests every query, and creates only new rules after your confirmation. It does not change or delete existing rules and does not configure automatic response actions.

The script is sample code, provided AS IS without warranty of any kind. It is not supported under any Microsoft standard support program or service. Microsoft further disclaims all implied warranties including, without limitation, any implied warranties of merchantability or of fitness for a particular purpose. The entire risk arising out of the use or performance of the script remains with you. In no event shall Microsoft, its authors, or anyone else involved in the creation, production, or delivery of the script be liable for any damages whatsoever arising out of the use of or inability to use the script.

Before you continue:
  - Test the script in a non-production tenant first, or run it with -WhatIfOnly.
  - Review each query and its results in Advanced Hunting during a tuning period.
  - Enable automatic actions only after a tuning period without false positives, and never isolate servers through a custom rule.
  - Custom detection rules create alerts and incidents that your security team must handle.

Sign-in uses Web Account Manager. The signed-in account needs the Security Administrator role and consent for the Microsoft Graph scopes listed in the script help.
"@
    $ui = New-CTForm -Title "$ScriptName - Disclaimer" -Header 'Disclaimer and Terms of Use' -Text 'Read the terms below. Select Accept to continue or Decline to stop without changes.' -Width 820 -Height 640
    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Multiline = $true; $tb.ReadOnly = $true; $tb.ScrollBars = 'Vertical'; $tb.Dock = 'Fill'
    $tb.BackColor = [System.Drawing.Color]::FromArgb(246, 248, 252); $tb.BorderStyle = 'None'
    $tb.Text = $text -replace "`r?`n", "`r`n"; $tb.Font = New-Object System.Drawing.Font($CTFont, 10)
    $pad = New-Object System.Windows.Forms.Panel; $pad.Dock = 'Fill'; $pad.Padding = New-Object System.Windows.Forms.Padding(14, 0, 14, 0)
    $pad.Controls.Add($tb); $ui.Form.Controls.Add($pad); $pad.BringToFront()
    $ok = New-CTButton -Text 'Accept' -Result OK -Primary; $no = New-CTButton -Text 'Decline' -Result Cancel
    $ui.Buttons.Controls.Add($ok); $ui.Buttons.Controls.Add($no)
    $ui.Form.AcceptButton = $ok; $ui.Form.CancelButton = $no
    $r = $ui.Form.ShowDialog(); $ui.Form.Dispose()
    return ($r -eq [System.Windows.Forms.DialogResult]::OK)
}

function Show-CTPicker {
    <#
      Checked list in the CT dialog style: Select All, Clear All, Continue, Cancel and a counter.
      Returns @{ Cancelled = bool; Selected = object[] }.
    #>
    param(
        [string]$Title, [string]$Header, [string]$Text,
        [object[]]$Items, [string[]]$Columns, [scriptblock]$PreSelect,
        [switch]$AllowAdd, [string]$AddColumn, [string]$AddPrompt = 'Add value',
        [int]$Width = 960, [int]$Height = 620
    )
    $ui = New-CTForm -Title $Title -Header $Header -Text $Text -Width $Width -Height $Height
    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'; $grid.AllowUserToAddRows = $false; $grid.AllowUserToDeleteRows = $false
    $grid.RowHeadersVisible = $false; $grid.SelectionMode = 'FullRowSelect'; $grid.BackgroundColor = [System.Drawing.Color]::White
    $grid.BorderStyle = 'None'; $grid.AutoSizeColumnsMode = 'Fill'; $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(232, 239, 252)
    $grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font($CTFont, 9.5, [System.Drawing.FontStyle]::Bold)
    $grid.ColumnHeadersHeight = 32; $grid.RowTemplate.Height = 26
    $chk = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn
    $chk.HeaderText = 'Select'; $chk.Name = '__sel'; $chk.FillWeight = 12; $grid.Columns.Add($chk) | Out-Null
    foreach ($c in $Columns) {
        $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $col.HeaderText = $c; $col.Name = $c; $col.ReadOnly = $true; $grid.Columns.Add($col) | Out-Null
    }
    $rowItems = New-Object System.Collections.Generic.List[object]
    $addRow = {
        param($it, [bool]$sel)
        $vals = @($sel) + @($Columns | ForEach-Object { [string]$it.$_ })
        $grid.Rows.Add($vals) | Out-Null; $rowItems.Add($it)
    }
    foreach ($it in $Items) { & $addRow $it ([bool]($PreSelect -and (& $PreSelect $it))) }

    $counter = New-Object System.Windows.Forms.Label
    $counter.AutoSize = $false; $counter.Width = 220; $counter.Height = 32; $counter.TextAlign = 'MiddleLeft'
    $update = { $n = 0; foreach ($r in $grid.Rows) { if ($r.Cells['__sel'].Value -eq $true) { $n++ } }
        $counter.Text = "$n of $($grid.Rows.Count) selected" }
    $grid.Add_CurrentCellDirtyStateChanged({ if ($grid.IsCurrentCellDirty) { $grid.CommitEdit('CurrentCellChange') | Out-Null } })
    $grid.Add_CellValueChanged({ & $update })

    $pad = New-Object System.Windows.Forms.Panel; $pad.Dock = 'Fill'; $pad.Padding = New-Object System.Windows.Forms.Padding(14, 0, 14, 0)
    $pad.Controls.Add($grid); $ui.Form.Controls.Add($pad); $pad.BringToFront()

    $ok = New-CTButton -Text 'Continue' -Result OK -Primary
    $cancel = New-CTButton -Text 'Cancel' -Result Cancel
    $none = New-CTButton -Text 'Clear All' -Result None
    $all = New-CTButton -Text 'Select All' -Result None
    $all.Add_Click({ foreach ($r in $grid.Rows) { $r.Cells['__sel'].Value = $true }; & $update })
    $none.Add_Click({ foreach ($r in $grid.Rows) { $r.Cells['__sel'].Value = $false }; & $update })
    $ui.Buttons.Controls.AddRange(@($ok, $cancel, $none, $all))
    if ($AllowAdd) {
        $box = New-Object System.Windows.Forms.TextBox; $box.Width = 220; $box.Margin = New-Object System.Windows.Forms.Padding(3, 6, 3, 3)
        $add = New-CTButton -Text $AddPrompt -Result None
        $add.Add_Click({
                $v = $box.Text.Trim()
                if ($v) { $o = [ordered]@{}; foreach ($c in $Columns) { $o[$c] = '' }; $o[$AddColumn] = $v; if ($Columns -contains 'Source') { $o['Source'] = 'Added manually' }
                    & $addRow ([pscustomobject]$o) $true; $box.Text = ''; & $update } })
        $ui.Buttons.Controls.AddRange(@($add, $box))
    }
    $ui.Buttons.Controls.Add($counter)
    $ui.Form.AcceptButton = $ok; $ui.Form.CancelButton = $cancel
    & $update
    $res = $ui.Form.ShowDialog()
    $sel = @(); for ($i = 0; $i -lt $grid.Rows.Count; $i++) { if ($grid.Rows[$i].Cells['__sel'].Value -eq $true) { $sel += $rowItems[$i] } }
    $ui.Form.Dispose()
    [pscustomobject]@{ Cancelled = ($res -ne [System.Windows.Forms.DialogResult]::OK); Selected = $sel }
}

function Show-CTConfirm {
    param([object[]]$Plan)
    $ui = New-CTForm -Title "$ScriptName - Confirm changes" -Header 'CT-XDR - Confirm Changes' `
        -Text ("The following custom detection rules will be created{0}. Existing rules are not changed. Select Apply changes to create them, or Cancel to write nothing." -f $(if ($WhatIfOnly) { ' (WhatIfOnly: export only, nothing is created)' } else { '' })) -Width 1100 -Height 560
    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'; $grid.ReadOnly = $true; $grid.AllowUserToAddRows = $false; $grid.RowHeadersVisible = $false
    $grid.AutoSizeColumnsMode = 'Fill'; $grid.BackgroundColor = [System.Drawing.Color]::White; $grid.BorderStyle = 'None'
    $grid.EnableHeadersVisualStyles = $false; $grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(232, 239, 252)
    $grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font($CTFont, 9.5, [System.Drawing.FontStyle]::Bold)
    foreach ($c in 'Rule', 'Name', 'Frequency', 'Severity', 'Techniques', 'State', 'Query test') { $grid.Columns.Add($c, $c) | Out-Null }
    foreach ($p in $Plan) { $grid.Rows.Add($p.Rule, $p.Name, $p.Frequency, $p.Severity, $p.Techniques, $p.State, $p.QueryTest) | Out-Null }
    $pad = New-Object System.Windows.Forms.Panel; $pad.Dock = 'Fill'; $pad.Padding = New-Object System.Windows.Forms.Padding(14, 0, 14, 0)
    $pad.Controls.Add($grid); $ui.Form.Controls.Add($pad); $pad.BringToFront()
    $ok = New-CTButton -Text 'Apply changes' -Result OK -Primary; $cancel = New-CTButton -Text 'Cancel' -Result Cancel
    $ui.Buttons.Controls.AddRange(@($ok, $cancel)); $ui.Form.CancelButton = $cancel
    $r = $ui.Form.ShowDialog(); $ui.Form.Dispose()
    return ($r -eq [System.Windows.Forms.DialogResult]::OK)
}
#endregion

#region Graph helpers -------------------------------------------------------------------------
function Invoke-CTGraph {
    param([string]$Method = 'GET', [string]$Uri, $Body)
    $p = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Depth 20); $p.ContentType = 'application/json' }
    Invoke-MgGraphRequest @p
}

function Get-CTGraphAll {
    param([string]$Uri)
    $out = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next) {
        $r = Invoke-CTGraph -Uri $next
        if ($r.PSObject.Properties['value']) { foreach ($v in $r.value) { $out.Add($v) } }
        $next = if ($r.PSObject.Properties['@odata.nextLink']) { $r.'@odata.nextLink' } else { $null }
    }
    , $out.ToArray()
}

function Invoke-CTHunting {
    param([string]$Query, [string]$Timespan = 'P30D')
    $r = Invoke-CTGraph -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' -Body @{ query = $Query; timespan = $Timespan }
    , @($r.results)
}

function Get-CTGraphError {
    param($ErrorRecord)
    $msg = $ErrorRecord.Exception.Message
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $msg = $ErrorRecord.ErrorDetails.Message }
    ($msg -replace '\s+', ' ').Trim()
}

function ConvertTo-KqlList {
    param([string[]]$Values)
    $q = @($Values | Where-Object { $_ } | ForEach-Object { '"' + ($_ -replace '\\', '\\' -replace '"', '\"') + '"' })
    if ($q.Count -eq 0) { return 'dynamic([])' }
    'dynamic([' + ($q -join ', ') + '])'
}
#endregion

#region Clean session and sign-in --------------------------------------------------------------
Write-CTLog "$ScriptName $ScriptVersion - log folder: $LogFolder" Step

if ($Interactive) {
    if (-not (Show-CTDisclaimer)) { Write-CTLog 'Disclaimer declined. Nothing was changed.' Warn; try { Stop-Transcript | Out-Null } catch {}; return }
}
else {
    Write-CTLog 'Sample code, provided AS IS without warranty. Test in a non-production tenant first.' Warn
}

# Clean session: an authentication library loaded by another module can break the WAM sign-in.
$foreign = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
    $_.GetName().Name -in 'Microsoft.Identity.Client', 'Azure.Identity', 'Azure.Core' -and $_.Location -notmatch 'Microsoft\.Graph\.Authentication'
}
if ($foreign) {
    Write-CTLog ('Another authentication library is already loaded ({0}). Start a new PowerShell window and run the script there.' -f (($foreign | ForEach-Object { $_.GetName().Name }) -join ', ')) Error
    try { Stop-Transcript | Out-Null } catch {}; return
}

$mod = Get-Module -ListAvailable Microsoft.Graph.Authentication | Where-Object { $_.Version.Major -ge 2 } | Sort-Object Version -Descending | Select-Object -First 1
if (-not $mod) {
    Write-CTLog 'Microsoft.Graph.Authentication 2.x not found. Installing for the current user.' Warn
    if (-not (Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue)) { Register-PSRepository -Default }
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -MinimumVersion 2.0.0 -Force -AllowClobber -Repository PSGallery
}
Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.0.0 -ErrorAction Stop
if (Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue) {
    try { Set-MgGraphOption -EnableLoginByWAM $true } catch { Write-CTLog "WAM option not set: $($_.Exception.Message)" Warn }
}

$connect = @{ Scopes = $GraphScopes; NoWelcome = $true; ContextScope = 'Process' }
if ($TenantId) { $connect.TenantId = $TenantId }
try { Connect-MgGraph @connect -ErrorAction Stop }
catch { Write-CTLog "Sign-in failed: $($_.Exception.Message)" Error; try { Stop-Transcript | Out-Null } catch {}; return }
$ctx = Get-MgContext
if ($UserPrincipalName -and $ctx.Account -ne $UserPrincipalName) { Write-CTLog "Signed in as $($ctx.Account), not $UserPrincipalName." Warn }
Write-CTLog "Signed in as $($ctx.Account), tenant $($ctx.TenantId)." Ok
$missing = $GraphScopes | Where-Object { $ctx.Scopes -notcontains $_ }
if ($missing) { Write-CTLog ("Scopes not granted: {0}. Related steps can fail." -f ($missing -join ', ')) Warn }
#endregion

#region Rule catalog ---------------------------------------------------------------------------
# Tokens in {{...}} are replaced by the dialog results. Queries follow the document, Section 6.
$Catalog = @(
    [pscustomobject]@{ No = 1; Key = 'BreakGlassSignIn'; Name = 'Break-glass account sign-in'; Period = '1H'; Frequency = 'Every hour'
        Severity = 'high'; Category = 'InitialAccess'; Techniques = @('T1078.004'); Asset = 'user'; Table = 'EntraIdSignInEvents'
        Description = 'A sign-in of an emergency access (break-glass) account was recorded. Every sign-in of these accounts must be investigated.'
        Recommended = 'Confirm with the account owners whether the sign-in was a planned emergency or test. Do not disable the account during an incident: it can be the last way in. Rotate the credential after any unplanned use.'
        Query = @'
let BreakGlassIds = {{BREAKGLASS_IDS}};
EntraIdSignInEvents
| where AccountObjectId in (BreakGlassIds)
| project Timestamp, ReportId, AccountObjectId, AccountUpn, IPAddress, Country,
          Application, ErrorCode, DeviceName, ConditionalAccessStatus
'@ }
    [pscustomobject]@{ No = 2; Key = 'AdminUnmanagedDevice'; Name = 'Administrator sign-in from a non-Contoso device'; Period = '1H'; Frequency = 'Every hour'
        Severity = 'medium'; Category = 'InitialAccess'; Techniques = @('T1078.004'); Asset = 'user'; Table = 'EntraIdSignInEvents, IdentityInfo'
        Description = 'A privileged role holder signed in successfully from a device that is neither managed nor compliant.'
        Recommended = 'Verify the sign-in with the administrator. If it is not expected, revoke sessions and reset credentials. Enforce compliant or privileged access workstations for administrators through Conditional Access.'
        Query = @'
let PrivilegedRoles = {{PRIVILEGED_ROLES}};
let Admins = IdentityInfo
| where Timestamp > ago(14d)
| where AssignedRoles has_any (PrivilegedRoles)
| distinct AccountObjectId;
EntraIdSignInEvents
| where AccountObjectId in (Admins)
| where ErrorCode == 0
| where IsManaged != 1 or IsCompliant != 1
| project Timestamp, ReportId, AccountObjectId, AccountUpn, DeviceName, DeviceTrustType,
          IsManaged, IsCompliant, IPAddress, Country, Application
'@ }
    [pscustomobject]@{ No = 3; Key = 'AvExclusionAdded'; Name = 'Defender Antivirus exclusion added'; Period = '0'; Frequency = 'Continuous (NRT)'
        Severity = 'high'; Category = 'DefenseEvasion'; Techniques = @('T1685'); FallbackTechniques = @('T1562.001'); Asset = 'device'; Table = 'DeviceRegistryEvents'
        Description = 'A Microsoft Defender Antivirus exclusion was added outside the approved management processes (T1685 Disable or Modify Tools, formerly T1562.001).'
        Recommended = 'Check the initiating process and account. Remove unapproved exclusions. After tuning: clients collect investigation package, then isolate; servers alert only.'
        Query = @'
DeviceRegistryEvents
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey contains @"\Microsoft\Windows Defender\Exclusions"
| where InitiatingProcessFileName !in~ ({{APPROVED_PROCESSES}})
| project Timestamp, ReportId, DeviceId, DeviceName, RegistryKey, RegistryValueName,
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
'@ }
    [pscustomobject]@{ No = 4; Key = 'RoleOutsidePim'; Name = 'Privileged role assigned outside PIM'; Period = '0'; Frequency = 'Continuous (NRT)'
        Severity = 'high'; Category = 'Persistence'; Techniques = @('T1098.003'); Asset = 'user'; Table = 'CloudAppEvents'
        Description = 'A directory role member was added by an actor other than Privileged Identity Management. Direct assignments bypass approval and time limits.'
        Recommended = 'Verify the assignment and the actor. Remove unapproved assignments and convert required ones to PIM eligible assignments.'
        Query = @'
CloudAppEvents
| where ActionType in~ ({{ROLE_ACTIONTYPES}})
| where not(AccountDisplayName has_any ({{APPROVED_ASSIGNERS}}))
| project Timestamp, ReportId, AccountObjectId, AccountDisplayName, ActionType,
          ObjectName, IPAddress, RawEventData
'@ }
    [pscustomobject]@{ No = 5; Key = 'LocalAdminOnServer'; Name = 'Local administrator added on a server'; Period = '1H'; Frequency = 'Every hour'
        Severity = 'medium'; Category = 'Persistence'; Techniques = @('T1098.007'); Asset = 'device'; Table = 'DeviceEvents, DeviceInfo'
        Description = 'An account was added to the local Administrators group (S-1-5-32-544) on a server.'
        Recommended = 'Verify the change with the server owner. Remove unapproved members. Alert only, in line with the server isolation policy.'
        Query = @'
let Servers = DeviceInfo
| where Timestamp > ago(1d)
| where DeviceType == "Server"
| distinct DeviceId;
DeviceEvents
| where ActionType == "UserAccountAddedToLocalGroup"
| extend GroupSid = tostring(parse_json(AdditionalFields).GroupSid)
| where GroupSid == "S-1-5-32-544"
| where DeviceId in (Servers)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, GroupSid,
          InitiatingProcessAccountName, InitiatingProcessFileName
'@ }
    [pscustomobject]@{ No = 6; Key = 'InboxRuleForwardHide'; Name = 'Inbox rule that forwards or hides mail'; Period = '0'; Frequency = 'Continuous (NRT)'
        Severity = 'medium'; Category = 'Collection'; Techniques = @('T1114.003', 'T1564.008'); Asset = 'user'; Table = 'CloudAppEvents'
        Description = 'An inbox rule was created or changed that forwards, redirects, deletes or moves mail. Such rules are typical after an AiTM or BEC compromise.'
        Recommended = 'Review the rule with the mailbox owner. Remove unapproved rules, revoke sessions and reset credentials if the account is compromised. BEC disruption covers confirmed compromise.'
        Query = @'
CloudAppEvents
| where ActionType in ("New-InboxRule", "Set-InboxRule")
| where RawEventData has_any ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "DeleteMessage", "MoveToFolder")
| project Timestamp, ReportId, AccountObjectId, AccountDisplayName, ActionType, IPAddress, RawEventData
'@ }
    [pscustomobject]@{ No = 7; Key = 'UserAppConsent'; Name = 'Consent to an application by a user'; Period = '0'; Frequency = 'Continuous (NRT)'
        Severity = 'medium'; Category = 'CredentialAccess'; Techniques = @('T1528'); Asset = 'user'; Table = 'CloudAppEvents'
        Description = 'A user consented to an application. User consent is a common path for token theft and for agents that act with delegated permissions.'
        Recommended = 'Review the application, publisher and permissions. Revoke the grant if it is not approved. App governance remediates; restrict user consent to verified publishers.'
        Query = @'
CloudAppEvents
| where ActionType in~ ({{CONSENT_ACTIONTYPES}})
| project Timestamp, ReportId, AccountObjectId, AccountDisplayName, ActionType,
          ObjectName, IPAddress, RawEventData
'@ }
    [pscustomobject]@{ No = 8; Key = 'DefenderPsChange'; Name = 'Defender settings changed with PowerShell'; Period = '0'; Frequency = 'Continuous (NRT)'
        Severity = 'high'; Category = 'DefenseEvasion'; Techniques = @('T1685'); FallbackTechniques = @('T1562.001'); Asset = 'device'; Table = 'DeviceProcessEvents'
        Description = 'Set-MpPreference or Add-MpPreference was used with options that turn off real-time protection or add exclusions.'
        Recommended = 'Check the command line, account and parent process. Restore the protection settings. After tuning: clients isolate; servers collect investigation package.'
        Query = @'
DeviceProcessEvents
| where ProcessCommandLine has "Set-MpPreference" or ProcessCommandLine has "Add-MpPreference"
| where ProcessCommandLine has_any ("DisableRealtimeMonitoring", "ExclusionPath", "ExclusionProcess", "ExclusionExtension", "DisableBehaviorMonitoring")
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, ProcessCommandLine,
          InitiatingProcessFileName
'@ }
)
foreach ($r in $Catalog) { if (-not $r.PSObject.Properties['FallbackTechniques']) { $r | Add-Member FallbackTechniques @() } }
#endregion

#region Dialog 2: rules -----------------------------------------------------------------------
$Selected = @($Catalog | Where-Object { $RuleNumbers -contains $_.No })
if ($Interactive) {
    $items = $Catalog | ForEach-Object { [pscustomobject]@{ No = $_.No; Rule = $_.Name; 'ATT&CK v20.1' = ($_.Techniques -join ', '); Table = $_.Table; Frequency = $_.Frequency; Severity = $_.Severity; __r = $_ } }
    $pick = Show-CTPicker -Title "$ScriptName - Rules" -Header 'Select Custom Detection Rules' `
        -Text "Select the rules to create (Table 6 of the document). Rules are created $(if ($Disabled) {'disabled'} else {'enabled'}), alert only, without automatic actions. Table 9 step 5 recommends rules 1, 3 and 4 first." `
        -Items $items -Columns @('No', 'Rule', 'ATT&CK v20.1', 'Table', 'Frequency', 'Severity') -PreSelect { param($i) $RuleNumbers -contains $i.No }
    if ($pick.Cancelled) { Write-CTLog 'Rule selection cancelled. Nothing was changed.' Warn; Disconnect-MgGraph | Out-Null; try { Stop-Transcript | Out-Null } catch {}; return }
    $Selected = @($pick.Selected | ForEach-Object { $_.__r })
}
if ($Selected.Count -eq 0) { Write-CTLog 'No rule selected. Nothing to do.' Warn; Disconnect-MgGraph | Out-Null; try { Stop-Transcript | Out-Null } catch {}; return }
Write-CTLog ("Rules selected: {0}" -f (($Selected | ForEach-Object { $_.No }) -join ', ')) Ok
$Values = @{}
function Test-CTSelected { param([int]$No) [bool]($Selected | Where-Object { $_.No -eq $No }) }
#endregion

#region Dialog 3: break-glass accounts (permanent Global Administrators) ------------------------
if (Test-CTSelected 1) {
    Write-CTLog 'Reading permanent Global Administrator assignments.' Step
    $candidates = New-Object System.Collections.Generic.List[object]
    $principals = @()
    $source = 'PIM'
    try {
        $sched = Get-CTGraphAll -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentSchedules?`$filter=roleDefinitionId eq '$GlobalAdminRoleId'&`$expand=principal"
        $principals = @($sched | Where-Object { $_.assignmentType -eq 'Assigned' -and $_.scheduleInfo.expiration.type -eq 'noExpiration' } | ForEach-Object { $_.principal })
    }
    catch {
        $source = 'Active assignments'
        Write-CTLog ("PIM schedules not readable ({0}). Using active role assignments; without PIM every active assignment is permanent." -f (Get-CTGraphError $_)) Warn
        $ra = Get-CTGraphAll -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$GlobalAdminRoleId'&`$expand=principal"
        $principals = @($ra | ForEach-Object { $_.principal })
    }
    foreach ($p in $principals) {
        $type = [string]$p.'@odata.type'
        if ($type -eq '#microsoft.graph.user') { $candidates.Add([pscustomobject]@{ Id = $p.id; Via = 'Direct' }) }
        elseif ($type -eq '#microsoft.graph.group') {
            try {
                $members = Get-CTGraphAll -Uri "https://graph.microsoft.com/v1.0/groups/$($p.id)/transitiveMembers/microsoft.graph.user?`$select=id"
                foreach ($m in $members) { $candidates.Add([pscustomobject]@{ Id = $m.id; Via = "Group: $($p.displayName)" }) }
            }
            catch { Write-CTLog "Members of group $($p.displayName) not readable: $(Get-CTGraphError $_)" Warn }
        }
    }
    $bgItems = @()
    foreach ($g in ($candidates | Group-Object Id)) {
        try {
            $u = Invoke-CTGraph -Uri "https://graph.microsoft.com/v1.0/users/$($g.Name)?`$select=id,displayName,userPrincipalName,accountEnabled,onPremisesSyncEnabled,userType"
            $bgItems += [pscustomobject]@{
                DisplayName = $u.displayName; UserPrincipalName = $u.userPrincipalName; ObjectId = $u.id
                Enabled = [string]$u.accountEnabled; 'Cloud only' = $(if ($u.onPremisesSyncEnabled) { 'No (synced)' } else { 'Yes' })
                'Assigned via' = (($g.Group | ForEach-Object { $_.Via }) | Select-Object -Unique) -join '; '; Source = $source
            }
        }
        catch { Write-CTLog "User $($g.Name) not readable: $(Get-CTGraphError $_)" Warn }
    }
    Write-CTLog ("{0} account(s) with a permanent Global Administrator assignment." -f $bgItems.Count) Ok

    if ($Interactive) {
        $pick = Show-CTPicker -Title "$ScriptName - Break-glass accounts" -Header 'Select Break-Glass Accounts (Rule 1)' `
            -Text 'Candidates are all users with a permanent Global Administrator assignment. Select the emergency access accounts. Their object IDs are written into rule 1. Accounts whose name suggests emergency access are preselected; check them carefully.' `
            -Items $bgItems -Columns @('DisplayName', 'UserPrincipalName', 'ObjectId', 'Enabled', 'Cloud only', 'Assigned via') `
            -PreSelect { param($i) ($BreakGlassObjectIds -contains $i.ObjectId) -or ("$($i.DisplayName) $($i.UserPrincipalName)" -match 'break.?glass|emergency|notfall|\bbg[-_]') } -Width 1100
        if ($pick.Cancelled) { $BreakGlassObjectIds = @() } else { $BreakGlassObjectIds = @($pick.Selected | ForEach-Object { $_.ObjectId }) }
    }
    else {
        $bgItems | Format-Table DisplayName, UserPrincipalName, ObjectId, 'Assigned via' -AutoSize | Out-String | Write-Host
        $BreakGlassObjectIds = @($BreakGlassObjectIds | Where-Object { $_ })
    }
    if (@($BreakGlassObjectIds).Count -eq 0) {
        Write-CTLog 'No break-glass account selected. Rule 1 is skipped.' Warn
        Add-CTResult -Rule 'CT-XDR-01' -Name 'Break-glass account sign-in' -Result 'Skipped' -Detail 'No break-glass account selected'
        $PendingActions.Add('Rule 1: run again and select the emergency access accounts.')
        $Selected = @($Selected | Where-Object { $_.No -ne 1 })
    }
    else {
        $notPermanent = @($BreakGlassObjectIds | Where-Object { $bgItems.ObjectId -notcontains $_ })
        if ($notPermanent) { Write-CTLog ("Object IDs without a permanent Global Administrator assignment: {0}" -f ($notPermanent -join ', ')) Warn }
        $Values['BREAKGLASS_IDS'] = ConvertTo-KqlList $BreakGlassObjectIds
        Write-CTLog ("Break-glass accounts: {0}" -f ($BreakGlassObjectIds -join ', ')) Ok
    }
}
#endregion

#region Dialog 4: privileged roles ------------------------------------------------------------
if (Test-CTSelected 2) {
    if ($Interactive) {
        Write-CTLog 'Reading directory role definitions.' Step
        try {
            $defs = Get-CTGraphAll -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$select=id,displayName,isBuiltIn,isPrivileged"
        }
        catch { $defs = Get-CTGraphAll -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$select=id,displayName,isBuiltIn" }
        $roleItems = @($defs | Sort-Object displayName | ForEach-Object {
                [pscustomobject]@{ Role = $_.displayName; 'Built-in' = [string]$_.isBuiltIn
                    Privileged = $(if ($_.PSObject.Properties['isPrivileged']) { [string]$_.isPrivileged } else { '' }); RoleId = $_.id } })
        $pick = Show-CTPicker -Title "$ScriptName - Privileged roles" -Header 'Select Privileged Roles (Rule 2)' `
            -Text 'Rule 2 alerts on successful sign-ins of holders of these roles from devices that are not managed and compliant. The six roles of the document are preselected. IdentityInfo.AssignedRoles must be populated in the tenant; the query test shows whether it is.' `
            -Items $roleItems -Columns @('Role', 'Built-in', 'Privileged', 'RoleId') -PreSelect { param($i) $PrivilegedRoles -contains $i.Role }
        if ($pick.Cancelled) { $PrivilegedRoles = @() } else { $PrivilegedRoles = @($pick.Selected | ForEach-Object { $_.Role }) }
    }
    if (@($PrivilegedRoles).Count -eq 0) {
        Write-CTLog 'No role selected. Rule 2 is skipped.' Warn
        Add-CTResult -Rule 'CT-XDR-02' -Name 'Administrator sign-in from a non-Contoso device' -Result 'Skipped' -Detail 'No privileged role selected'
        $PendingActions.Add('Rule 2: run again and select the privileged roles.')
        $Selected = @($Selected | Where-Object { $_.No -ne 2 })
    }
    else { $Values['PRIVILEGED_ROLES'] = ConvertTo-KqlList $PrivilegedRoles; Write-CTLog ("Privileged roles: {0}" -f ($PrivilegedRoles -join ', ')) Ok }
}
#endregion

#region Dialog 5: approved exclusion writers (rule 3) -------------------------------------------
if (Test-CTSelected 3) {
    if ($Interactive) {
        Write-CTLog 'Reading processes that wrote Defender exclusions in the last 30 days.' Step
        $seen = @()
        try {
            $seen = Invoke-CTHunting -Query @'
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey contains @"\Microsoft\Windows Defender\Exclusions"
| summarize Events = count(), Devices = dcount(DeviceId), Accounts = make_set(InitiatingProcessAccountName, 5) by InitiatingProcessFileName
| order by Devices desc
'@
        }
        catch { Write-CTLog "Advanced Hunting not readable: $(Get-CTGraphError $_)" Warn }
        $procItems = @(); $names = @()
        foreach ($s in $seen) { $names += $s.InitiatingProcessFileName
            $procItems += [pscustomobject]@{ Process = $s.InitiatingProcessFileName; Events = [string]$s.Events; Devices = [string]$s.Devices; Accounts = (@($s.Accounts) -join ', '); Source = 'Observed (30 days)' } }
        foreach ($d in $ApprovedExclusionProcesses) { if ($names -notcontains $d) { $procItems += [pscustomobject]@{ Process = $d; Events = '0'; Devices = '0'; Accounts = ''; Source = 'Document default' } } }
        $pick = Show-CTPicker -Title "$ScriptName - Approved processes" -Header 'Select Approved Exclusion Writers (Rule 3)' `
            -Text 'Selected processes are excluded from rule 3. Select only management processes that deploy approved exclusions (for example Intune or Group Policy). Leave unknown processes unselected: they are the ones the rule should report.' `
            -Items $procItems -Columns @('Process', 'Events', 'Devices', 'Accounts', 'Source') -PreSelect { param($i) $ApprovedExclusionProcesses -contains $i.Process } `
            -AllowAdd -AddColumn 'Process' -AddPrompt 'Add process'
        if (-not $pick.Cancelled) { $ApprovedExclusionProcesses = @($pick.Selected | ForEach-Object { $_.Process } | Where-Object { $_ } | Select-Object -Unique) }
    }
    $Values['APPROVED_PROCESSES'] = (ConvertTo-KqlList $ApprovedExclusionProcesses) -replace '^dynamic\(\[|\]\)$', ''
    if (-not $Values['APPROVED_PROCESSES']) { $Values['APPROVED_PROCESSES'] = '"__none__"' }
    Write-CTLog ("Approved exclusion writers: {0}" -f (($ApprovedExclusionProcesses | Where-Object { $_ }) -join ', ')) Ok
}
#endregion

#region Dialogs 6 and 7: role assigners and ActionType values ---------------------------------
if ((Test-CTSelected 4) -or (Test-CTSelected 7)) {
    if ($Interactive) {
        Write-CTLog 'Reading ActionType values from CloudAppEvents (30 days).' Step
        $atItems = @(); $seenAt = @()
        try {
            $seenAt = Invoke-CTHunting -Query @'
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType has "member to role" or ActionType has "Consent to application"
| summarize Events = count() by ActionType
'@
        }
        catch { Write-CTLog "Advanced Hunting not readable: $(Get-CTGraphError $_)" Warn }
        $known = @()
        foreach ($s in $seenAt) { $known += $s.ActionType
            $use = $(if ($s.ActionType -match 'role') { 'Rule 4' } else { 'Rule 7' })
            $atItems += [pscustomobject]@{ ActionType = $s.ActionType; Rule = $use; Events = [string]$s.Events; Source = 'Observed (30 days)' } }
        foreach ($d in $RoleActionTypes) { if ($known -notcontains $d) { $atItems += [pscustomobject]@{ ActionType = $d; Rule = 'Rule 4'; Events = '0'; Source = 'Document default' } } }
        foreach ($d in $ConsentActionTypes) { if ($known -notcontains $d) { $atItems += [pscustomobject]@{ ActionType = $d; Rule = 'Rule 7'; Events = '0'; Source = 'Document default' } } }
        if (-not (Test-CTSelected 4)) { $atItems = @($atItems | Where-Object { $_.Rule -eq 'Rule 7' }) }
        if (-not (Test-CTSelected 7)) { $atItems = @($atItems | Where-Object { $_.Rule -eq 'Rule 4' }) }
        $pick = Show-CTPicker -Title "$ScriptName - ActionType values" -Header 'Confirm ActionType Values (Rules 4 and 7)' `
            -Text 'The document asks to confirm the ActionType strings in the tenant before a rule is enabled. Observed values come from the last 30 days. Keep the document defaults selected when no event was observed yet.' `
            -Items $atItems -Columns @('ActionType', 'Rule', 'Events', 'Source') -PreSelect { param($i) $true }
        if (-not $pick.Cancelled) {
            $RoleActionTypes = @($pick.Selected | Where-Object { $_.Rule -eq 'Rule 4' } | ForEach-Object { $_.ActionType })
            $ConsentActionTypes = @($pick.Selected | Where-Object { $_.Rule -eq 'Rule 7' } | ForEach-Object { $_.ActionType })
        }
    }
    foreach ($pair in @(@(4, 'ROLE_ACTIONTYPES', $RoleActionTypes, 'Privileged role assigned outside PIM'), @(7, 'CONSENT_ACTIONTYPES', $ConsentActionTypes, 'Consent to an application by a user'))) {
        if (-not (Test-CTSelected $pair[0])) { continue }
        if (@($pair[2]).Count -eq 0) {
            Write-CTLog "No ActionType selected. Rule $($pair[0]) is skipped." Warn
            Add-CTResult -Rule ('CT-XDR-0{0}' -f $pair[0]) -Name $pair[3] -Result 'Skipped' -Detail 'No ActionType selected'
            $PendingActions.Add("Rule $($pair[0]): confirm the ActionType values and run again.")
            $Selected = @($Selected | Where-Object { $_.No -ne $pair[0] })
        }
        else { $Values[$pair[1]] = (ConvertTo-KqlList $pair[2]) -replace '^dynamic\(\[|\]\)$', '' }
    }
}

if (Test-CTSelected 4) {
    if ($Interactive) {
        Write-CTLog 'Reading actors that added role members in the last 30 days.' Step
        $actItems = @(); $seenAct = @()
        try {
            $seenAct = Invoke-CTHunting -Query @'
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType has "member to role"
| summarize Events = count(), LastSeen = max(Timestamp) by AccountDisplayName, AccountObjectId
| order by Events desc
'@
        }
        catch { Write-CTLog "Advanced Hunting not readable: $(Get-CTGraphError $_)" Warn }
        $names = @()
        foreach ($s in $seenAct) { $names += $s.AccountDisplayName
            $actItems += [pscustomobject]@{ Actor = $s.AccountDisplayName; ObjectId = $s.AccountObjectId; Events = [string]$s.Events; LastSeen = [string]$s.LastSeen; Source = 'Observed (30 days)' } }
        foreach ($d in $ApprovedRoleAssigners) { if ($names -notcontains $d) { $actItems += [pscustomobject]@{ Actor = $d; ObjectId = ''; Events = '0'; LastSeen = ''; Source = 'Document default' } } }
        $pick = Show-CTPicker -Title "$ScriptName - Approved role assigners" -Header 'Select Approved Role Assigners (Rule 4)' `
            -Text 'Selected actors are excluded from rule 4 (match on display name). Keep MS-PIM. Do not select people: a direct assignment by an administrator is exactly what the rule should report. Select only service actors such as an approved identity governance workflow.' `
            -Items $actItems -Columns @('Actor', 'ObjectId', 'Events', 'LastSeen', 'Source') -PreSelect { param($i) $ApprovedRoleAssigners -contains $i.Actor } `
            -AllowAdd -AddColumn 'Actor' -AddPrompt 'Add actor'
        if (-not $pick.Cancelled) { $ApprovedRoleAssigners = @($pick.Selected | ForEach-Object { $_.Actor } | Where-Object { $_ } | Select-Object -Unique) }
    }
    if (@($ApprovedRoleAssigners).Count -eq 0) { Write-CTLog 'No approved role assigner. PIM activations will also raise alerts.' Warn; $ApprovedRoleAssigners = @('__none__') }
    # NRT (streaming) rules reject dynamic([...]) inside has_any(): pass a plain literal list.
    $Values['APPROVED_ASSIGNERS'] = (ConvertTo-KqlList $ApprovedRoleAssigners) -replace '^dynamic\(\[|\]\)$', ''
    Write-CTLog ("Approved role assigners: {0}" -f ($ApprovedRoleAssigners -join ', ')) Ok
}
#endregion

#region Build, test and plan ------------------------------------------------------------------
Write-CTLog 'Building the rule definitions and testing every query in Advanced Hunting.' Step
$existing = @()
try { $existing = Get-CTGraphAll -Uri 'https://graph.microsoft.com/beta/security/rules/detectionRules?$select=id,displayName' }
catch { Write-CTLog "Existing rules not readable: $(Get-CTGraphError $_)" Warn }

$Plan = @()
foreach ($r in ($Selected | Sort-Object No)) {
    $ruleId = 'CT-XDR-{0:D2}' -f $r.No
    $name = '{0}-{1:D2} {2}' -f $RulePrefix, $r.No, $r.Name
    $query = $r.Query
    foreach ($k in $Values.Keys) { $query = $query.Replace("{{$k}}", $Values[$k]) }
    if ($query -match '\{\{[A-Z_]+\}\}') { Write-CTLog "$ruleId has an unresolved value ($($Matches[0])). Skipped." Error
        Add-CTResult -Rule $ruleId -Name $name -Result 'Skipped' -Detail "Unresolved value $($Matches[0])"; continue }

    $test = 'OK'
    try { $rows = Invoke-CTHunting -Query $query -Timespan 'P30D'; $test = "OK, $(@($rows).Count) result(s) in 30 days" }
    catch { $test = 'Failed: ' + (Get-CTGraphError $_) }

    $assetType = $(if ($r.Asset -eq 'device') { '#microsoft.graph.security.impactedDeviceAsset' } else { '#microsoft.graph.security.impactedUserAsset' })
    $assetId = $(if ($r.Asset -eq 'device') { 'deviceId' } else { 'accountObjectId' })
    $body = [ordered]@{
        displayName    = $name
        isEnabled      = (-not $Disabled)
        queryCondition = @{ queryText = $query }
        schedule       = @{ period = $r.Period }
        detectionAction = [ordered]@{
            alertTemplate = [ordered]@{
                title              = $name
                description        = $r.Description
                severity           = $r.Severity
                category           = $r.Category
                recommendedActions = $r.Recommended
                mitreTechniques    = @($r.Techniques)
                impactedAssets     = @(@{ '@odata.type' = $assetType; identifier = $assetId })
            }
            organizationalScope = $null
            responseActions     = @()
        }
    }
    $file = Join-Path $LogFolder ("{0}.json" -f $ruleId)
    $body | ConvertTo-Json -Depth 20 | Set-Content -Path $file -Encoding UTF8
    $exists = [bool]($existing | Where-Object { $_.displayName -eq $name })
    $Plan += [pscustomobject]@{ Rule = $ruleId; Name = $name; Frequency = $r.Frequency; Severity = $r.Severity
        Techniques = ($r.Techniques -join ', '); State = $(if ($exists) { 'Exists - skipped' } elseif ($Disabled) { 'Disabled' } else { 'Enabled, alert only' })
        QueryTest = $test; Body = $body; Exists = $exists; Fallback = $r.FallbackTechniques; Def = $r }
    $lvl = $(if ($test -like 'OK*') { 'Ok' } else { 'Error' })
    Write-CTLog ("{0}  {1}  query test: {2}" -f $ruleId, $r.Name, $test) $lvl
}

$ToCreate = @($Plan | Where-Object { -not $_.Exists -and $_.QueryTest -like 'OK*' })
foreach ($p in ($Plan | Where-Object { $_.Exists })) { Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Skipped' -Detail 'ExistsAlready' }
foreach ($p in ($Plan | Where-Object { -not $_.Exists -and $_.QueryTest -notlike 'OK*' })) {
    Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Skipped' -Detail $p.QueryTest
    $PendingActions.Add("$($p.Rule): fix the query in Advanced Hunting ($($p.QueryTest)).")
}
#endregion

#region Confirm and create ----------------------------------------------------------------------
$confirmed = $false
if ($ToCreate.Count -eq 0) { Write-CTLog 'No rule left to create.' Warn }
elseif ($Interactive) { $confirmed = Show-CTConfirm -Plan $Plan }
else {
    $Plan | Format-Table Rule, Name, Frequency, Severity, Techniques, State, QueryTest -AutoSize | Out-String -Width 250 | Write-Host
    if ($Force) { $confirmed = $true }
    else {
        try { $answer = Read-Host 'Type YES to create the rules listed above' } catch { $answer = '' }
        $confirmed = ($answer -ceq 'YES')
    }
}

if (-not $confirmed -and $ToCreate.Count -gt 0) {
    Write-CTLog 'Not confirmed. Nothing was created.' Warn
    foreach ($p in $ToCreate) { Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Skipped' -Detail 'Not confirmed' }
}
elseif ($WhatIfOnly) {
    Write-CTLog 'WhatIfOnly: definitions exported, nothing created.' Warn
    foreach ($p in $ToCreate) { Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'WhatIf' -Detail "Definition: $($p.Rule).json" }
}
else {
    foreach ($p in $ToCreate) {
        try {
            $res = Invoke-CTGraph -Method POST -Uri 'https://graph.microsoft.com/beta/security/rules/detectionRules' -Body $p.Body
            Write-CTLog "$($p.Rule) created (id $($res.id))." Ok
            Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Created' -Detail "Id $($res.id)"
        }
        catch {
            $err = Get-CTGraphError $_
            # ATT&CK v19+ IDs (T1685) may not be accepted yet; retry with the earlier ID and record both.
            if (@($p.Fallback).Count -gt 0 -and $err -match 'mitre|technique') {
                Write-CTLog "$($p.Rule): technique $($p.Techniques) not accepted. Retrying with $($p.Fallback -join ', ')." Warn
                $p.Body.detectionAction.alertTemplate.mitreTechniques = @($p.Fallback)
                $p.Body.detectionAction.alertTemplate.description += " Mapped to $($p.Fallback -join ', ') because the API does not accept $($p.Techniques) yet."
                try {
                    $res = Invoke-CTGraph -Method POST -Uri 'https://graph.microsoft.com/beta/security/rules/detectionRules' -Body $p.Body
                    Write-CTLog "$($p.Rule) created with $($p.Fallback -join ', ') (id $($res.id))." Ok
                    Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Created' -Detail "Id $($res.id); technique $($p.Fallback -join ', ') (formerly mapped)"
                    $PendingActions.Add("$($p.Rule): change the technique to $($p.Techniques) when the portal accepts it.")
                    continue
                }
                catch { $err = Get-CTGraphError $_ }
            }
            Write-CTLog "$($p.Rule) failed: $err" Error
            Add-CTResult -Rule $p.Rule -Name $p.Name -Result 'Failed' -Detail $err
        }
    }
}
#endregion

#region Report --------------------------------------------------------------------------------
$reportPath = Join-Path $LogFolder 'Results.csv'
$Results | Export-Csv -Path $reportPath -NoTypeInformation -Encoding UTF8
Write-Host ''
Write-CTLog 'Summary' Step
$Results | Sort-Object Rule | Format-Table Rule, Result, Name, Detail -AutoSize -Wrap | Out-String -Width 250 | Write-Host
$PendingActions.Add('Tune every rule for at least two weeks before you add automatic actions (Table 6). Never isolate servers through a custom rule.')
$PendingActions.Add('Run the coverage queries of Section 7 monthly and record the new rules in the heat map.')
Write-CTLog 'Pending actions' Step
$PendingActions | Select-Object -Unique | ForEach-Object { Write-Host "    - $_" }
Write-CTLog "Report: $reportPath" Info
Write-CTLog "Rule definitions and transcript: $LogFolder" Info

try { Disconnect-MgGraph | Out-Null } catch {}
try { Stop-Transcript | Out-Null } catch {}
#endregion
