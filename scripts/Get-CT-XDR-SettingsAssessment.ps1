<#
.SYNOPSIS
    Read-only assessment of Microsoft Defender XDR (security.microsoft.com) configuration
    against Microsoft best practice, with a focus on automatic attack disruption readiness.

.DESCRIPTION
    Collects every configuration setting reachable through supported, read-only interfaces and
    compares it with Microsoft recommended values:

      1. Tenant licensing (which Defender workloads are present)
      2. Microsoft Secure Score controls (Microsoft's own best-practice baseline)
      3. Defender for Endpoint posture via Advanced Hunting
         (onboarding, sensor health, Sense version, device groups, secure configuration, ASR rules)
      4. Workload signal coverage (Endpoint, Office 365, Identity, Cloud Apps, Entra sign-ins)
      5. Defender for Identity sensors and health issues
      6. Custom detection rules (incl. MITRE ATT&CK technique coverage)
      7. Intune endpoint security policies (export + assignment check)
      8. Defender for Office 365 / EOP policies vs. Microsoft "Standard" preset values,
         mailbox auditing (attack disruption prerequisite), DKIM / DMARC, mail-flow bypasses
      9. Microsoft Purview alert policies shown in Defender (optional, -IncludeAlertPolicies)
     10. Entra ID controls that attack disruption and admin access depend on
         (Conditional Access, privileged roles, break-glass accounts, authentication methods)
     11. A manual checklist for portal settings that have no public read API

    The script NEVER changes anything. It only issues GET requests, Advanced Hunting queries
    and Get-* Exchange Online cmdlets.

    Out of scope by design: remediation, risky users, vulnerabilities / software updates,
    incidents, Microsoft Sentinel, Microsoft Purview data security, Defender EASM.

.OUTPUTS
    <OutputPath>\CT-XDR-SettingsAssessment.xlsx
                                    Excel workbook (built with the ImportExcel module; Excel itself is not needed):
          Summary             management view: verdict, 12 KPI tiles, four charts (checks by status, results by
                              area, open findings by severity, attack disruption checks by status), attack
                              disruption gaps, other failed High-severity checks and the assessed areas
          Attack Disruption   every check that automatic attack disruption depends on (focus of the review)
          Licences, Secure Score, Signal Coverage, Endpoint, Cloud Apps, Identity, Custom Detections,
          Intune, Office 365, Alert Policies (only with -IncludeAlertPolicies), Entra ID, Manual Checks
                              one tab per area; Fail/Warning rows shaded orange; tab orange = findings,
                              grey = could not be assessed
          Collection Errors   settings that could not be read (licence, role or consent missing)
          All Findings        one row per check (Status: Pass / Fail / Warning / Info / Manual / Error)
    <OutputPath>\Findings.json      All checks as JSON (automation, comparison of runs)
    <OutputPath>\Findings.csv       Only if ImportExcel is not available (fallback for the workbook)
    <OutputPath>\Raw\*.json|csv     Raw configuration exports (for offline analysis)
    <OutputPath>\Transcript.log     Run log
    <OutputPath>.zip                Everything above, zipped - please send this file back

.PARAMETER TenantId
    Tenant ID or primary domain (for example contoso.onmicrosoft.com).

.PARAMETER OutputPath
    Folder for the results. Default: .\CT-XDR-Assessment_<yyyyMMdd-HHmm>

.PARAMETER ClientId / CertificateThumbprint
    Optional app-only authentication for Microsoft Graph (application permissions with the same
    names as the delegated scopes listed below). Exchange Online still signs in interactively
    unless -ExchangeAppAuth is used with the same app.

.PARAMETER SkipExchange
    Skip Defender for Office 365 / Exchange Online checks.

.PARAMETER IncludeAlertPolicies
    Also connect to Security & Compliance PowerShell and read alert policies.

.PARAMETER MailboxSampleSize
    Number of user mailboxes to sample for mailbox auditing settings (default 500, 0 = skip).

.PARAMETER AcceptDisclaimer
    Accepts the disclaimer without the window "CT-XDR Settings Assessment - Disclaimer". Required for unattended
    (non-interactive) runs. Without it, every run starts with the disclaimer (window or console ACCEPT);
    nothing is installed, read or changed before it is accepted, and a declined disclaimer ends the run
    with exit code 2.

.NOTES
    Requirements
      - Windows PowerShell 5.1 or PowerShell 7.x
      - Modules: Microsoft.Graph.Authentication (2.x), ExchangeOnlineManagement (3.x), ImportExcel
          Install-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement -Scope CurrentUser
          (ImportExcel is installed automatically for the current user if missing)
      - Account: Global Reader + Security Reader (or Security Administrator).
        Exchange Online: View-Only Organization Management (included in Global Reader).
      - Delegated Microsoft Graph scopes requested (all read-only; admin consent may be needed once
        for the "Microsoft Graph Command Line Tools" app):
          Directory.Read.All, Policy.Read.All, RoleManagement.Read.Directory, AuditLog.Read.All,
          UserAuthenticationMethod.Read.All, SecurityEvents.Read.All, ThreatHunting.Read.All,
          SecurityIdentitiesHealth.Read.All, SecurityIdentitiesSensors.Read.All,
          CustomDetection.Read.All, DeviceManagementConfiguration.Read.All
    Runtime: typically 3-10 minutes.
    Version: 1.2.0 (2026-12-16) - disclaimer window at the start of every run and -AcceptDisclaimer; 1.1.0 (2026-12-14) - Excel workbook replaces Report.html and Findings.csv; 1.0.2: Exchange Online now connects before Microsoft Graph (MSAL assembly conflict); 1.0.1: loop variable $p overwrote the finding prefix $P; clearer 403 hints
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ("CT-XDR-Assessment_{0}" -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [string]$ExchangeOrganization,
    [switch]$ExchangeAppAuth,
    [switch]$SkipExchange,
    [switch]$SkipIntune,
    [switch]$SkipHunting,
    [switch]$IncludeAlertPolicies,
    [int]$MailboxSampleSize = 500,
    [switch]$AcceptDisclaimer
)

# Copyright (c) 2026 Daniel Metzger. All rights reserved. Provided "as is" - see the disclaimer below.

# ============================================================
#region  DISCLAIMER (shown at every start; must be accepted before anything is installed, read or changed)
# ============================================================
$script:DisclaimerScript  = 'Get-CT-XDR-SettingsAssessment.ps1'
$script:DisclaimerVersion = '1.2.0'
$script:DisclaimerTitle   = 'CT-XDR Settings Assessment - Disclaimer'
$script:Author            = 'Daniel Metzger'
$script:CopyrightText     = 'Copyright (c) 2026 Daniel Metzger. All rights reserved.'
$script:DisclaimerText    = @(
    'This script is provided "as is", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose and non-infringement.'
    'It is a sample that was designed and tested for specific environments and may not suit every configuration. It is not an official product and is not supported under any standard support program or service.'
    'The author shall not be liable for any claim, damage, data loss, service disruption, unintended policy enforcement or other liability arising from the use of, or the inability to use, this script.'
    'The script only reads the tenant configuration and changes nothing. Run it with an account that has only the read permissions it needs, and obtain the required approvals before you run it.'
    'The output contains configuration details and can contain personal data. The operator is solely responsible for storing and sharing it according to the applicable security and data protection rules.'
    'Use of this script is at your own risk. By accepting, you confirm that you have read and understood this disclaimer.'
)

function Test-DisclaimerHost {
    # False for scheduled tasks, services and "powershell -NonInteractive": no prompt can be answered there.
    if (-not [Environment]::UserInteractive) { return $false }
    foreach ($arg in [Environment]::GetCommandLineArgs()) { if ("$arg" -match '^-noni') { return $false } }
    return $true
}

function Test-DisclaimerAcceptedByParent {
    # A clean-process restart of this script (same parameters) does not show the disclaimer a second time.
    $mark = "$env:CT_DISCLAIMER_ACCEPTED"
    if (-not $mark) { return $false }
    $parts = $mark.Split('|')
    if ($parts.Count -ne 2 -or $parts[0] -ne $script:DisclaimerScript) { return $false }
    $parentId = $null
    try { $parentId = (Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop).ParentProcessId } catch {
        try { $parentId = (Get-Process -Id $PID -ErrorAction Stop).Parent.Id } catch { $parentId = $null }
    }
    return ($null -ne $parentId -and "$parentId" -eq $parts[1])
}

function Show-DisclaimerDialog {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $form = New-Object System.Windows.Forms.Form
    $form.Text            = $script:DisclaimerTitle
    $form.Size            = New-Object System.Drawing.Size(760, 540)
    $form.StartPosition   = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox     = $false
    $form.MinimizeBox     = $false
    $form.TopMost         = $true
    $form.Font            = New-Object System.Drawing.Font('Segoe UI', 9)

    $title = New-Object System.Windows.Forms.Label
    $title.Text     = ("{0}   Version {1}" -f $script:DisclaimerScript, $script:DisclaimerVersion)
    $title.Font     = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $title.Location = New-Object System.Drawing.Point(16, 14)
    $title.Size     = New-Object System.Drawing.Size(710, 26)
    $form.Controls.Add($title)

    $copy = New-Object System.Windows.Forms.Label
    $copy.Text     = ("Author: {0}`r`n{1}" -f $script:Author, $script:CopyrightText)
    $copy.Location = New-Object System.Drawing.Point(16, 44)
    $copy.Size     = New-Object System.Drawing.Size(710, 40)
    $form.Controls.Add($copy)

    $txt = New-Object System.Windows.Forms.TextBox
    $txt.Multiline  = $true
    $txt.ReadOnly   = $true
    $txt.WordWrap   = $true
    $txt.ScrollBars = 'Vertical'
    $txt.BackColor  = [System.Drawing.SystemColors]::Window
    $txt.Location   = New-Object System.Drawing.Point(16, 90)
    $txt.Size       = New-Object System.Drawing.Size(710, 300)
    $txt.Text       = "DISCLAIMER`r`n`r`n" + ($script:DisclaimerText -join "`r`n`r`n")
    $form.Controls.Add($txt)

    $chk = New-Object System.Windows.Forms.CheckBox
    $chk.Text     = 'I have read and accept the disclaimer'
    $chk.Location = New-Object System.Drawing.Point(16, 402)
    $chk.Size     = New-Object System.Drawing.Size(500, 24)
    $form.Controls.Add($chk)

    $btnAccept = New-Object System.Windows.Forms.Button
    $btnAccept.Text         = 'Accept'
    $btnAccept.Location     = New-Object System.Drawing.Point(536, 446)
    $btnAccept.Size         = New-Object System.Drawing.Size(92, 30)
    $btnAccept.Enabled      = $false
    $btnAccept.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Controls.Add($btnAccept)

    $btnDecline = New-Object System.Windows.Forms.Button
    $btnDecline.Text         = 'Decline'
    $btnDecline.Location     = New-Object System.Drawing.Point(636, 446)
    $btnDecline.Size         = New-Object System.Drawing.Size(90, 30)
    $btnDecline.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.CancelButton       = $btnDecline
    $form.Controls.Add($btnDecline)

    $chk.Add_CheckedChanged({ $btnAccept.Enabled = $chk.Checked })
    $form.Add_Shown({ $form.Activate(); $chk.Focus() | Out-Null })

    $result = $form.ShowDialog()
    $form.Dispose()
    return ($result -eq [System.Windows.Forms.DialogResult]::OK)
}

function Confirm-Disclaimer {
    # Every run starts with the disclaimer. Nothing is installed, read or changed before it is accepted.
    Write-Host ''
    Write-Host ("  {0}  Author: {1}" -f $script:CopyrightText, $script:Author) -ForegroundColor Gray
    if ($AcceptDisclaimer) { Write-Host '  Disclaimer accepted with -AcceptDisclaimer.' -ForegroundColor Gray; return $true }
    if (Test-DisclaimerAcceptedByParent) { Write-Host '  Disclaimer already accepted (clean-process restart).' -ForegroundColor Gray; return $true }
    $interactive = Test-DisclaimerHost
    if ($interactive -and $env:OS -eq 'Windows_NT') {
        try {
            $ok = Show-DisclaimerDialog
            Write-Host ("  Disclaimer {0} in the dialog." -f $(if ($ok) { 'accepted' } else { 'declined' })) -ForegroundColor $(if ($ok) { 'Gray' } else { 'Yellow' })
            return $ok
        } catch {
            Write-Host ("  Disclaimer window could not be shown ({0}) - using the console instead." -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
    if (-not $interactive) {
        Write-Host '  Non-interactive session: the disclaimer cannot be shown. Read the disclaimer in the script help (Get-Help -Full) and pass -AcceptDisclaimer.' -ForegroundColor Yellow
        return $false
    }
    Write-Host ''
    Write-Host '  DISCLAIMER' -ForegroundColor Yellow
    foreach ($p in $script:DisclaimerText) { Write-Host ("  {0}" -f $p) -ForegroundColor Yellow; Write-Host '' }
    try { $answer = Read-Host '  Type ACCEPT to accept the disclaimer and continue' } catch { return $false }
    return ($answer -ceq 'ACCEPT')
}

# Disclaimer first: exit code 2 when it is not accepted.
if (Confirm-Disclaimer) {
    $env:CT_DISCLAIMER_ACCEPTED = '{0}|{1}' -f $script:DisclaimerScript, $PID
} else {
    Write-Host ''
    Write-Host '  STOPPED: Disclaimer not accepted - nothing was installed, read or changed.' -ForegroundColor Yellow
    exit 2
}
#endregion


Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$script:ScriptVersion  = '1.2.0'
$script:Graph          = 'https://graph.microsoft.com'
$script:Findings       = New-Object System.Collections.Generic.List[object]
$script:Counters       = @{}
$script:Licenses       = @{}

#region ---------------------------------------------------------------- Helpers
function Write-Section { param([string]$Text) Write-Host ''; Write-Host ("=== {0} ===" -f $Text) -ForegroundColor Cyan }

function Format-Value {
    param($Value)
    if ($null -eq $Value) { return '(not set)' }
    if ($Value -is [string]) { if ($Value -eq '') { return '(empty)' } else { return $Value } }
    if ($Value -is [bool])   { return $Value.ToString() }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value | ForEach-Object { if ($null -ne $_) { $_.ToString() } })
        if ($items.Count -eq 0) { return '(empty)' }
        return ($items -join '; ')
    }
    return $Value.ToString()
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Prefix,
        [Parameter(Mandatory)][string]$Workload,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Check,
        $Current,
        $Expected,
        [Parameter(Mandatory)][ValidateSet('Pass','Fail','Warning','Info','Manual','Error')][string]$Status,
        [ValidateSet('High','Medium','Low','Info')][string]$Severity = 'Medium',
        [ValidateSet('Yes','No')][string]$AttackDisruption = 'No',
        [string]$Object = '',
        [string]$PortalPath = '',
        [string]$Reference = '',
        [string]$Notes = ''
    )
    if (-not $script:Counters.ContainsKey($Prefix)) { $script:Counters[$Prefix] = 0 }
    $script:Counters[$Prefix]++
    $script:Findings.Add([PSCustomObject][ordered]@{
        Id               = ('{0}-{1:D3}' -f $Prefix, $script:Counters[$Prefix])
        Workload         = $Workload
        Category         = $Category
        Check            = $Check
        Object           = $Object
        CurrentValue     = (Format-Value $Current)
        ExpectedValue    = (Format-Value $Expected)
        Status           = $Status
        Severity         = $Severity
        AttackDisruption = $AttackDisruption
        PortalPath       = $PortalPath
        Reference        = $Reference
        Notes            = $Notes
    })
}

function Add-ErrorFinding {
    param([string]$Prefix, [string]$Workload, [string]$What, $ErrorRecord)
    $msg = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception.Message } else { "$ErrorRecord" }
    if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
    if ([string]::IsNullOrWhiteSpace($Prefix)) { $Prefix = 'GEN' }
    $hint = 'Usually a missing licence, role or consent. The remaining checks continue.'
    if ($msg -match 'Forbidden|403') {
        $hint = '403 Forbidden: (1) the Graph scope was not consented - compare (Get-MgContext).Scopes with the scopes in the script header; ' +
                '(2) the signed-in account lacks a Defender XDR / Entra security role (Security Reader or higher; for Defender for Identity also an MDI role or Unified RBAC permission); ' +
                '(3) the workload is not licensed or not provisioned in this tenant (e.g. no Defender for Identity workspace). The remaining checks continue.'
    } elseif ($msg -match 'Microsoft\.Identity\.Client|assembly|MSAL version conflict') {
        $hint = 'Authentication library (MSAL) conflict between Microsoft Graph and ExchangeOnlineManagement. Run the script in a NEW PowerShell window (the script connects Exchange first). If it persists, update both modules: Update-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement. Office 365 checks were skipped; the remaining checks continue.'
    } elseif ($msg -match 'Unauthorized|401') {
        $hint = '401 Unauthorized: token missing the required scope or tenant mismatch. Disconnect-MgGraph and run again. The remaining checks continue.'
    }
    Write-Warning ("{0}: {1}" -f $What, $msg)
    Add-Finding -Prefix $Prefix -Workload $Workload -Category 'Collection' -Check ("Could not read: {0}" -f $What) `
        -Current $msg -Expected 'Readable' -Status 'Error' -Severity 'Info' -Notes $hint
}

function Save-Raw {
    param([string]$Name, $Data, [switch]$Csv)
    $safe = ($Name -replace '[^A-Za-z0-9_\-]', '_')
    try {
        if ($Csv) {
            @($Data) | Export-Csv -Path (Join-Path $script:RawPath "$safe.csv") -NoTypeInformation -Encoding UTF8
        } else {
            $Data | ConvertTo-Json -Depth 25 | Out-File -FilePath (Join-Path $script:RawPath "$safe.json") -Encoding utf8
        }
    } catch { Write-Warning "Could not save raw export $Name : $($_.Exception.Message)" }
}

function Invoke-GraphGet {
    <# GET with automatic paging. Returns the item array for collections, the object otherwise. #>
    param([Parameter(Mandatory)][string]$Uri, [int]$MaxPages = 200)
    $items = New-Object System.Collections.Generic.List[object]
    $next  = if ($Uri -like 'https://*') { $Uri } else { "$script:Graph/$Uri" }
    $page  = 0
    do {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        if ($null -eq $resp.PSObject.Properties['value']) { return $resp }
        foreach ($i in @($resp.value)) { $items.Add($i) }
        $next = $resp.'@odata.nextLink'
        $page++
    } while ($next -and $page -lt $MaxPages)
    return ,($items.ToArray())
}

function Invoke-Hunting {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Query)
    $body = @{ Query = $Query } | ConvertTo-Json -Depth 3
    $resp = Invoke-MgGraphRequest -Method POST -Uri "$script:Graph/v1.0/security/runHuntingQuery" `
                -Body $body -ContentType 'application/json' -OutputType PSObject
    $rows = @($resp.results)
    Save-Raw -Name "Hunting_$Name" -Data $rows -Csv
    return ,$rows
}

function Test-Expected {
    <# Compares a value with an expectation. Ops: eq, in, ge, le, range, empty, true, false #>
    param($Value, [string]$Op, $Expected)
    switch ($Op) {
        'eq'    { return ("$Value" -eq "$Expected") }
        'in'    { return (@($Expected | ForEach-Object { "$_" }) -contains "$Value") }
        'ge'    { if ($null -eq $Value -or "$Value" -eq '') { return $false }; return ([double]$Value -ge [double]$Expected) }
        'le'    { if ($null -eq $Value -or "$Value" -eq '') { return $false }; return ([double]$Value -le [double]$Expected) }
        'range' { if ($null -eq $Value -or "$Value" -eq '') { return $false }; return ([double]$Value -ge [double]$Expected[0] -and [double]$Value -le [double]$Expected[1]) }
        'empty' { return ($null -eq $Value -or @($Value | Where-Object { "$_" -ne '' }).Count -eq 0) }
        'true'  { return ($Value -eq $true) }
        'false' { return ($Value -eq $false) }
        default { return $false }
    }
}

function Get-ExpectedText {
    param([string]$Op, $Expected)
    switch ($Op) {
        'eq'    { return "$Expected" }
        'in'    { return ('one of: ' + (@($Expected) -join ', ')) }
        'ge'    { return ">= $Expected" }
        'le'    { return "<= $Expected" }
        'range' { return ('{0} - {1}' -f $Expected[0], $Expected[1]) }
        'empty' { return '(empty)' }
        'true'  { return 'True' }
        'false' { return 'False' }
    }
}

function Get-Pct { param([double]$Part, [double]$Total) if ($Total -le 0) { return 0 } return [math]::Round(100 * $Part / $Total, 1) }

# Well-known IDs
$RoleIds = [ordered]@{
    'Global Administrator'                  = '62e90394-69f5-4237-9190-012177145e10'
    'Privileged Role Administrator'         = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
    'Privileged Authentication Administrator' = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'
    'Security Administrator'                = '194ae4cb-b126-40b2-bd5b-6091b380977d'
    'Security Operator'                     = '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f'
    'Conditional Access Administrator'      = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'
    'Exchange Administrator'                = '29232cdf-9323-42fd-ade2-1d097af3e4de'
    'SharePoint Administrator'              = 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'
    'User Administrator'                    = 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    'Application Administrator'             = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'
    'Cloud Application Administrator'       = '158c047a-c907-4556-b7ef-446551a6b5f7'
    'Hybrid Identity Administrator'         = '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2'
    'Intune Administrator'                  = '3a2c62db-5318-420d-8d74-23affee5d9d5'
}
$GlobalAdminRoleId     = $RoleIds['Global Administrator']
$PhishResistantStrength = '00000000-0000-0000-0000-000000000004'

$Ref = @{
    Disruption  = 'https://learn.microsoft.com/defender-xdr/configure-attack-disruption'
    Exclusions  = 'https://learn.microsoft.com/defender-xdr/automatic-attack-disruption-exclusions'
    MdeAdv      = 'https://learn.microsoft.com/defender-endpoint/advanced-features'
    MdeGroups   = 'https://learn.microsoft.com/defender-endpoint/machine-groups'
    MdeAuto     = 'https://learn.microsoft.com/defender-endpoint/automation-levels'
    MdeDisc     = 'https://learn.microsoft.com/defender-endpoint/configure-device-discovery'
    Asr         = 'https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference'
    Sca         = 'https://learn.microsoft.com/defender-vulnerability-management/tvm-security-recommendation'
    SecureScore = 'https://learn.microsoft.com/defender-xdr/microsoft-secure-score'
    MdoRec      = 'https://learn.microsoft.com/defender-office-365/recommended-settings-for-eop-and-office365'
    MdoPreset   = 'https://learn.microsoft.com/defender-office-365/preset-security-policies'
    MbxAudit    = 'https://learn.microsoft.com/purview/audit-mailboxes'
    Dkim        = 'https://learn.microsoft.com/defender-office-365/email-authentication-dkim-configure'
    Dmarc       = 'https://learn.microsoft.com/defender-office-365/email-authentication-dmarc-configure'
    MdiHealth   = 'https://learn.microsoft.com/defender-for-identity/health-alerts'
    MdiAction   = 'https://learn.microsoft.com/defender-for-identity/manage-action-accounts'
    MdaM365     = 'https://learn.microsoft.com/defender-cloud-apps/protect-office-365'
    Custom      = 'https://learn.microsoft.com/defender-xdr/custom-detection-rules'
    BreakGlass  = 'https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access'
    CaPlan      = 'https://learn.microsoft.com/entra/identity/conditional-access/plan-conditional-access'
    Pim         = 'https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-deployment-plan'
    AuthStr     = 'https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths'
    Urbac       = 'https://learn.microsoft.com/defender-xdr/manage-rbac'
    Critical    = 'https://learn.microsoft.com/security-exposure-management/critical-asset-management'
    AlertPol    = 'https://learn.microsoft.com/purview/alert-policies'
}
#endregion

#region ---------------------------------------------------------------- Start
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$script:RawPath = Join-Path $OutputPath 'Raw'
New-Item -ItemType Directory -Path $script:RawPath -Force | Out-Null
try { Start-Transcript -Path (Join-Path $OutputPath 'Transcript.log') -Force | Out-Null } catch { }

Write-Host "Defender XDR settings assessment v$script:ScriptVersion (read-only)" -ForegroundColor Green
Write-Host "Output: $OutputPath"

$requiredModules = @('Microsoft.Graph.Authentication')
if (-not $SkipExchange) { $requiredModules += 'ExchangeOnlineManagement' }
foreach ($m in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        throw "Module '$m' is missing. Install with: Install-Module $m -Scope CurrentUser"
    }
}
# ImportExcel writes the Excel workbook (no Excel installation needed; workstation only, the tenant is not touched).
# Without it the results are written to Findings.csv instead.
$script:ExcelModuleReady = $false
$script:SecureScorePct   = $null
if (-not (Get-Module -ListAvailable -Name 'ImportExcel')) {
    Write-Host 'Installing module ImportExcel for the current user (needed for the Excel workbook)...' -ForegroundColor Yellow
    try { Install-Module -Name 'ImportExcel' -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop }
    catch { Write-Warning ("ImportExcel could not be installed ({0}). Results will be written to Findings.csv instead of the workbook." -f $_.Exception.Message) }
}
if (Get-Module -ListAvailable -Name 'ImportExcel') { $script:ExcelModuleReady = $true }
# Exchange Online MUST be loaded and connected BEFORE Microsoft Graph. Both modules ship their own
# Microsoft.Identity.Client.dll (MSAL); a .NET process can load only one version. Whichever module loads
# first wins - EXO needs the newer one, so it goes first. If Graph was already loaded in this PowerShell
# session (e.g. a previous run), EXO cannot load: open a NEW PowerShell window and run the script again.
$script:ExoConnected = $false
$script:ExoError     = $null
if (-not $SkipExchange) {
    Write-Section 'Connecting to Exchange Online'
    if (Get-Module -Name 'Microsoft.Graph.Authentication') {
        $script:ExoError = 'Microsoft Graph is already loaded in this PowerShell session, so Exchange Online cannot load its own authentication library (MSAL version conflict). Close this window, open a NEW PowerShell session and run the script again.'
        Write-Warning $script:ExoError
    } else {
        try {
            Import-Module ExchangeOnlineManagement -ErrorAction Stop
            $ex = @{ ShowBanner = $false; ErrorAction = 'Stop' }
            if ($ExchangeAppAuth -and $ClientId -and $CertificateThumbprint) {
                $ex.AppId = $ClientId; $ex.CertificateThumbprint = $CertificateThumbprint
                $ex.Organization = $(if ($ExchangeOrganization) { $ExchangeOrganization } else { $TenantId })
            }
            Connect-ExchangeOnline @ex | Out-Null
            $script:ExoConnected = $true
            Write-Host 'Connected to Exchange Online'
        } catch {
            $script:ExoError = $_
            Write-Warning ("Connect-ExchangeOnline: {0}" -f $_.Exception.Message)
        }
    }
}

Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

$scopes = @(
    'Directory.Read.All','Policy.Read.All','RoleManagement.Read.Directory','AuditLog.Read.All',
    'UserAuthenticationMethod.Read.All','SecurityEvents.Read.All','ThreatHunting.Read.All',
    'SecurityIdentitiesHealth.Read.All','SecurityIdentitiesSensors.Read.All',
    'CustomDetection.Read.All','DeviceManagementConfiguration.Read.All'
)
Write-Section 'Connecting to Microsoft Graph'
$cn = @{ NoWelcome = $true; ContextScope = 'Process' }
if ($TenantId) { $cn.TenantId = $TenantId }
if ($ClientId -and $CertificateThumbprint) { $cn.ClientId = $ClientId; $cn.CertificateThumbprint = $CertificateThumbprint }
else { $cn.Scopes = $scopes }
Connect-MgGraph @cn | Out-Null
$ctx = Get-MgContext
$script:Operator     = $(if ($ctx.Account) { "$($ctx.Account)" } else { "$($ctx.AppName)" })
$script:TenantIdText = "$($ctx.TenantId)"
Write-Host ("Connected as {0} to tenant {1}" -f $(if ($ctx.Account) { $ctx.Account } else { $ctx.AppName }), $ctx.TenantId)
if ($ctx.Scopes) {
    $missing = @($scopes | Where-Object { $ctx.Scopes -notcontains $_ })
    if ($missing.Count -gt 0) { Write-Warning ("Scopes not granted (related checks will report Error): {0}" -f ($missing -join ', ')) }
}
#endregion

#region ---------------------------------------------------------------- 1. Tenant and licences
Write-Section '1. Tenant and licences'
$P = 'LIC'
try {
    $org = Invoke-GraphGet 'v1.0/organization'
    Save-Raw 'Organization' $org
    $skus = Invoke-GraphGet 'v1.0/subscribedSkus'
    Save-Raw 'SubscribedSkus' $skus
    $plans = @($skus | Where-Object { $_.capabilityStatus -eq 'Enabled' } | ForEach-Object { $_.servicePlans } |
               Where-Object { $_.provisioningStatus -ne 'Disabled' } | ForEach-Object { $_.servicePlanName }) | Sort-Object -Unique
    $map = [ordered]@{
        'Defender for Endpoint P2'   = @('WINDEFATP')
        'Defender for Endpoint P1'   = @('MDE_LITE')
        'Defender for Office 365 P1' = @('ATP_ENTERPRISE')
        'Defender for Office 365 P2' = @('THREAT_INTELLIGENCE')
        'Defender for Identity'      = @('ATA')
        'Defender for Cloud Apps'    = @('ADALLOM_S_STANDALONE')
        'Entra ID P1'                = @('AAD_PREMIUM')
        'Entra ID P2'                = @('AAD_PREMIUM_P2')
        'Intune'                     = @('INTUNE_A')
        'Defender Vulnerability Mgmt add-on' = @('TVM_PREMIUM_1')
    }
    foreach ($k in $map.Keys) {
        $has = @($map[$k] | Where-Object { $plans -contains $_ }).Count -gt 0
        $script:Licenses[$k] = $has
        Add-Finding -Prefix $P -Workload 'Tenant' -Category 'Licensing' -Check "Service plan present: $k" `
            -Current $has -Expected 'Information' -Status 'Info' -Severity 'Info' -AttackDisruption 'Yes' `
            -Reference $Ref.Disruption -Notes 'Attack disruption uses every deployed Defender workload; the wider the deployment, the greater the coverage.'
    }
    Add-Finding -Prefix $P -Workload 'Tenant' -Category 'Tenant' -Check 'Tenant name' -Current (@($org)[0].displayName) -Expected 'Information' -Status 'Info' -Severity 'Info'
} catch { Add-ErrorFinding $P 'Tenant' 'organization / subscribedSkus' $_ }
#endregion

#region ---------------------------------------------------------------- 2. Secure Score
Write-Section '2. Microsoft Secure Score (best-practice controls)'
$P = 'SSC'
try {
    $score = @(Invoke-GraphGet 'v1.0/security/secureScores?$top=1' -MaxPages 1)[0]
    $profiles = Invoke-GraphGet 'v1.0/security/secureScoreControlProfiles'
    Save-Raw 'SecureScore_Latest' $score
    Save-Raw 'SecureScore_ControlProfiles' $profiles
    $pct = Get-Pct $score.currentScore $score.maxScore
    $script:SecureScorePct = $pct
    Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Secure Score' -Check 'Overall Microsoft Secure Score' `
        -Current ("{0} / {1} ({2}%)" -f $score.currentScore, $score.maxScore, $pct) -Expected 'As high as possible; review every open control' `
        -Status $(if ($pct -ge 70) { 'Pass' } elseif ($pct -ge 50) { 'Warning' } else { 'Fail' }) -Severity 'Medium' `
        -PortalPath 'Exposure management > Microsoft Secure Score' -Reference $Ref.SecureScore

    $scoreByName = @{}
    foreach ($cs in @($score.controlScores)) { $scoreByName[$cs.controlName] = $cs }
    foreach ($sp in @($profiles | Where-Object { -not $_.deprecated })) {
        # Settings only: skip software update / vulnerability items (out of scope)
        if ($sp.title -match '^(Update|Upgrade|Patch)\b' -or $sp.id -match 'tvm_?(software|vuln)') { continue }
        $cs = $scoreByName[$sp.id]
        $max = [double]$sp.maxScore
        if ($null -eq $cs) {
            $status = 'Info'; $cur = 'Not assessed in tenant'
        } else {
            $val = [double]$cs.score
            $cur = ("{0} / {1}" -f $val, $max)
            if ($max -le 0)           { $status = 'Info' }
            elseif ($val -ge $max)    { $status = 'Pass' }
            elseif ($val -gt 0)       { $status = 'Warning' }
            else                      { $status = 'Fail' }
        }
        $sev = if ($max -ge 8) { 'High' } elseif ($max -ge 4) { 'Medium' } else { 'Low' }
        $notes = ''
        if ($sp.remediation) { $notes = ($sp.remediation -replace '<[^>]+>', ' ' -replace '\s+', ' ').Trim(); if ($notes.Length -gt 500) { $notes = $notes.Substring(0, 500) + '...' } }
        Add-Finding -Prefix $P -Workload ("Secure Score - {0}" -f $sp.service) -Category $sp.controlCategory -Check $sp.title `
            -Object $sp.id -Current $cur -Expected 'Full points (control implemented)' -Status $status -Severity $sev `
            -PortalPath $sp.actionUrl -Reference $Ref.SecureScore -Notes $notes
    }
} catch { Add-ErrorFinding $P 'Defender XDR' 'Secure Score' $_ }
#endregion

#region ---------------------------------------------------------------- 3/4. Advanced Hunting (MDE posture, signal coverage)
if (-not $SkipHunting) {
    Write-Section '3. Workload signal coverage (Advanced Hunting)'
    $P = 'SIG'
    $tables = [ordered]@{
        'Defender for Endpoint (DeviceInfo)'                 = 'DeviceInfo'
        'Defender for Office 365 (EmailEvents)'              = 'EmailEvents'
        'Defender for Identity (IdentityDirectoryEvents)'    = 'IdentityDirectoryEvents'
        'Defender for Identity (IdentityLogonEvents)'        = 'IdentityLogonEvents'
        'Defender for Cloud Apps (CloudAppEvents)'           = 'CloudAppEvents'
        'Entra ID sign-ins (EntraIdSignInEvents)'            = 'EntraIdSignInEvents'
    }
    $signal = @{}
    foreach ($k in $tables.Keys) {
        $t = $tables[$k]
        try {
            $r = Invoke-Hunting -Name "Signal_$t" -Query "$t | where Timestamp > ago(7d) | summarize Events = count()"
            $n = [int64]@($r)[0].Events
            $signal[$t] = $n
            Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Signal coverage' -Check "Data received in last 7 days: $k" `
                -Current ("{0:N0} events" -f $n) -Expected '> 0 events' -Status $(if ($n -gt 0) { 'Pass' } else { 'Fail' }) `
                -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.Disruption `
                -Notes 'No data means the workload is not deployed or not connected; attack disruption cannot use or act through it.'
        } catch {
            if ($t -eq 'EntraIdSignInEvents') {
                try {
                    $r = Invoke-Hunting -Name 'Signal_AADSignInEventsBeta' -Query 'AADSignInEventsBeta | where Timestamp > ago(7d) | summarize Events = count()'
                    $n = [int64]@($r)[0].Events
                    Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Signal coverage' -Check 'Data received in last 7 days: Entra ID sign-ins (AADSignInEventsBeta)' `
                        -Current ("{0:N0} events" -f $n) -Expected '> 0 events' -Status $(if ($n -gt 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -AttackDisruption 'Yes'
                    continue
                } catch { }
            }
            Add-ErrorFinding $P 'Defender XDR' "Advanced Hunting table $t" $_
        }
    }

    Write-Section '4. Defender for Endpoint posture (Advanced Hunting)'
    $P = 'MDE'
    # 4a Onboarding, sensor health, Sense client version (Contain User requires >= 10.8470)
    try {
        $q = @'
DeviceInfo
| where Timestamp > ago(7d)
| summarize arg_max(Timestamp, *) by DeviceId
| extend SenseMinor = toint(split(ClientVersion, ".")[1])
| summarize Devices = count(),
    Onboarded = countif(OnboardingStatus == "Onboarded"),
    CanBeOnboarded = countif(OnboardingStatus == "Can be onboarded"),
    Unsupported = countif(OnboardingStatus == "Unsupported"),
    InsufficientInfo = countif(OnboardingStatus == "Insufficient info"),
    SensorActive = countif(OnboardingStatus == "Onboarded" and SensorHealthState == "Active"),
    SensorNotActive = countif(OnboardingStatus == "Onboarded" and SensorHealthState != "Active"),
    WinOnboarded = countif(OnboardingStatus == "Onboarded" and OSPlatform startswith "Windows"),
    WinBelowMinSense = countif(OnboardingStatus == "Onboarded" and OSPlatform startswith "Windows" and isnotnull(SenseMinor) and SenseMinor < 8470)
  by OSPlatform, DeviceType
'@
        $rows = Invoke-Hunting -Name 'MDE_DeviceInventory' -Query $q
        $sum = @{}
        foreach ($c in 'Devices','Onboarded','CanBeOnboarded','Unsupported','InsufficientInfo','SensorActive','SensorNotActive','WinOnboarded','WinBelowMinSense') {
            $sum[$c] = [int](@($rows | Measure-Object -Property $c -Sum).Sum)
        }
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Deployment' -Check 'Devices onboarded (seen in last 7 days)' `
            -Current ("{0} of {1} discovered devices" -f $sum.Onboarded, $sum.Devices) -Expected 'All supported devices onboarded' `
            -Status 'Info' -Severity 'Info' -AttackDisruption 'Yes' -PortalPath 'Assets > Devices' -Reference $Ref.Disruption
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Deployment' -Check "Discovered devices that 'Can be onboarded'" `
            -Current $sum.CanBeOnboarded -Expected 0 -Status $(if ($sum.CanBeOnboarded -eq 0) { 'Pass' } elseif ($sum.CanBeOnboarded -le 10) { 'Warning' } else { 'Fail' }) `
            -Severity 'High' -AttackDisruption 'Yes' -PortalPath 'Assets > Devices > Discovered' -Reference $Ref.MdeDisc `
            -Notes 'Unmanaged devices can only be contained, not investigated or remediated. See Raw\Hunting_MDE_DeviceInventory.csv by OS.'
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Sensor health' -Check 'Onboarded devices with sensor health not Active' `
            -Current ("{0} of {1}" -f $sum.SensorNotActive, $sum.Onboarded) -Expected 0 `
            -Status $(if ($sum.SensorNotActive -eq 0) { 'Pass' } elseif ((Get-Pct $sum.SensorNotActive $sum.Onboarded) -le 5) { 'Warning' } else { 'Fail' }) `
            -Severity 'High' -AttackDisruption 'Yes' -PortalPath 'Assets > Devices (filter Sensor health state)' -Reference $Ref.Disruption `
            -Notes 'Inactive / misconfigured / impaired sensors cannot be isolated or contained reliably.'
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Attack disruption prerequisite' -Check 'Windows devices below minimum Sense client version 10.8470 (Contain User)' `
            -Current ("{0} of {1}" -f $sum.WinBelowMinSense, $sum.WinOnboarded) -Expected 0 `
            -Status $(if ($sum.WinBelowMinSense -eq 0) { 'Pass' } elseif ((Get-Pct $sum.WinBelowMinSense $sum.WinOnboarded) -le 5) { 'Warning' } else { 'Fail' }) `
            -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.Disruption
    } catch { Add-ErrorFinding $P 'Defender for Endpoint' 'Device inventory (DeviceInfo)' $_ }

    # 4b Device groups: servers and workstations should be separated so automation levels can differ
    try {
        $q = @'
DeviceInfo
| where Timestamp > ago(7d)
| summarize arg_max(Timestamp, *) by DeviceId
| where OnboardingStatus == "Onboarded"
| summarize Devices = count(), Servers = countif(DeviceType == "Server"), Workstations = countif(DeviceType == "Workstation"), Other = countif(DeviceType !in ("Server","Workstation")) by MachineGroup
| order by Devices desc
'@
        $groups = Invoke-Hunting -Name 'MDE_DeviceGroups' -Query $q
        $mixed = @($groups | Where-Object { [int]$_.Servers -gt 0 -and [int]$_.Workstations -gt 0 })
        $unassigned = @($groups | Where-Object { $_.MachineGroup -match 'Unassigned' -or [string]::IsNullOrEmpty($_.MachineGroup) })
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Device groups' -Check 'Device groups in use (name: devices)' `
            -Current (@($groups | ForEach-Object { "{0}: {1} (srv {2} / wks {3})" -f $(if ($_.MachineGroup) { $_.MachineGroup } else { '(none)' }), $_.Devices, $_.Servers, $_.Workstations })) `
            -Expected 'Separate groups for workstations, servers and critical servers (e.g. DCs)' -Status 'Info' -Severity 'Info' -AttackDisruption 'Yes' `
            -PortalPath 'System > Settings > Endpoints > Permissions > Device groups' -Reference $Ref.MdeGroups
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Device groups' -Check 'Device groups that mix servers and workstations' `
            -Current $(if ($mixed.Count) { @($mixed | ForEach-Object { $_.MachineGroup }) } else { 'None' }) -Expected 'None' `
            -Status $(if ($mixed.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -AttackDisruption 'Yes' `
            -PortalPath 'System > Settings > Endpoints > Permissions > Device groups' -Reference $Ref.MdeGroups `
            -Notes 'Automation (remediation) level is set per device group. Clients and servers need separate groups to apply a different isolation tolerance.'
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Device groups' -Check 'Onboarded devices in the Ungrouped / unassigned device group' `
            -Current ([int](@($unassigned | Measure-Object -Property Devices -Sum).Sum)) -Expected 0 `
            -Status $(if ($unassigned.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -AttackDisruption 'Yes' -Reference $Ref.MdeGroups
    } catch { Add-ErrorFinding $P 'Defender for Endpoint' 'Device groups (DeviceInfo)' $_ }

    # 4c Secure configuration assessment of endpoint security controls (AV, EDR, ASR, tamper, firewall ...)
    try {
        $q = @'
let kb = DeviceTvmSecureConfigurationAssessmentKB | project ConfigurationId, ConfigurationName, RiskDescription;
DeviceTvmSecureConfigurationAssessment
| where IsApplicable == 1
| summarize Devices = dcount(DeviceId), Compliant = dcountif(DeviceId, IsCompliant == 1) by ConfigurationId, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact
| join kind=leftouter kb on ConfigurationId
| project ConfigurationId, ConfigurationName, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact, Devices, Compliant, RiskDescription
| order by ConfigurationCategory asc, ConfigurationImpact desc
'@
        $sca = Invoke-Hunting -Name 'MDE_SecureConfigurationAssessment' -Query $q
        $controls = @($sca | Where-Object { $_.ConfigurationCategory -eq 'Security controls' })
        foreach ($c in $controls) {
            $dev = [int]$c.Devices; $ok = [int]$c.Compliant; $pc = Get-Pct $ok $dev
            $impact = [double]$c.ConfigurationImpact
            Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category ("Endpoint setting - {0}" -f $c.ConfigurationSubcategory) `
                -Check $c.ConfigurationName -Object $c.ConfigurationId `
                -Current ("{0} of {1} devices compliant ({2}%)" -f $ok, $dev, $pc) -Expected '>= 95% of applicable devices compliant' `
                -Status $(if ($pc -ge 95) { 'Pass' } elseif ($pc -ge 80) { 'Warning' } else { 'Fail' }) `
                -Severity $(if ($impact -ge 7) { 'High' } elseif ($impact -ge 4) { 'Medium' } else { 'Low' }) `
                -PortalPath 'Exposure management > Recommendations (filter Security controls)' -Reference $Ref.Sca -Notes $c.RiskDescription
        }
        $other = @($sca | Where-Object { $_.ConfigurationCategory -ne 'Security controls' })
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Endpoint settings - other OS / network / account baselines' `
            -Check 'Other secure configuration items (exported only, not scored here)' -Current ("{0} configuration items" -f $other.Count) `
            -Expected 'See Raw\Hunting_MDE_SecureConfigurationAssessment.csv' -Status 'Info' -Severity 'Info' -Reference $Ref.Sca
    } catch { Add-ErrorFinding $P 'Defender for Endpoint' 'Secure configuration assessment (requires MDE P2 / Defender Vulnerability Management)' $_ }

    # 4d ASR rule states and AV mode as reported by the sensors
    try {
        $q = @'
DeviceTvmInfoGathering
| summarize arg_max(Timestamp, *) by DeviceId
| extend AF = parse_json(tostring(AdditionalFields))
| extend Asr = AF.AsrConfigurationStates
| where isnotempty(Asr)
| mv-expand kind=array Rule = Asr
| extend RuleName = tostring(Rule[0]), Mode = tostring(Rule[1])
| summarize Devices = dcount(DeviceId) by RuleName, Mode
'@
        $asr = Invoke-Hunting -Name 'MDE_AsrRuleStates' -Query $q
        $ruleNames = @($asr | ForEach-Object { $_.RuleName } | Sort-Object -Unique)
        # Microsoft "standard protection" rules plus key ransomware / credential theft rules
        $keyRules = [ordered]@{
            'Block credential stealing from LSASS (standard protection)'          = 'lsass|LocalSecurityAuthority'
            'Block abuse of exploited vulnerable signed drivers (standard protection)' = 'VulnerableSignedDriver|SignedDriver'
            'Block persistence through WMI event subscription (standard protection)'  = 'Wmi.*Persist|Persist.*Wmi'
            'Use advanced protection against ransomware'                           = 'Ransomware'
            'Block process creations from PSExec and WMI commands'                 = 'PsExec'
            'Block executable content from email client and webmail'               = 'Email|Webmail'
            'Block Office applications from creating child processes'              = 'Office.*Child|ChildProcess.*Office|OfficeApplications.*Child'
            'Block execution of potentially obfuscated scripts'                    = 'Obfuscat'
            'Block Webshell creation for Servers'                                  = 'Webshell'
        }
        foreach ($k in $keyRules.Keys) {
            $match = @($ruleNames | Where-Object { $_ -match $keyRules[$k] })
            if ($match.Count -eq 0) {
                Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Attack surface reduction' -Check "ASR rule: $k" `
                    -Current 'Not reported by sensors' -Expected 'Block (Audit only during pilot)' -Status 'Warning' -Severity 'Medium' -Reference $Ref.Asr
                continue
            }
            $rowsK = @($asr | Where-Object { $match -contains $_.RuleName })
            $total = [int](@($rowsK | Measure-Object -Property Devices -Sum).Sum)
            $block = [int](@($rowsK | Where-Object { $_.Mode -match 'Block|^1$' } | Measure-Object -Property Devices -Sum).Sum)
            $pc = Get-Pct $block $total
            $dist = @($rowsK | Group-Object Mode | ForEach-Object { "{0}={1}" -f $_.Name, ([int](@($_.Group | Measure-Object -Property Devices -Sum).Sum)) })
            Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Attack surface reduction' -Check "ASR rule: $k" `
                -Current ("Block on {0}% ({1})" -f $pc, ($dist -join ', ')) -Expected 'Block on >= 95% of devices' `
                -Status $(if ($pc -ge 95) { 'Pass' } elseif ($pc -ge 50) { 'Warning' } else { 'Fail' }) `
                -Severity $(if ($k -match 'standard protection') { 'High' } else { 'Medium' }) -Reference $Ref.Asr
        }
    } catch { Add-ErrorFinding $P 'Defender for Endpoint' 'ASR rule states (DeviceTvmInfoGathering)' $_ }

    try {
        $q = @'
DeviceTvmInfoGathering
| summarize arg_max(Timestamp, *) by DeviceId
| extend AF = parse_json(tostring(AdditionalFields))
| summarize Devices = dcount(DeviceId) by OSPlatform, AvMode = tostring(AF.AvMode)
'@
        $av = Invoke-Hunting -Name 'MDE_AvMode' -Query $q
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint' -Category 'Antivirus' -Check 'Defender Antivirus mode distribution (AvMode)' `
            -Current (@($av | ForEach-Object { "{0} mode {1}: {2}" -f $_.OSPlatform, $(if ($_.AvMode) { $_.AvMode } else { 'n/a' }), $_.Devices })) `
            -Expected 'Active mode (0) unless a third-party AV is the primary AV; then Passive + EDR in block mode' `
            -Status 'Info' -Severity 'Info' -Reference $Ref.MdeAdv -Notes 'Commonly 0 = Active, 1 = Passive, 4 = EDR block mode.'
    } catch { Add-ErrorFinding $P 'Defender for Endpoint' 'AV mode (DeviceTvmInfoGathering)' $_ }

    # 4e Cloud app signal per application (Defender for Cloud Apps Microsoft 365 connector)
    $P = 'MDA'
    try {
        $apps = Invoke-Hunting -Name 'MDA_CloudAppEventsByApp' -Query 'CloudAppEvents | where Timestamp > ago(7d) | summarize Events = count() by Application | order by Events desc'
        $names = @($apps | ForEach-Object { $_.Application })
        $needed = @('Microsoft Exchange Online','Microsoft SharePoint Online','Microsoft OneDrive for Business','Microsoft Teams')
        $missingApps = @($needed | Where-Object { $names -notcontains $_ })
        Add-Finding -Prefix $P -Workload 'Defender for Cloud Apps' -Category 'Attack disruption prerequisite' -Check 'Microsoft 365 app connector delivering activity (CloudAppEvents, 7 days)' `
            -Current $(if ($names.Count) { @($apps | Select-Object -First 15 | ForEach-Object { "{0}: {1}" -f $_.Application, $_.Events }) } else { 'No events' }) `
            -Expected ('Events for ' + ($needed -join ', ')) -Status $(if ($names.Count -eq 0) { 'Fail' } elseif ($missingApps.Count) { 'Warning' } else { 'Pass' }) `
            -Severity 'High' -AttackDisruption 'Yes' -PortalPath 'System > Settings > Cloud Apps > Connected apps > App connectors' -Reference $Ref.MdaM365 `
            -Notes $(if ($missingApps.Count) { 'Missing: ' + ($missingApps -join ', ') } else { '' })
    } catch { Add-ErrorFinding $P 'Defender for Cloud Apps' 'CloudAppEvents' $_ }
}
#endregion

#region ---------------------------------------------------------------- 5. Defender for Identity
Write-Section '5. Defender for Identity'
$P = 'MDI'
try {
    $sensors = Invoke-GraphGet 'beta/security/identities/sensors'
    Save-Raw 'MDI_Sensors' $sensors
    $sensors = @($sensors)
    $unhealthy = @($sensors | Where-Object { $_.healthStatus -and $_.healthStatus -notin @('healthy','Healthy') })
    Add-Finding -Prefix $P -Workload 'Defender for Identity' -Category 'Sensors' -Check 'Sensors deployed (by type)' `
        -Current $(if ($sensors.Count) { @($sensors | Group-Object sensorType | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Count }) } else { 'None' }) `
        -Expected 'Sensor on every DC, AD FS, AD CS and Entra Connect server' -Status $(if ($sensors.Count) { 'Info' } else { 'Fail' }) `
        -Severity 'High' -AttackDisruption 'Yes' -PortalPath 'System > Settings > Identities > Sensors' -Reference $Ref.Disruption `
        -Notes 'The sensor must run on the DC where an AD account is to be disabled by attack disruption. Compare the list in Raw\MDI_Sensors.json with your DC inventory.'
    Add-Finding -Prefix $P -Workload 'Defender for Identity' -Category 'Sensors' -Check 'Sensors not healthy' `
        -Current $(if ($unhealthy.Count) { @($unhealthy | ForEach-Object { "{0} ({1})" -f $_.displayName, $_.healthStatus }) } else { 'None' }) -Expected 'None' `
        -Status $(if ($unhealthy.Count -eq 0) { 'Pass' } else { 'Fail' }) -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.MdiHealth
    $versions = @($sensors | Where-Object { $_.version } | Group-Object version | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Count })
    if ($versions.Count) {
        Add-Finding -Prefix $P -Workload 'Defender for Identity' -Category 'Sensors' -Check 'Sensor versions' -Current $versions `
            -Expected 'All sensors on current version (auto-update)' -Status $(if ($versions.Count -le 1) { 'Pass' } else { 'Warning' }) -Severity 'Low'
    }
} catch { Add-ErrorFinding $P 'Defender for Identity' 'MDI sensors (beta API)' $_ }
try {
    $issues = Invoke-GraphGet 'v1.0/security/identities/healthIssues'
    Save-Raw 'MDI_HealthIssues' $issues
    $open = @($issues | Where-Object { $_.status -eq 'open' })
    foreach ($i in $open) {
        Add-Finding -Prefix $P -Workload 'Defender for Identity' -Category 'Health issue' -Check $i.displayName `
            -Object (@($i.sensorDNSNames) -join ', ') -Current 'Open' -Expected 'Closed' -Status 'Fail' `
            -Severity $(switch ($i.severity) { 'high' { 'High' } 'medium' { 'Medium' } default { 'Low' } }) -AttackDisruption 'Yes' `
            -PortalPath 'System > Settings > Identities > Health issues' -Reference $Ref.MdiHealth `
            -Notes ((@($i.recommendations) -join ' ') -replace '\s+', ' ')
    }
    if ($open.Count -eq 0) {
        Add-Finding -Prefix $P -Workload 'Defender for Identity' -Category 'Health issue' -Check 'Open health issues (incl. missing DC audit policies)' `
            -Current 0 -Expected 0 -Status 'Pass' -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.MdiHealth
    }
} catch { Add-ErrorFinding $P 'Defender for Identity' 'MDI health issues' $_ }
#endregion

#region ---------------------------------------------------------------- 6. Custom detection rules
Write-Section '6. Custom detection rules'
$P = 'DET'
try {
    $rules = @(Invoke-GraphGet 'beta/security/rules/detectionRules')
    Save-Raw 'CustomDetectionRules' $rules
    $enabled = @($rules | Where-Object { $_.isEnabled })
    $withActions = @($enabled | Where-Object { @($_.detectionAction.responseActions).Count -gt 0 })
    $techniques = @($enabled | ForEach-Object { $_.detectionAction.alertTemplate.mitreTechniques } | Where-Object { $_ } | Sort-Object -Unique)
    Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Custom detections' -Check 'Custom detection rules (enabled / total)' `
        -Current ("{0} / {1}" -f $enabled.Count, $rules.Count) -Expected 'Custom rules for organisation-specific attack paths (complement built-in detections)' `
        -Status $(if ($enabled.Count -gt 0) { 'Info' } else { 'Warning' }) -Severity 'Low' `
        -PortalPath 'Investigation & response > Hunting > Custom detection rules' -Reference $Ref.Custom
    Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Custom detections' -Check 'Enabled rules with automated response actions' `
        -Current $withActions.Count -Expected 'Information' -Status 'Info' -Severity 'Info' -Reference $Ref.Custom
    Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Custom detections' -Check 'MITRE ATT&CK techniques covered by custom rules' `
        -Current $(if ($techniques.Count) { $techniques } else { 'None' }) -Expected 'Information' -Status 'Info' -Severity 'Info' -Reference $Ref.Custom
    $disabled = @($rules | Where-Object { -not $_.isEnabled })
    if ($disabled.Count) {
        Add-Finding -Prefix $P -Workload 'Defender XDR' -Category 'Custom detections' -Check 'Disabled custom detection rules' `
            -Current @($disabled | ForEach-Object { $_.displayName }) -Expected 'Review: delete or re-enable' -Status 'Info' -Severity 'Low'
    }
} catch { Add-ErrorFinding $P 'Defender XDR' 'Custom detection rules (beta API)' $_ }
#endregion

#region ---------------------------------------------------------------- 7. Intune endpoint security
if (-not $SkipIntune) {
    Write-Section '7. Intune endpoint security policies'
    $P = 'INT'
    function Get-FlatSettings {
        param($Instance, [string]$Policy)
        $out = New-Object System.Collections.Generic.List[object]
        if ($null -eq $Instance) { return $out }
        $id = $Instance.settingDefinitionId
        if ($Instance.choiceSettingValue) {
            $out.Add([PSCustomObject]@{ Policy = $Policy; Setting = $id; Value = $Instance.choiceSettingValue.value })
            foreach ($ch in @($Instance.choiceSettingValue.children)) { foreach ($x in (Get-FlatSettings $ch $Policy)) { $out.Add($x) } }
        }
        if ($Instance.simpleSettingValue) { $out.Add([PSCustomObject]@{ Policy = $Policy; Setting = $id; Value = $Instance.simpleSettingValue.value }) }
        foreach ($v in @($Instance.simpleSettingCollectionValue)) { if ($v) { $out.Add([PSCustomObject]@{ Policy = $Policy; Setting = $id; Value = $v.value }) } }
        foreach ($v in @($Instance.choiceSettingCollectionValue)) {
            if ($v) {
                $out.Add([PSCustomObject]@{ Policy = $Policy; Setting = $id; Value = $v.value })
                foreach ($ch in @($v.children)) { foreach ($x in (Get-FlatSettings $ch $Policy)) { $out.Add($x) } }
            }
        }
        foreach ($g in @($Instance.groupSettingCollectionValue)) {
            if ($g) { foreach ($ch in @($g.children)) { foreach ($x in (Get-FlatSettings $ch $Policy)) { $out.Add($x) } } }
        }
        return $out
    }
    try {
        $pols = @(Invoke-GraphGet 'beta/deviceManagement/configurationPolicies?$select=id,name,platforms,technologies,templateReference,lastModifiedDateTime&$expand=assignments')
        $es = @($pols | Where-Object { $_.templateReference.templateFamily -like 'endpointSecurity*' })
        Save-Raw 'Intune_EndpointSecurityPolicies' $es
        $flat = New-Object System.Collections.Generic.List[object]
        foreach ($pol in $es) {
            $assigned = @($pol.assignments).Count -gt 0
            Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category ("Policy - {0}" -f ($pol.templateReference.templateFamily -replace '^endpointSecurity', '')) `
                -Check 'Endpoint security policy assigned' -Object $pol.name -Current $(if ($assigned) { "Assigned ($(@($pol.assignments).Count) targets)" } else { 'Not assigned' }) `
                -Expected 'Assigned' -Status $(if ($assigned) { 'Pass' } else { 'Warning' }) -Severity 'Low'
            try {
                $set = @(Invoke-GraphGet ("beta/deviceManagement/configurationPolicies/{0}/settings" -f $pol.id))
                foreach ($s in $set) { foreach ($x in (Get-FlatSettings $s.settingInstance $pol.name)) { $flat.Add($x) } }
            } catch { Add-ErrorFinding $P 'Defender for Endpoint (Intune)' "settings of policy $($pol.name)" $_ }
        }
        Save-Raw 'Intune_EndpointSecuritySettings_Flat' $flat.ToArray() -Csv
        $families = @($es | Group-Object { $_.templateReference.templateFamily } | ForEach-Object { "{0}: {1}" -f $_.Name, $_.Count })
        Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category 'Inventory' -Check 'Endpoint security policies by type' `
            -Current $(if ($families.Count) { $families } else { 'None (settings may come from GPO / ConfigMgr / MDE security settings management)' }) `
            -Expected 'Antivirus, ASR, EDR, Firewall policies for all platforms' -Status 'Info' -Severity 'Info'
        # Key Defender AV settings found in any ASSIGNED policy (value suffix from settings catalog)
        $assignedNames = @($es | Where-Object { @($_.assignments).Count -gt 0 } | ForEach-Object { $_.name })
        $af = @($flat | Where-Object { $assignedNames -contains $_.Policy })
        $keySettings = @(
            @{ Name = 'Real-time protection';             Pattern = '_allowrealtimemonitoring$';  Good = '_1$' },
            @{ Name = 'Cloud-delivered protection';       Pattern = '_allowcloudprotection$';     Good = '_1$' },
            @{ Name = 'Cloud block level (High or above)';Pattern = '_cloudblocklevel$';          Good = '_(2|4|6)$' },
            @{ Name = 'Automatic sample submission';      Pattern = '_submitsamplesconsent$';     Good = '_(1|3)$' },
            @{ Name = 'PUA protection = Block';           Pattern = '_puaprotection$';            Good = '_1$' },
            @{ Name = 'Network protection = Block';       Pattern = '_enablenetworkprotection$';  Good = '_1$' }
        )
        foreach ($k in $keySettings) {
            $hits = @($af | Where-Object { $_.Setting -match $k.Pattern })
            if ($hits.Count -eq 0) {
                Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category 'Antivirus setting' -Check $k.Name `
                    -Current 'Not configured in an assigned Intune policy' -Expected 'Configured' -Status 'Info' -Severity 'Info' `
                    -Notes 'May be configured via GPO / ConfigMgr; device-side compliance is checked in the secure configuration assessment (MDE-*).'
            } else {
                $bad = @($hits | Where-Object { $_.Value -notmatch $k.Good })
                Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category 'Antivirus setting' -Check $k.Name `
                    -Current @($hits | ForEach-Object { "{0}: {1}" -f $_.Policy, ($_.Value -replace '^.*_', '') }) -Expected 'Recommended value in all assigned policies' `
                    -Status $(if ($bad.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.MdeAdv
            }
        }
        $asrHits = @($af | Where-Object { $_.Setting -match '_attacksurfacereductionrules_' -and $_.Setting -notmatch '_perruleexclusions' })
        if ($asrHits.Count) {
            Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category 'Attack surface reduction' -Check 'ASR rules configured in assigned policies (rule: mode)' `
                -Current @($asrHits | ForEach-Object { "{0}: {1}" -f ($_.Setting -replace '^.*_attacksurfacereductionrules_', ''), ($_.Value -replace '^.*_', '') } | Sort-Object -Unique) `
                -Expected 'Block for all applicable rules (audit first where business impact unknown)' -Status 'Info' -Severity 'Info' -Reference $Ref.Asr
        }
        $legacy = @(Invoke-GraphGet 'beta/deviceManagement/intents')
        Save-Raw 'Intune_LegacyIntents' $legacy
        if ($legacy.Count) {
            Add-Finding -Prefix $P -Workload 'Defender for Endpoint (Intune)' -Category 'Inventory' -Check 'Legacy endpoint security profiles (intents)' `
                -Current @($legacy | ForEach-Object { $_.displayName }) -Expected 'Migrate to current templates' -Status 'Info' -Severity 'Low'
        }
    } catch { Add-ErrorFinding $P 'Defender for Endpoint (Intune)' 'Intune configuration policies' $_ }
}
#endregion

#region ---------------------------------------------------------------- 8. Defender for Office 365
if (-not $SkipExchange) {
    Write-Section '8. Defender for Office 365 / Exchange Online'
    $P = 'MDO'
    $exoConnected = $script:ExoConnected
    if (-not $exoConnected) {
        Add-ErrorFinding $P 'Defender for Office 365' 'Connect-ExchangeOnline' $(if ($script:ExoError) { $script:ExoError } else { 'Not connected' })
    }

    if ($exoConnected) {
        function Get-RuleState {
            param([string]$RuleCmd, [string]$PolicyProp)
            $h = @{}
            try { foreach ($r in @(& $RuleCmd -ErrorAction Stop)) { $h["$($r.$PolicyProp)"] = "$($r.State)" } } catch { }
            return $h
        }
        $policySets = @(
            @{ Name='Anti-phishing'; Cmd='Get-AntiPhishPolicy'; RuleCmd='Get-AntiPhishRule'; RuleProp='AntiPhishPolicy'; Disruption='No'; Checks=@(
                @{P='Enabled';                               Op='true';  E=$null; S='High'},
                @{P='EnableSpoofIntelligence';               Op='true';  E=$null; S='High'},
                @{P='HonorDmarcPolicy';                      Op='true';  E=$null; S='Medium'},
                @{P='EnableUnauthenticatedSender';           Op='true';  E=$null; S='Low'},
                @{P='EnableViaTag';                          Op='true';  E=$null; S='Low'},
                @{P='AuthenticationFailAction';              Op='in';    E=@('MoveToJmf','Quarantine'); S='Medium'},
                @{P='PhishThresholdLevel';                   Op='ge';    E=3;     S='Medium'},
                @{P='EnableMailboxIntelligence';             Op='true';  E=$null; S='Medium'},
                @{P='EnableMailboxIntelligenceProtection';   Op='true';  E=$null; S='Medium'},
                @{P='MailboxIntelligenceProtectionAction';   Op='in';    E=@('MoveToJmf','Quarantine'); S='Medium'},
                @{P='EnableOrganizationDomainsProtection';   Op='true';  E=$null; S='Medium'},
                @{P='EnableTargetedUserProtection';          Op='true';  E=$null; S='Medium'},
                @{P='TargetedUserProtectionAction';          Op='eq';    E='Quarantine'; S='Medium'},
                @{P='TargetedDomainProtectionAction';        Op='eq';    E='Quarantine'; S='Medium'},
                @{P='EnableSimilarUsersSafetyTips';          Op='true';  E=$null; S='Low'},
                @{P='EnableSimilarDomainsSafetyTips';        Op='true';  E=$null; S='Low'},
                @{P='EnableUnusualCharactersSafetyTips';     Op='true';  E=$null; S='Low'}
            )},
            @{ Name='Anti-spam (inbound)'; Cmd='Get-HostedContentFilterPolicy'; RuleCmd='Get-HostedContentFilterRule'; RuleProp='HostedContentFilterPolicy'; Disruption='No'; Checks=@(
                @{P='BulkThreshold';                Op='le';    E=6;   S='Low'},
                @{P='SpamAction';                   Op='in';    E=@('MoveToJmf','Quarantine'); S='Medium'},
                @{P='HighConfidenceSpamAction';     Op='eq';    E='Quarantine'; S='Medium'},
                @{P='PhishSpamAction';              Op='eq';    E='Quarantine'; S='High'},
                @{P='HighConfidencePhishAction';    Op='eq';    E='Quarantine'; S='High'},
                @{P='BulkSpamAction';               Op='in';    E=@('MoveToJmf','Quarantine'); S='Low'},
                @{P='QuarantineRetentionPeriod';    Op='ge';    E=30;  S='Low'},
                @{P='SpamZapEnabled';               Op='true';  E=$null; S='High'},
                @{P='PhishZapEnabled';              Op='true';  E=$null; S='High'},
                @{P='InlineSafetyTipsEnabled';      Op='true';  E=$null; S='Low'},
                @{P='HighConfidencePhishQuarantineTag'; Op='eq'; E='AdminOnlyAccessPolicy'; S='Medium'},
                @{P='AllowedSenders';               Op='empty'; E=$null; S='High'},
                @{P='AllowedSenderDomains';         Op='empty'; E=$null; S='High'}
            )},
            @{ Name='Anti-malware'; Cmd='Get-MalwareFilterPolicy'; RuleCmd='Get-MalwareFilterRule'; RuleProp='MalwareFilterPolicy'; Disruption='No'; Checks=@(
                @{P='EnableFileFilter'; Op='true'; E=$null; S='Medium'},
                @{P='FileTypeAction';   Op='eq';   E='Reject'; S='Low'},
                @{P='ZapEnabled';       Op='true'; E=$null; S='High'},
                @{P='QuarantineTag';    Op='eq';   E='AdminOnlyAccessPolicy'; S='Medium'}
            )},
            @{ Name='Anti-spam (outbound)'; Cmd='Get-HostedOutboundSpamFilterPolicy'; RuleCmd='Get-HostedOutboundSpamFilterRule'; RuleProp='HostedOutboundSpamFilterPolicy'; Disruption='Yes'; Checks=@(
                @{P='RecipientLimitExternalPerHour'; Op='range'; E=@(1,500);  S='Medium'},
                @{P='RecipientLimitInternalPerHour'; Op='range'; E=@(1,1000); S='Low'},
                @{P='RecipientLimitPerDay';          Op='range'; E=@(1,1000); S='Medium'},
                @{P='ActionWhenThresholdReached';    Op='eq';    E='BlockUser'; S='High'},
                @{P='AutoForwardingMode';            Op='eq';    E='Off'; S='High'}
            )},
            @{ Name='Safe Links'; Cmd='Get-SafeLinksPolicy'; RuleCmd='Get-SafeLinksRule'; RuleProp='SafeLinksPolicy'; Disruption='No'; Checks=@(
                @{P='EnableSafeLinksForEmail';   Op='true';  E=$null; S='High'},
                @{P='EnableSafeLinksForTeams';   Op='true';  E=$null; S='Medium'},
                @{P='EnableSafeLinksForOffice';  Op='true';  E=$null; S='Medium'},
                @{P='ScanUrls';                  Op='true';  E=$null; S='Medium'},
                @{P='DeliverMessageAfterScan';   Op='true';  E=$null; S='Medium'},
                @{P='EnableForInternalSenders';  Op='true';  E=$null; S='Medium'},
                @{P='TrackClicks';               Op='true';  E=$null; S='Medium'},
                @{P='AllowClickThrough';         Op='false'; E=$null; S='Medium'},
                @{P='DisableUrlRewrite';         Op='false'; E=$null; S='Low'}
            )},
            @{ Name='Safe Attachments'; Cmd='Get-SafeAttachmentPolicy'; RuleCmd='Get-SafeAttachmentRule'; RuleProp='SafeAttachmentPolicy'; Disruption='No'; Checks=@(
                @{P='Enable';        Op='true'; E=$null; S='High'},
                @{P='Action';        Op='eq';   E='Block'; S='High'},
                @{P='QuarantineTag'; Op='eq';   E='AdminOnlyAccessPolicy'; S='Medium'}
            )}
        )
        foreach ($set in $policySets) {
            try {
                $pols = @(& $set.Cmd -ErrorAction Stop)
                Save-Raw ("MDO_{0}" -f ($set.Cmd -replace '^Get-', '')) $pols
                $rules = Get-RuleState -RuleCmd $set.RuleCmd -PolicyProp $set.RuleProp
                try { Save-Raw ("MDO_{0}" -f ($set.RuleCmd -replace '^Get-', '')) @(& $set.RuleCmd -ErrorAction Stop) } catch { }
                foreach ($pol in $pols) {
                    $name = "$($pol.Name)"
                    $kind = if ($pol.IsDefault -or $name -match '^Default$') { 'Default (applies to everyone not in a custom policy)' }
                            elseif ($name -match 'Preset Security Policy') { 'Preset (Microsoft-managed)' }
                            elseif ($name -match 'Built-In Protection Policy') { 'Built-in protection (fallback)' }
                            elseif ($rules.ContainsKey($name)) { "Custom - rule $($rules[$name])" }
                            else { 'Custom - no rule (not applied)' }
                    if ($kind -match 'Disabled|not applied') {
                        Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category $set.Name -Check 'Policy not in effect' -Object $name `
                            -Current $kind -Expected 'Information' -Status 'Info' -Severity 'Info'
                        continue
                    }
                    foreach ($c in $set.Checks) {
                        if ($null -eq $pol.PSObject.Properties[$c.P]) { continue }
                        $v = $pol.($c.P)
                        $ok = Test-Expected -Value $v -Op $c.Op -Expected $c.E
                        Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category $set.Name -Check $c.P -Object $name `
                            -Current $v -Expected (Get-ExpectedText $c.Op $c.E) -Status $(if ($ok) { 'Pass' } elseif ($c.S -eq 'Low') { 'Warning' } else { 'Fail' }) `
                            -Severity $c.S -AttackDisruption $set.Disruption -PortalPath 'Email & collaboration > Policies & rules > Threat policies' `
                            -Reference $Ref.MdoRec -Notes $kind
                    }
                }
            } catch { Add-ErrorFinding $P 'Defender for Office 365' $set.Cmd $_ }
        }

        # Global Safe Attachments / Safe Documents
        try {
            $atp = Get-AtpPolicyForO365 -ErrorAction Stop
            Save-Raw 'MDO_AtpPolicyForO365' $atp
            foreach ($c in @(
                @{P='EnableATPForSPOTeamsODB'; Op='true';  S='High'},
                @{P='EnableSafeDocs';          Op='true';  S='Medium'},
                @{P='AllowSafeDocsOpen';       Op='false'; S='Medium'})) {
                $v = $atp.($c.P)
                Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Safe Attachments (SharePoint, OneDrive, Teams)' -Check $c.P `
                    -Current $v -Expected (Get-ExpectedText $c.Op $null) -Status $(if (Test-Expected $v $c.Op $null) { 'Pass' } else { 'Fail' }) `
                    -Severity $c.S -PortalPath 'Email & collaboration > Policies & rules > Threat policies > Safe Attachments > Global settings' -Reference $Ref.MdoRec
            }
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-AtpPolicyForO365' $_ }

        # Teams ZAP
        try {
            $tp = Get-TeamsProtectionPolicy -ErrorAction Stop
            Save-Raw 'MDO_TeamsProtectionPolicy' $tp
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Teams protection' -Check 'Zero-hour auto purge (ZAP) for Teams' `
                -Current $tp.ZapEnabled -Expected 'True' -Status $(if ($tp.ZapEnabled) { 'Pass' } else { 'Fail' }) -Severity 'Medium' -Reference $Ref.MdoRec
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-TeamsProtectionPolicy' $_ }

        # Preset policies
        try {
            $eopR = @(Get-EOPProtectionPolicyRule -ErrorAction Stop)
            $atpR = @(Get-ATPProtectionPolicyRule -ErrorAction SilentlyContinue)
            Save-Raw 'MDO_PresetPolicyRules' (@($eopR) + @($atpR))
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Preset security policies' -Check 'Standard / Strict preset policy state' `
                -Current $(if ($eopR.Count + $atpR.Count) { @(@($eopR) + @($atpR) | ForEach-Object { "{0}: {1}" -f $_.Name, $_.State }) } else { 'Not configured' }) `
                -Expected 'Standard for all users, Strict for priority accounts (or equivalent custom policies)' -Status 'Info' -Severity 'Info' `
                -PortalPath 'Email & collaboration > Policies & rules > Threat policies > Preset security policies' -Reference $Ref.MdoPreset
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Preset policy rules' $_ }

        # Connection filter
        try {
            $cf = Get-HostedConnectionFilterPolicy -ErrorAction Stop
            Save-Raw 'MDO_HostedConnectionFilterPolicy' $cf
            foreach ($c in @($cf)) {
                Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Connection filter' -Check 'IPAllowList' -Object $c.Name `
                    -Current $c.IPAllowList -Expected '(empty)' -Status $(if (Test-Expected $c.IPAllowList 'empty' $null) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.MdoRec
                Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Connection filter' -Check 'EnableSafeList' -Object $c.Name `
                    -Current $c.EnableSafeList -Expected 'False' -Status $(if (-not $c.EnableSafeList) { 'Pass' } else { 'Warning' }) -Severity 'Low' -Reference $Ref.MdoRec
            }
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-HostedConnectionFilterPolicy' $_ }

        # Auditing (attack disruption prerequisite)
        try {
            $oc = Get-OrganizationConfig -ErrorAction Stop
            Save-Raw 'EXO_OrganizationConfig' $oc
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Attack disruption prerequisite' -Check 'Mailbox auditing on by default (AuditDisabled)' `
                -Current $oc.AuditDisabled -Expected 'False' -Status $(if (-not $oc.AuditDisabled) { 'Pass' } else { 'Fail' }) -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.Disruption
            $aac = Get-AdminAuditLogConfig -ErrorAction Stop
            Add-Finding -Prefix $P -Workload 'Microsoft 365' -Category 'Auditing' -Check 'Unified audit log ingestion' `
                -Current $aac.UnifiedAuditLogIngestionEnabled -Expected 'True' -Status $(if ($aac.UnifiedAuditLogIngestionEnabled) { 'Pass' } else { 'Fail' }) -Severity 'High' -AttackDisruption 'Yes'
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Organization / audit config' $_ }

        if ($MailboxSampleSize -gt 0) {
            try {
                $required = @('MailItemsAccessed','UpdateInboxRules','MoveToDeletedItems','SoftDelete','HardDelete')
                $mbx = @(Get-EXOMailbox -RecipientTypeDetails UserMailbox -ResultSize $MailboxSampleSize -Properties AuditEnabled,AuditOwner,DefaultAuditSet -ErrorAction Stop)
                $bad = @($mbx | Where-Object { $m = $_; (-not $m.AuditEnabled) -or (@($required | Where-Object { @($m.AuditOwner) -notcontains $_ }).Count -gt 0) })
                Save-Raw 'EXO_MailboxAuditSample' @($mbx | Select-Object UserPrincipalName, AuditEnabled, @{n='AuditOwner';e={ @($_.AuditOwner) -join ';' }}, @{n='DefaultAuditSet';e={ @($_.DefaultAuditSet) -join ';' }}) -Csv
                Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Attack disruption prerequisite' `
                    -Check ('Sampled mailboxes auditing owner actions: ' + ($required -join ', ')) `
                    -Current ("{0} of {1} sampled mailboxes missing at least one action" -f $bad.Count, $mbx.Count) -Expected '0' `
                    -Status $(if ($bad.Count -eq 0) { 'Pass' } elseif ((Get-Pct $bad.Count $mbx.Count) -le 5) { 'Warning' } else { 'Fail' }) `
                    -Severity 'High' -AttackDisruption 'Yes' -Reference $Ref.MbxAudit -Notes 'Details in Raw\EXO_MailboxAuditSample.csv'
            } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Mailbox audit sample' $_ }
        }

        # DKIM / DMARC
        try {
            $domains = @(Get-AcceptedDomain -ErrorAction Stop | Where-Object { $_.DomainName -notlike '*.onmicrosoft.com' })
            $dkim = @(Get-DkimSigningConfig -ErrorAction Stop)
            Save-Raw 'EXO_Dkim' $dkim
            $canDns = [bool](Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)
            foreach ($d in $domains) {
                $dn = "$($d.DomainName)"
                $k = $dkim | Where-Object { $_.Domain -eq $dn } | Select-Object -First 1
                Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Email authentication' -Check 'DKIM signing enabled' -Object $dn `
                    -Current $(if ($k) { $k.Enabled } else { 'Not configured' }) -Expected 'True' `
                    -Status $(if ($k -and $k.Enabled) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.Dkim `
                    -Notes 'Parked / non-sending domains can be ignored.'
                if ($canDns) {
                    try {
                        $txt = @(Resolve-DnsName -Name "_dmarc.$dn" -Type TXT -ErrorAction Stop | Where-Object { $_.Strings } | ForEach-Object { $_.Strings -join '' })
                        $rec = $txt | Where-Object { $_ -match '^v=DMARC1' } | Select-Object -First 1
                        $pol = if ($rec -match 'p=(\w+)') { $Matches[1].ToLower() } else { 'none-found' }
                        Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Email authentication' -Check 'DMARC policy' -Object $dn `
                            -Current $(if ($rec) { $rec } else { 'No DMARC record' }) -Expected 'p=quarantine or p=reject' `
                            -Status $(if ($pol -in @('reject','quarantine')) { 'Pass' } elseif ($pol -eq 'none') { 'Warning' } else { 'Fail' }) -Severity 'Medium' -Reference $Ref.Dmarc
                    } catch {
                        Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Email authentication' -Check 'DMARC policy' -Object $dn `
                            -Current 'No DMARC record' -Expected 'p=quarantine or p=reject' -Status 'Fail' -Severity 'Medium' -Reference $Ref.Dmarc
                    }
                }
            }
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'DKIM / DMARC' $_ }

        # Mail flow bypasses and allow lists
        try {
            $tr = @(Get-TransportRule -ResultSize Unlimited -ErrorAction Stop)
            Save-Raw 'EXO_TransportRules' ($tr | Select-Object Name, State, Priority, SetSCL, SetHeaderName, SetHeaderValue, SenderDomainIs, FromAddressContainsWords, SenderIpRanges, Description)
            $bypass = @($tr | Where-Object { $_.State -eq 'Enabled' -and ("$($_.SetSCL)" -eq '-1' -or $_.SetHeaderName -match 'BypassFocusedInbox|X-MS-Exchange-Organization-SkipSafe|SkipSafeLinksProcessing|SkipSafeAttachmentProcessing') })
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Mail flow' -Check 'Enabled transport rules that bypass filtering (SCL -1 / skip Safe Links / Safe Attachments)' `
                -Current $(if ($bypass.Count) { @($bypass | ForEach-Object { $_.Name }) } else { 'None' }) -Expected 'None (use Advanced delivery for phishing simulation / SecOps mailboxes)' `
                -Status $(if ($bypass.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'High' -Reference $Ref.MdoRec
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-TransportRule' $_ }
        try {
            $allow = @()
            foreach ($lt in 'Sender','Url','FileHash') {
                try { $allow += @(Get-TenantAllowBlockListItems -ListType $lt -Allow -ErrorAction Stop | Select-Object @{n='ListType';e={$lt}}, Value, Action, ExpirationDate, LastModifiedDateTime, Notes) } catch { }
            }
            Save-Raw 'MDO_TenantAllowList' $allow -Csv
            $noExpiry = @($allow | Where-Object { -not $_.ExpirationDate })
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Tenant Allow/Block List' -Check 'Allow entries (sender / URL / file)' `
                -Current ("{0} entries, {1} without expiry" -f $allow.Count, $noExpiry.Count) -Expected 'Minimal allow entries, all with expiry' `
                -Status $(if ($noExpiry.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.MdoRec
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Tenant Allow/Block List' $_ }

        # Other org settings
        try {
            $eio = Get-ExternalInOutlook -ErrorAction Stop
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'User awareness' -Check 'External sender tag in Outlook' `
                -Current @($eio)[0].Enabled -Expected 'True' -Status $(if (@($eio)[0].Enabled) { 'Pass' } else { 'Warning' }) -Severity 'Low'
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-ExternalInOutlook' $_ }
        try {
            $rsp = Get-ReportSubmissionPolicy -ErrorAction Stop
            Save-Raw 'MDO_ReportSubmissionPolicy' $rsp
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'User reported messages' -Check 'Report button enabled and reports routed (Microsoft and/or SecOps mailbox)' `
                -Current ("EnableReportToMicrosoft={0}; ReportJunkToCustomizedAddress={1}; ReportPhishToCustomizedAddress={2}" -f $rsp.EnableReportToMicrosoft, $rsp.ReportJunkToCustomizedAddress, $rsp.ReportPhishToCustomizedAddress) `
                -Expected 'Built-in Report button on; reports sent to Microsoft and/or reporting mailbox' -Status 'Info' -Severity 'Info' `
                -PortalPath 'System > Settings > Email & collaboration > User reported settings'
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-ReportSubmissionPolicy' $_ }
        try {
            $ets = Get-EmailTenantSettings -ErrorAction Stop
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Priority accounts' -Check 'Priority account protection' `
                -Current $ets.EnablePriorityAccountProtection -Expected 'True' -Status $(if ($ets.EnablePriorityAccountProtection) { 'Pass' } else { 'Warning' }) -Severity 'Low'
        } catch { Add-ErrorFinding $P 'Defender for Office 365' 'Get-EmailTenantSettings' $_ }
        try {
            $rd = Get-RemoteDomain Default -ErrorAction Stop
            Add-Finding -Prefix $P -Workload 'Defender for Office 365' -Category 'Mail flow' -Check 'Remote domain Default: AutoForwardEnabled' `
                -Current $rd.AutoForwardEnabled -Expected 'False (or outbound policy AutoForwardingMode = Off)' -Status 'Info' -Severity 'Info'
        } catch { }

        # 9. Alert policies (optional)
        if ($IncludeAlertPolicies) {
            Write-Section '9. Alert policies'
            try {
                $ippsParams = @{ ShowBanner = $false }
                if ($ctx.Account) { $ippsParams.UserPrincipalName = $ctx.Account }
                Connect-IPPSSession @ippsParams | Out-Null
                $ap = @(Get-ProtectionAlert -ErrorAction Stop)
                Save-Raw 'Purview_AlertPolicies' ($ap | Select-Object Name, Category, Severity, Disabled, IsSystemRule, NotifyUser, ThreatType, AggregationType)
                $sysOff = @($ap | Where-Object { $_.IsSystemRule -and $_.Disabled })
                Add-Finding -Prefix 'ALP' -Workload 'Defender XDR' -Category 'Alert policies' -Check 'Default (system) alert policies disabled' `
                    -Current $(if ($sysOff.Count) { @($sysOff | ForEach-Object { $_.Name }) } else { 'None' }) -Expected 'None' `
                    -Status $(if ($sysOff.Count -eq 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.AlertPol `
                    -PortalPath 'Email & collaboration > Policies & rules > Alert policy'
                Add-Finding -Prefix 'ALP' -Workload 'Defender XDR' -Category 'Alert policies' -Check 'Custom alert policies' `
                    -Current @($ap | Where-Object { -not $_.IsSystemRule } | ForEach-Object { "{0} ({1})" -f $_.Name, $(if ($_.Disabled) { 'disabled' } else { 'enabled' }) }) `
                    -Expected 'Information' -Status 'Info' -Severity 'Info'
            } catch { Add-ErrorFinding 'ALP' 'Defender XDR' 'Alert policies (Security & Compliance PowerShell)' $_ }
        }
        try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
    }
}
#endregion

#region ---------------------------------------------------------------- 10. Entra ID (identity side of attack disruption, admin access, break glass)
Write-Section '10. Entra ID: Conditional Access, privileged roles, break-glass accounts'
$P = 'ENT'
$caPolicies = @()
try {
    $sd = Invoke-GraphGet 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Baseline' -Check 'Security defaults' -Current $sd.isEnabled `
        -Expected 'False when Conditional Access is used' -Status 'Info' -Severity 'Info'
} catch { Add-ErrorFinding $P 'Entra ID' 'Security defaults' $_ }

try {
    $caPolicies = @(Invoke-GraphGet 'v1.0/identity/conditionalAccess/policies')
    Save-Raw 'Entra_ConditionalAccessPolicies' $caPolicies
    $on  = @($caPolicies | Where-Object { $_.state -eq 'enabled' })
    $rep = @($caPolicies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'Policies (enabled / report-only / total)' `
        -Current ("{0} / {1} / {2}" -f $on.Count, $rep.Count, $caPolicies.Count) -Expected 'Information' -Status 'Info' -Severity 'Info' -Reference $Ref.CaPlan

    function Test-Grant { param($p, [string]$c) return (@($p.grantControls.builtInControls) -contains $c) }
    function Test-AllUsers { param($p) return (@($p.conditions.users.includeUsers) -contains 'All') }
    function Test-AllApps  { param($p) return (@($p.conditions.applications.includeApplications) -contains 'All') }
    function Test-Mfa      { param($p) return ((Test-Grant $p 'mfa') -or ($null -ne $p.grantControls.authenticationStrength)) }

    $legacy = @($on | Where-Object { (Test-AllUsers $_) -and (Test-Grant $_ 'block') -and ((@($_.conditions.clientAppTypes) -contains 'exchangeActiveSync') -or (@($_.conditions.clientAppTypes) -contains 'other')) })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'Legacy authentication blocked for all users' `
        -Current $(if ($legacy.Count) { @($legacy | ForEach-Object { $_.displayName }) } else { 'No enabled policy' }) -Expected 'Enabled block policy' `
        -Status $(if ($legacy.Count) { 'Pass' } else { 'Fail' }) -Severity 'High' -Reference $Ref.CaPlan

    $mfaAll = @($on | Where-Object { (Test-AllUsers $_) -and (Test-AllApps $_) -and (Test-Mfa $_) })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'MFA required for all users, all resources' `
        -Current $(if ($mfaAll.Count) { @($mfaAll | ForEach-Object { $_.displayName }) } else { 'No enabled policy' }) -Expected 'Enabled policy' `
        -Status $(if ($mfaAll.Count) { 'Pass' } else { 'Fail' }) -Severity 'High' -Reference $Ref.CaPlan

    $admin = @($on | Where-Object { (@($_.conditions.users.includeRoles) -contains $GlobalAdminRoleId) -and (Test-Mfa $_) })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'MFA required for administrator roles' `
        -Current $(if ($admin.Count) { @($admin | ForEach-Object { $_.displayName }) } else { 'No enabled policy targeting Global Administrator' }) -Expected 'Enabled policy' `
        -Status $(if ($admin.Count -or $mfaAll.Count) { 'Pass' } else { 'Fail' }) -Severity 'High' -Reference $Ref.CaPlan

    $phr = @($on | Where-Object { (@($_.conditions.users.includeRoles) -contains $GlobalAdminRoleId) -and ($_.grantControls.authenticationStrength.id -eq $PhishResistantStrength) })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'Phishing-resistant MFA (authentication strength) for administrators' `
        -Current $(if ($phr.Count) { @($phr | ForEach-Object { $_.displayName }) } else { 'Not enforced' }) -Expected 'Enforced' `
        -Status $(if ($phr.Count) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.AuthStr

    $sir = @($on | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 })
    $ur  = @($on | Where-Object { @($_.conditions.userRiskLevels).Count -gt 0 })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'Sign-in risk based policy' `
        -Current $(if ($sir.Count) { @($sir | ForEach-Object { $_.displayName }) } else { 'None' }) -Expected 'Enabled (Entra ID P2)' `
        -Status $(if ($sir.Count) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -AttackDisruption 'Yes' -Reference $Ref.CaPlan `
        -Notes 'Automated response on risky sign-ins complements attack disruption out of hours.'
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Conditional Access' -Check 'User risk based policy' `
        -Current $(if ($ur.Count) { @($ur | ForEach-Object { $_.displayName }) } else { 'None' }) -Expected 'Enabled (Entra ID P2)' `
        -Status $(if ($ur.Count) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -AttackDisruption 'Yes' -Reference $Ref.CaPlan

    $portal = @($on | Where-Object { @($_.conditions.applications.includeApplications) -contains 'MicrosoftAdminPortals' })
    $devAdm = @($on | Where-Object { (@($_.conditions.users.includeRoles).Count -gt 0) -and ((Test-Grant $_ 'compliantDevice') -or (Test-Grant $_ 'domainJoinedDevice') -or $_.conditions.devices) })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Admin access to security.microsoft.com' -Check 'Policies targeting Microsoft Admin Portals' `
        -Current $(if ($portal.Count) { @($portal | ForEach-Object { $_.displayName }) } else { 'None' }) -Expected 'Admin portals protected (MFA / phishing-resistant)' `
        -Status 'Info' -Severity 'Info' -Reference $Ref.CaPlan
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Admin access to security.microsoft.com' -Check 'Policies restricting admin roles to compliant / managed devices' `
        -Current $(if ($devAdm.Count) { @($devAdm | ForEach-Object { $_.displayName }) } else { 'None' }) `
        -Expected 'Admins restricted to managed devices; break-glass accounts excluded so the portal stays reachable from any device' `
        -Status 'Info' -Severity 'Info' -Reference $Ref.BreakGlass
} catch { Add-ErrorFinding $P 'Entra ID' 'Conditional Access policies' $_ }

# Privileged roles
$gaUsers = @()
try {
    $pimEligibleTotal = 0
    foreach ($rn in $RoleIds.Keys) {
        $rid = $RoleIds[$rn]
        $flt = [uri]::EscapeDataString("roleDefinitionId eq '$rid'")
        $act = @(Invoke-GraphGet ("v1.0/roleManagement/directory/roleAssignments?`$filter={0}&`$expand=principal" -f $flt))
        $eli = @()
        try { $eli = @(Invoke-GraphGet ("v1.0/roleManagement/directory/roleEligibilitySchedules?`$filter={0}&`$expand=principal" -f $flt)) } catch { }
        $pimEligibleTotal += $eli.Count
        Save-Raw ("Entra_Role_{0}" -f ($rn -replace '\s', '')) @{ Active = $act; Eligible = $eli }
        $guests = @($act + $eli | Where-Object { $_.principal.userPrincipalName -match '#EXT#' })
        $synced = @($act | Where-Object { $_.principal.onPremisesSyncEnabled -eq $true })
        if ($rid -eq $GlobalAdminRoleId) {
            $gaUsers = @($act | Where-Object { $_.principal.'@odata.type' -eq '#microsoft.graph.user' } | ForEach-Object { $_.principal })
            $n = $act.Count
            Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Privileged roles' -Check 'Global Administrator: permanently active assignments' `
                -Current $n -Expected '2 - 5 (break-glass accounts + minimal standing access; others eligible via PIM)' `
                -Status $(if ($n -ge 2 -and $n -le 5) { 'Pass' } elseif ($n -lt 2) { 'Warning' } else { 'Fail' }) -Severity 'High' -Reference $Ref.Pim
        }
        Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Privileged roles' -Check ("{0}: active / eligible assignments" -f $rn) `
            -Current ("{0} / {1}" -f $act.Count, $eli.Count) -Expected 'Mostly eligible (just-in-time) assignments' `
            -Status $(if ($act.Count -gt 0 -and $eli.Count -eq 0 -and $rid -ne $GlobalAdminRoleId -and $act.Count -gt 2) { 'Warning' } else { 'Info' }) -Severity 'Low' -Reference $Ref.Pim
        if ($guests.Count) {
            Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Privileged roles' -Check ("{0}: guest accounts assigned" -f $rn) `
                -Current @($guests | ForEach-Object { $_.principal.userPrincipalName }) -Expected 'None' -Status 'Fail' -Severity 'High' -Reference $Ref.Pim
        }
        if ($synced.Count -and $rid -in @($GlobalAdminRoleId, $RoleIds['Security Administrator'], $RoleIds['Privileged Role Administrator'])) {
            Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Privileged roles' -Check ("{0}: on-premises synced accounts assigned" -f $rn) `
                -Current @($synced | ForEach-Object { $_.principal.userPrincipalName }) -Expected 'Cloud-only admin accounts' -Status 'Fail' -Severity 'High' -Reference $Ref.Pim `
                -Notes 'A compromised on-premises AD must not lead to cloud admin takeover.'
        }
    }
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Privileged roles' -Check 'Privileged Identity Management in use (eligible assignments in privileged roles)' `
        -Current $pimEligibleTotal -Expected '> 0' -Status $(if ($pimEligibleTotal -gt 0) { 'Pass' } else { 'Warning' }) -Severity 'Medium' -Reference $Ref.Pim
} catch { Add-ErrorFinding $P 'Entra ID' 'Privileged role assignments' $_ }

# Break-glass accounts: permanent cloud-only Global Admins excluded from all enabled CA policies, with FIDO2
try {
    $enabledCa = @($caPolicies | Where-Object { $_.state -eq 'enabled' })
    $groupCache = @{}
    function Get-ExcludedUserIds {
        param($Policy)
        $ids = New-Object System.Collections.Generic.HashSet[string]
        foreach ($u in @($Policy.conditions.users.excludeUsers)) { if ($u) { [void]$ids.Add($u) } }
        foreach ($g in @($Policy.conditions.users.excludeGroups)) {
            if (-not $g) { continue }
            if (-not $groupCache.ContainsKey($g)) {
                try { $groupCache[$g] = @(Invoke-GraphGet ("v1.0/groups/{0}/transitiveMembers?`$select=id" -f $g) | ForEach-Object { $_.id }) } catch { $groupCache[$g] = @() }
            }
            foreach ($m in $groupCache[$g]) { [void]$ids.Add($m) }
        }
        return ,$ids
    }
    $exclSets = New-Object System.Collections.Generic.List[object]
    foreach ($pol in $enabledCa) { $exclSets.Add((Get-ExcludedUserIds $pol)) }
    $candidates = @()
    foreach ($u in $gaUsers) {
        $excludedFrom = 0
        foreach ($set in $exclSets) { if ($set.Contains([string]$u.id)) { $excludedFrom++ } }
        $detail = $null
        try { $detail = Invoke-GraphGet ("v1.0/users/{0}?`$select=id,userPrincipalName,accountEnabled,onPremisesSyncEnabled,signInActivity" -f $u.id) } catch {
            try { $detail = Invoke-GraphGet ("v1.0/users/{0}?`$select=id,userPrincipalName,accountEnabled,onPremisesSyncEnabled" -f $u.id) } catch { }
        }
        $fido = $null
        try { $fido = @(Invoke-GraphGet ("v1.0/users/{0}/authentication/fido2Methods" -f $u.id)).Count } catch { }
        $candidates += [PSCustomObject]@{
            UserPrincipalName = $u.userPrincipalName
            CloudOnly         = -not ($detail.onPremisesSyncEnabled -eq $true)
            Enabled           = $detail.accountEnabled
            ExcludedFromCa    = ("{0} of {1}" -f $excludedFrom, $enabledCa.Count)
            ExcludedFromAllCa = ($enabledCa.Count -gt 0 -and $excludedFrom -eq $enabledCa.Count)
            Fido2Keys         = $fido
            LastSignIn        = $detail.signInActivity.lastSignInDateTime
        }
    }
    Save-Raw 'Entra_GlobalAdmins_BreakGlassAnalysis' $candidates -Csv
    $bg = @($candidates | Where-Object { $_.ExcludedFromAllCa -and $_.CloudOnly })
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Break-glass accounts' -Check 'Emergency access accounts (permanent cloud-only Global Admins excluded from all enabled CA policies)' `
        -Current $(if ($bg.Count) { @($bg | ForEach-Object { $_.UserPrincipalName }) } else { 'None identified' }) -Expected '2 accounts' `
        -Status $(if ($bg.Count -ge 2) { 'Pass' } elseif ($bg.Count -eq 1) { 'Warning' } else { 'Fail' }) -Severity 'High' -AttackDisruption 'Yes' `
        -Reference $Ref.BreakGlass -Notes 'Keeps the tenant and security.microsoft.com reachable if admins are locked out or corporate devices are unavailable. If break-glass accounts are excluded only from some policies, see Raw\Entra_GlobalAdmins_BreakGlassAnalysis.csv.'
    foreach ($b in $bg) {
        Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Break-glass accounts' -Check 'Phishing-resistant credential (FIDO2) registered' -Object $b.UserPrincipalName `
            -Current $(if ($null -eq $b.Fido2Keys) { 'Unknown' } else { "$($b.Fido2Keys) key(s)" }) -Expected '>= 1 FIDO2 key (stored securely, separate locations)' `
            -Status $(if ($b.Fido2Keys -ge 1) { 'Pass' } else { 'Fail' }) -Severity 'High' -Reference $Ref.BreakGlass
        Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Break-glass accounts' -Check 'Last sign-in (validate regularly; alert on every use)' -Object $b.UserPrincipalName `
            -Current $(if ($b.LastSignIn) { $b.LastSignIn } else { 'Unknown / never' }) -Expected 'Tested periodically; sign-in alert configured' -Status 'Info' -Severity 'Info' -Reference $Ref.BreakGlass
    }
} catch { Add-ErrorFinding $P 'Entra ID' 'Break-glass analysis' $_ }

# Authentication methods
try {
    $amp = Invoke-GraphGet 'v1.0/policies/authenticationMethodsPolicy'
    Save-Raw 'Entra_AuthenticationMethodsPolicy' $amp
    $cfg = @{}
    foreach ($c in @($amp.authenticationMethodConfigurations)) { $cfg[$c.id] = $c.state }
    Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Authentication methods' -Check 'FIDO2 security keys / passkeys enabled' -Current $cfg['Fido2'] -Expected 'enabled' `
        -Status $(if ($cfg['Fido2'] -eq 'enabled') { 'Pass' } else { 'Fail' }) -Severity 'High' -Reference $Ref.AuthStr -Notes 'Required for phishing-resistant break-glass and admin accounts.'
    foreach ($weak in 'Sms','Voice') {
        Add-Finding -Prefix $P -Workload 'Entra ID' -Category 'Authentication methods' -Check "$weak authentication method" -Current $cfg[$weak] -Expected 'disabled (or limited)' `
            -Status $(if ($cfg[$weak] -ne 'enabled') { 'Pass' } else { 'Warning' }) -Severity 'Low' -Reference $Ref.AuthStr
    }
} catch { Add-ErrorFinding $P 'Entra ID' 'Authentication methods policy' $_ }
#endregion

#region ---------------------------------------------------------------- 11. Manual checklist (no public read API)
Write-Section '11. Manual checklist (settings without a read API)'
$P = 'MAN'
$manual = @(
    @('Defender for Endpoint','Advanced features','Automated investigation','On','System > Settings > Endpoints > General > Advanced features','Yes','High',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Automatically resolve alerts','On','System > Settings > Endpoints > General > Advanced features','Yes','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Tamper protection (tenant-wide)','On','System > Settings > Endpoints > General > Advanced features','Yes','High',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','EDR in block mode','On','System > Settings > Endpoints > General > Advanced features','Yes','High',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Allow or block file','On','System > Settings > Endpoints > General > Advanced features','No','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Custom network indicators','On (requires network protection in block mode)','System > Settings > Endpoints > General > Advanced features','No','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Live response / Live response for servers / Unsigned script execution','On / deliberate decision / Off','System > Settings > Endpoints > General > Advanced features','No','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Restrict correlation to within scoped device groups','Off','System > Settings > Endpoints > General > Advanced features','Yes','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Microsoft Defender for Cloud Apps integration','On','System > Settings > Endpoints > General > Advanced features','Yes','Medium',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Microsoft Intune connection','On','System > Settings > Endpoints > General > Advanced features','No','Low',$Ref.MdeAdv),
    @('Defender for Endpoint','Advanced features','Preview features','On (some disruption capabilities, e.g. automatic device isolation, are in preview)','System > Settings > Microsoft Defender XDR > Preview features','Yes','Medium',$Ref.Disruption),
    @('Defender for Endpoint','Device discovery','Discovery mode','Standard discovery (required for the automatic Contain device action)','System > Settings > Device discovery > Discovery setup','Yes','High',$Ref.Disruption),
    @('Defender for Endpoint','Device groups','Remediation level - workstations','Full - remediate threats automatically','System > Settings > Endpoints > Permissions > Device groups','Yes','High',$Ref.MdeAuto),
    @('Defender for Endpoint','Device groups','Remediation level - servers','Full recommended; Semi still allows attack disruption without approval; "No automated response" excludes the group from automated containment (use for very few devices only)','System > Settings > Endpoints > Permissions > Device groups','Yes','High',$Ref.Disruption),
    @('Defender for Endpoint','Indicators','Allow indicators (file / IP / URL / certificate)','Only justified allow entries, each with expiry and owner','System > Settings > Endpoints > Rules > Indicators','No','Medium',$Ref.MdeAdv),
    @('Defender XDR','Attack disruption','Automated response exclusions (users / devices)','Only documented exceptions (e.g. service accounts); reviewed regularly','System > Settings > Microsoft Defender XDR > Automated response exclusions / Identity automated response','Yes','High',$Ref.Exclusions),
    @('Defender XDR','Attack disruption','Conflicting automation that re-enables users','No IAM / HR automation re-enables accounts disabled by attack disruption','(process / IAM tooling)','Yes','High',$Ref.Disruption),
    @('Defender XDR','Notifications','Email notifications for incidents and response actions','Configured to a monitored SOC mailbox / on-call','System > Settings > Microsoft Defender XDR > Email notifications','Yes','Medium',$Ref.Disruption),
    @('Defender XDR','Alert tuning','Alert tuning (suppression) rules','No broad rules that hide true positives','System > Settings > Microsoft Defender XDR > Alert tuning','No','Medium',$Ref.Custom),
    @('Defender XDR','Permissions','Unified RBAC','Activated for all workloads; least privilege; SOC roles separated from admin roles','System > Permissions > Microsoft Defender XDR > Roles','No','Medium',$Ref.Urbac),
    @('Defender XDR','Exposure management','Critical asset classification','DCs, AD CS, Entra Connect, key servers classified as critical','System > Settings > Microsoft Defender XDR > Critical asset management','No','Low',$Ref.Critical),
    @('Defender for Identity','Action accounts','Action account configuration','Default LocalSystem impersonation, or gMSA with required permissions','System > Settings > Identities > Manage action accounts','Yes','High',$Ref.MdiAction),
    @('Defender for Identity','Directory service accounts','Directory service account','gMSA, one per forest/domain, least privilege','System > Settings > Identities > Directory service accounts','No','Medium',$Ref.MdiHealth),
    @('Defender for Identity','Coverage','Sensor coverage','Sensor on every DC (incl. RODC), AD FS, AD CS and Entra Connect server','System > Settings > Identities > Sensors','Yes','High',$Ref.Disruption),
    @('Defender for Identity','Entity tags','Sensitive accounts and honeytoken accounts','Tagged','System > Settings > Identities > Entity tags','No','Low',$Ref.MdiHealth),
    @('Defender for Cloud Apps','App connectors','Microsoft 365 connector - all components selected incl. Microsoft Entra ID apps','Connected, all checkboxes selected (mandatory for attack disruption)','System > Settings > Cloud Apps > Connected apps > App connectors','Yes','High',$Ref.Disruption),
    @('Defender for Cloud Apps','Defender for Endpoint integration','Enforce app access (block unsanctioned apps)','On','System > Settings > Cloud Apps > Cloud discovery > Microsoft Defender for Endpoint','No','Low',$Ref.MdaM365),
    @('Defender for Cloud Apps','App governance','App governance','On; OAuth app policies enabled','System > Settings > Cloud Apps > App governance','No','Medium',$Ref.MdaM365),
    @('Entra ID','Break-glass accounts','Monitoring of emergency access sign-ins','Alert on every sign-in of a break-glass account','(Entra ID / Defender alerting)','Yes','High',$Ref.BreakGlass)
)
foreach ($m in $manual) {
    Add-Finding -Prefix $P -Workload $m[0] -Category $m[1] -Check $m[2] -Current 'Verify in portal' -Expected $m[3] -Status 'Manual' `
        -Severity $m[6] -AttackDisruption $m[5] -PortalPath $m[4] -Reference $m[7] -Notes 'No public read API. Please add a screenshot or the value when returning the results.'
}
#endregion

#region ---------------------------------------------------------------- Output (Excel workbook, JSON, raw exports)
Write-Section 'Writing results'
$all = $script:Findings.ToArray()
$script:RunEndUtc = (Get-Date).ToUniversalTime()
$all | ConvertTo-Json -Depth 5 | Out-File -FilePath (Join-Path $OutputPath 'Findings.json') -Encoding utf8

# ---- Excel helpers (EPPlus through the ImportExcel module; Excel itself is not needed) ----------------------
$script:XlColors = @{
    Blue = '0F5FD7'; Purple = '5B2FC9'; Teal = '0B8A80'; Navy = '1F2A44'; Grey = '6B7280'; Line = 'D9DEE7'; Panel = 'F5F7FB'
    Orange = 'ED7D31'; OrangeTint = 'FCE4D6'; RedTint = 'FDE8E8'; TealTint = 'E2F3F1'
    High = 'C00000'; Medium = 'ED7D31'; Low = 'FFC000'; OK = '0B8A80'; NotAssessed = 'A6A6A6'; White = 'FFFFFF'
}
# Topic tab per finding-ID prefix (tab order = section order of the script).
$script:PrefixSheets = [ordered]@{
    'LIC' = @('Licences',           'Tenant And Licences')
    'SSC' = @('Secure Score',       'Microsoft Secure Score Controls')
    'SIG' = @('Signal Coverage',    'Workload Signal Coverage (Advanced Hunting)')
    'MDE' = @('Endpoint',           'Defender For Endpoint Posture')
    'MDA' = @('Cloud Apps',         'Defender For Cloud Apps')
    'MDI' = @('Identity',           'Defender For Identity')
    'DET' = @('Custom Detections',  'Custom Detection Rules')
    'INT' = @('Intune',             'Intune Endpoint Security Policies')
    'MDO' = @('Office 365',         'Defender For Office 365 And Exchange Online')
    'ALP' = @('Alert Policies',     'Alert Policies')
    'ENT' = @('Entra ID',           'Entra ID (Conditional Access, Roles, Break Glass, Authentication Methods)')
    'MAN' = @('Manual Checks',      'Manual Checks (Portal Settings Without A Read API)')
}
$script:DataColumns = @('Id', 'Status', 'Severity', 'AttackDisruption', 'Category', 'Check', 'Object', 'CurrentValue', 'ExpectedValue', 'PortalPath', 'Reference', 'Notes')
$script:OrangeTabs = New-Object System.Collections.Generic.List[string]

function Get-FindingPrefix { param($F) return ("$($F.Id)" -replace '-\d+$', '') }
function Test-IsFinding { param($F) return (@('Fail', 'Warning') -contains $F.Status) }

function ConvertTo-XlColor { param([string]$Hex)
    $h = $Hex.TrimStart('#')
    return [System.Drawing.Color]::FromArgb(255, [Convert]::ToInt32($h.Substring(0, 2), 16), [Convert]::ToInt32($h.Substring(2, 2), 16), [Convert]::ToInt32($h.Substring(4, 2), 16)) }

function Set-XlFill { param($Range, [string]$Hex)
    $Range.Style.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
    $Range.Style.Fill.BackgroundColor.SetColor((ConvertTo-XlColor $Hex)) }

function Set-XlFont { param($Range, [string]$Hex = '', [double]$Size = 0, [switch]$Bold, [switch]$Italic)
    if ($Hex) { $Range.Style.Font.Color.SetColor((ConvertTo-XlColor $Hex)) }
    if ($Size -gt 0) { $Range.Style.Font.Size = $Size }
    if ($Bold) { $Range.Style.Font.Bold = $true }
    if ($Italic) { $Range.Style.Font.Italic = $true } }

function Set-XlMerged {
    # Merges a range, writes the value into its first cell and returns the range.
    param($Ws, [int]$Row, [int]$Col, [int]$ToRow, [int]$ToCol, $Value)
    $r = $Ws.Cells[$Row, $Col, $ToRow, $ToCol]
    if ($ToRow -gt $Row -or $ToCol -gt $Col) { $r.Merge = $true }
    $Ws.Cells[$Row, $Col].Value = $Value
    return , $r }   # the comma keeps the range as one object (a range is enumerable)

function ConvertTo-XlValue { param($Value)
    # Numbers stay numbers; everything else is written as text (Excel limit: 32,767 characters per cell).
    if ($null -eq $Value) { return '' }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) { return $Value }
    $t = if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { (@($Value) | ForEach-Object { "$_" }) -join ', ' } else { "$Value" }
    if ($t.Length -gt 32000) { $t = $t.Substring(0, 32000) + ' ...(truncated, see Findings.json)' }
    return $t }

function Get-XlStateColor { param([string]$Value)
    switch ($Value) {
        'High'    { return $script:XlColors.High }   'Medium' { return $script:XlColors.Medium } 'Low' { return $script:XlColors.Low }
        'Fail'    { return $script:XlColors.High }   'Warning' { return $script:XlColors.Orange } 'Pass' { return $script:XlColors.OK }
        'Manual'  { return $script:XlColors.Purple } 'Info' { return $script:XlColors.Blue }
        'Yes'     { return $script:XlColors.Purple }
        'Assessed' { return $script:XlColors.OK }    'Findings' { return $script:XlColors.Orange }
        default   { return $script:XlColors.NotAssessed } } }

function Get-TabState { param([object[]]$Rows)
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) { return 'NotAssessed' }
    if (@($Rows | Where-Object { Test-IsFinding $_ }).Count -gt 0) { return 'Finding' }
    if (@($Rows | Where-Object { $_.Status -ne 'Error' }).Count -eq 0) { return 'NotAssessed' }
    return 'OK' }

function Set-XlTabColor { param($Ws, [string]$State)
    switch ($State) {
        'Finding'     { $Ws.TabColor = ConvertTo-XlColor $script:XlColors.Orange }
        'NotAssessed' { $Ws.TabColor = ConvertTo-XlColor $script:XlColors.NotAssessed }
        'Summary'     { $Ws.TabColor = ConvertTo-XlColor $script:XlColors.Blue } } }

function Set-XlChartColors {
    # Colors the series of a chart (or, with -ByPoint, the points of its first series) in the chart XML.
    param($Chart, [string[]]$Colors, [switch]$ByPoint, [switch]$Bar)
    try {
        $xml = $Chart.ChartXml
        $cUri = 'http://schemas.openxmlformats.org/drawingml/2006/chart'
        $aUri = 'http://schemas.openxmlformats.org/drawingml/2006/main'
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('c', $cUri); $ns.AddNamespace('a', $aUri)
        $addFill = {
            param($Parent, [string]$Hex, $After)
            $sp = $xml.CreateElement('c', 'spPr', $cUri)
            $fill = $xml.CreateElement('a', 'solidFill', $aUri)
            $clr = $xml.CreateElement('a', 'srgbClr', $aUri); [void]$clr.SetAttribute('val', $Hex)
            [void]$fill.AppendChild($clr); [void]$sp.AppendChild($fill)
            if ($null -ne $After) { [void]$Parent.InsertAfter($sp, $After) } else { [void]$Parent.AppendChild($sp) }
        }
        $sers = @($xml.SelectNodes('//c:ser', $ns))
        if ($ByPoint) {
            if ($sers.Count -eq 0) { return }
            $ser = $sers[0]
            $anchor = $ser.SelectSingleNode('c:dLbls|c:trendline|c:errBars|c:cat|c:val', $ns)
            for ($i = 0; $i -lt $Colors.Count; $i++) {
                $dPt = $xml.CreateElement('c', 'dPt', $cUri)
                $idx = $xml.CreateElement('c', 'idx', $cUri); [void]$idx.SetAttribute('val', "$i"); [void]$dPt.AppendChild($idx)
                if ($Bar) { $inv = $xml.CreateElement('c', 'invertIfNegative', $cUri); [void]$inv.SetAttribute('val', '0'); [void]$dPt.AppendChild($inv) }
                & $addFill $dPt $Colors[$i] $null
                if ($anchor) { [void]$ser.InsertBefore($dPt, $anchor) } else { [void]$ser.AppendChild($dPt) }
            }
        } else {
            for ($i = 0; $i -lt $sers.Count -and $i -lt $Colors.Count; $i++) {
                $ser = $sers[$i]
                $old = $ser.SelectSingleNode('c:spPr', $ns)
                if ($old) { [void]$ser.RemoveChild($old) }
                $after = $ser.SelectSingleNode('c:tx', $ns)
                if (-not $after) { $after = $ser.SelectSingleNode('c:order', $ns) }
                & $addFill $ser $Colors[$i] $after
            }
        }
    } catch { Write-Warning ('Chart colors not applied: ' + $_.Exception.Message) }
}

function Add-XlChart {
    # Adds a chart to the Summary tab. $Series: list of @{ Name; Column } (columns of the ChartData tab).
    param($Ws, $Data, [string]$Name, [string]$Type, [string]$Title, [int]$FirstRow, [int]$LastRow, [object[]]$Series,
          [int]$Row, [int]$Col, [int]$Width = 610, [int]$Height = 330, [string[]]$Colors, [switch]$ByPoint, [switch]$TopDown)
    $chart = $Ws.Drawings.AddChart($Name, [OfficeOpenXml.Drawing.Chart.eChartType]::$Type)
    foreach ($s in $Series) {
        $ser = $chart.Series.Add($Data.Cells[$FirstRow, $s.Column, $LastRow, $s.Column], $Data.Cells[$FirstRow, 1, $LastRow, 1])
        $ser.Header = $s.Name
    }
    $chart.Title.Text = $Title
    try { $chart.Title.Font.Size = 12; $chart.Title.Font.Bold = $true; $chart.Title.Font.Color = ConvertTo-XlColor $script:XlColors.Navy } catch { }
    $chart.SetPosition($Row, 0, $Col, 0)
    $chart.SetSize($Width, $Height)
    try { $chart.DataLabel.ShowValue = $true } catch { }
    try { $chart.GapWidth = 60 } catch { }
    if ($Series.Count -gt 1) { $chart.Legend.Position = [OfficeOpenXml.Drawing.Chart.eLegendPosition]::Bottom } else { try { $chart.Legend.Remove() } catch { } }
    if ($TopDown) { try { $chart.XAxis.Orientation = [OfficeOpenXml.Drawing.Chart.eAxisOrientation]::MaxMin } catch { } }
    Set-XlChartColors -Chart $chart -Colors $Colors -ByPoint:$ByPoint -Bar
    return $chart
}

function Add-XlDataSheet {
    # One topic tab: title, status line, an Excel table (filter, banding), Fail/Warning rows shaded light orange.
    param($Package, [string]$Sheet, [string]$Title, [string[]]$Columns, [object[]]$Rows, [string]$Note)
    $Rows = @(@($Rows) | Where-Object { $null -ne $_ })
    $ws = $Package.Workbook.Worksheets.Add($Sheet)
    $ws.View.ShowGridLines = $false
    $state = Get-TabState $Rows
    $nFind = @($Rows | Where-Object { Test-IsFinding $_ }).Count
    $hasStatus = $Columns -contains 'Status'

    $ws.Cells[1, 1].Value = $Title
    Set-XlFont $ws.Cells[1, 1] $script:XlColors.Navy 14 -Bold
    $line = if ($state -eq 'NotAssessed' -and $Rows.Count -gt 0) { 'Not assessed (could not be read, see Notes)' } elseif ($Rows.Count -eq 0) { 'No entries' } else { 'Collected' }
    $line = "{0}. {1} row(s)" -f $line, $Rows.Count
    if ($hasStatus) { $line = "{0}, {1} finding(s) (Fail or Warning) shaded orange" -f $line, $nFind }
    if ($Note) { $line = "{0}. {1}" -f $line, $Note }
    $ws.Cells[2, 1].Value = $line
    Set-XlFont $ws.Cells[2, 1] $(if ($state -eq 'Finding') { $script:XlColors.Orange } else { $script:XlColors.Grey }) 10 -Italic

    for ($c = 0; $c -lt $Columns.Count; $c++) { $ws.Cells[4, ($c + 1)].Value = $Columns[$c] }
    $arrays = New-Object System.Collections.Generic.List[object[]]
    $findRows = New-Object System.Collections.Generic.List[int]
    $i = 0
    foreach ($r in $Rows) {
        $vals = New-Object System.Collections.Generic.List[object]
        foreach ($col in $Columns) { $vals.Add((ConvertTo-XlValue $r.$col)) }
        $arrays.Add($vals.ToArray())
        if ($hasStatus -and (Test-IsFinding $r)) { $findRows.Add(5 + $i) }
        $i++
    }
    if ($arrays.Count -eq 0) {
        $empty = New-Object object[] $Columns.Count
        $empty[0] = '(no entries)'
        $arrays.Add($empty)
    }
    $ws.Cells[5, 1].LoadFromArrays($arrays)
    $last = 4 + $arrays.Count
    $tbl = $ws.Tables.Add($ws.Cells[4, 1, $last, $Columns.Count], ('tbl' + ($Sheet -replace '[^A-Za-z0-9]', '')))
    $tbl.TableStyle = [OfficeOpenXml.Table.TableStyles]::Medium2
    foreach ($fr in $findRows) {
        Set-XlFill $ws.Cells[$fr, 1, $fr, $Columns.Count] $script:XlColors.OrangeTint
        Set-XlFont $ws.Cells[$fr, 1] $script:XlColors.Orange -Bold
    }
    # Status, severity and attack-disruption columns in color.
    for ($c = 0; $c -lt $Columns.Count; $c++) {
        if (@('Severity', 'Status', 'AttackDisruption') -notcontains $Columns[$c]) { continue }
        for ($r = 5; $r -le $last; $r++) {
            $v = "$($ws.Cells[$r, ($c + 1)].Value)"
            if (@('High', 'Medium', 'Low', 'Pass', 'Fail', 'Warning', 'Manual', 'Info', 'Error', 'Yes') -contains $v) {
                Set-XlFont $ws.Cells[$r, ($c + 1)] (Get-XlStateColor $v) -Bold
            }
        }
    }
    # Reference URLs as hyperlinks.
    $refCol = [Array]::IndexOf($Columns, 'Reference')
    if ($refCol -ge 0) {
        for ($r = 5; $r -le $last; $r++) {
            $u = "$($ws.Cells[$r, ($refCol + 1)].Value)"
            if ($u -match '^https://') { try { $ws.Cells[$r, ($refCol + 1)].Hyperlink = [Uri]$u; Set-XlFont $ws.Cells[$r, ($refCol + 1)] $script:XlColors.Blue } catch { } }
        }
    }
    # Column widths from the content (first 300 rows), long text wraps.
    for ($c = 0; $c -lt $Columns.Count; $c++) {
        $max = $Columns[$c].Length; $n = 0
        foreach ($a in $arrays) { if ($n -ge 300) { break }; $len = "$($a[$c])".Length; if ($len -gt $max) { $max = $len }; $n++ }
        $ws.Column($c + 1).Width = [Math]::Min(60, [Math]::Max(10, $max + 3))
        if ($max -gt 60) { $ws.Cells[5, ($c + 1), $last, ($c + 1)].Style.WrapText = $true }
    }
    $ws.Cells[5, 1, $last, $Columns.Count].Style.VerticalAlignment = [OfficeOpenXml.Style.ExcelVerticalAlignment]::Top
    $ws.View.FreezePanes(5, 1)
    Set-XlTabColor $ws $state
    if ($state -eq 'Finding' -and -not $script:OrangeTabs.Contains($Sheet)) { $script:OrangeTabs.Add($Sheet) }
    return $ws
}

function Add-XlKpi {
    # KPI tile over two columns: label, value, sub text. Orange when it signals a finding.
    param($Ws, [int]$Row, [int]$Col, [string]$Label, $Value, [string]$Sub, [bool]$Alert)
    $box = $Ws.Cells[$Row, $Col, ($Row + 2), ($Col + 1)]
    Set-XlFill $box $(if ($Alert) { $script:XlColors.OrangeTint } else { $script:XlColors.Panel })
    $box.Style.Border.BorderAround([OfficeOpenXml.Style.ExcelBorderStyle]::Thin, (ConvertTo-XlColor $script:XlColors.Line))
    $top = $Ws.Cells[$Row, $Col, $Row, ($Col + 1)]
    $top.Style.Border.Top.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Thick
    $top.Style.Border.Top.Color.SetColor((ConvertTo-XlColor $(if ($Alert) { $script:XlColors.Orange } else { $script:XlColors.Blue })))
    $l = Set-XlMerged $Ws $Row $Col $Row ($Col + 1) $Label.ToUpperInvariant()
    Set-XlFont $l $script:XlColors.Grey 9 -Bold
    $v = Set-XlMerged $Ws ($Row + 1) $Col ($Row + 1) ($Col + 1) $(if ($null -eq $Value) { 'n/a' } else { $Value })
    Set-XlFont $v $(if ($null -eq $Value) { $script:XlColors.NotAssessed } elseif ($Alert) { $script:XlColors.Orange } else { $script:XlColors.Navy }) 22 -Bold
    $s = Set-XlMerged $Ws ($Row + 2) $Col ($Row + 2) ($Col + 1) $Sub
    Set-XlFont $s $script:XlColors.Grey 9
    foreach ($x in @($l, $v, $s)) { $x.Style.HorizontalAlignment = [OfficeOpenXml.Style.ExcelHorizontalAlignment]::Center }
}

function Add-XlSummaryTable {
    # Table block on the Summary tab. $Spans: column span of each field (sum = 12 columns A..L).
    param($Ws, [int]$Row, [string]$Heading, [string[]]$Headers, [int[]]$Spans, [object[]]$Rows, [int[]]$ColorFields = @())
    $h = Set-XlMerged $Ws $Row 1 $Row 12 $Heading
    Set-XlFont $h $script:XlColors.Purple 13 -Bold
    $Row += 1
    $c = 1
    for ($i = 0; $i -lt $Headers.Count; $i++) {
        $cell = Set-XlMerged $Ws $Row $c $Row ($c + $Spans[$i] - 1) $Headers[$i]
        Set-XlFill $cell $script:XlColors.Blue; Set-XlFont $cell $script:XlColors.White 10 -Bold
        $c += $Spans[$i]
    }
    foreach ($r in $Rows) {
        $Row += 1
        $c = 1
        for ($i = 0; $i -lt $Headers.Count; $i++) {
            $val = ConvertTo-XlValue $r[$i]
            $cell = Set-XlMerged $Ws $Row $c $Row ($c + $Spans[$i] - 1) $val
            $cell.Style.WrapText = $true
            $cell.Style.VerticalAlignment = [OfficeOpenXml.Style.ExcelVerticalAlignment]::Top
            $cell.Style.Border.Bottom.Style = [OfficeOpenXml.Style.ExcelBorderStyle]::Thin
            $cell.Style.Border.Bottom.Color.SetColor((ConvertTo-XlColor $script:XlColors.Line))
            if ($ColorFields -contains $i) { Set-XlFont $cell (Get-XlStateColor "$val") -Bold }
            $c += $Spans[$i]
        }
        $longest = 0
        for ($i = 0; $i -lt $Headers.Count; $i++) { $q = "$($r[$i])".Length / [Math]::Max(1, $Spans[$i] * 13); if ($q -gt $longest) { $longest = $q } }
        $Ws.Row($Row).Height = 15 * [Math]::Max(1, [Math]::Min(12, [Math]::Ceiling($longest)))
    }
    return ($Row + 2)
}

function Export-AssessmentWorkbook {
    param([object[]]$All, [string]$Path)
    Import-Module ImportExcel -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $sevOrder  = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
    $statOrder = @{ 'Fail' = 0; 'Warning' = 1; 'Error' = 2; 'Manual' = 3; 'Pass' = 4; 'Info' = 5 }
    $cnt = { param($rows, [string]$s) @($rows | Where-Object { $_.Status -eq $s }).Count }
    $tenantName = "$(($All | Where-Object { $_.Check -eq 'Tenant name' } | Select-Object -First 1).CurrentValue)"
    $ad = @($All | Where-Object { $_.AttackDisruption -eq 'Yes' })
    $m = [ordered]@{
        Checks = $All.Count; Fail = (& $cnt $All 'Fail'); Warning = (& $cnt $All 'Warning'); Pass = (& $cnt $All 'Pass')
        Manual = (& $cnt $All 'Manual'); Info = (& $cnt $All 'Info'); Error = (& $cnt $All 'Error')
        FailHigh = @($All | Where-Object { $_.Status -eq 'Fail' -and $_.Severity -eq 'High' }).Count
        AdChecks = $ad.Count; AdGaps = @($ad | Where-Object { Test-IsFinding $_ }).Count; AdPass = (& $cnt $ad 'Pass')
        AdManual = (& $cnt $ad 'Manual'); AdError = (& $cnt $ad 'Error')
        SecureScore = $(if ($null -ne $script:SecureScorePct) { "{0}%" -f $script:SecureScorePct } else { $null })
    }
    $script:OrangeTabs.Clear()
    $summaryOk = $true
    $pkg = New-Object OfficeOpenXml.ExcelPackage (New-Object System.IO.FileInfo($Path))
    try {
        try {
            $normal = @($pkg.Workbook.Styles.NamedStyles | Where-Object { $_.Name -eq 'Normal' }) | Select-Object -First 1
            if ($normal) { $normal.Style.Font.Name = 'Segoe UI'; $normal.Style.Font.Size = 10 }
        } catch { }
        $pkg.Workbook.Properties.Title   = 'Defender XDR Settings Assessment'
        $pkg.Workbook.Properties.Subject = "$tenantName ($script:TenantIdText)"
        $pkg.Workbook.Properties.Author  = $script:Operator
        $pkg.Workbook.Properties.Company = 'CT-XDR Settings Assessment'

        $ws = $pkg.Workbook.Worksheets.Add('Summary')

        # ---- Topic tabs ----------------------------------------------------------------------------------
        $areas = New-Object System.Collections.Generic.List[object]
        $addTab = {
            param([string]$Sheet, [string]$Title, $Columns, $Rows, [string]$Note)
            try { [void](Add-XlDataSheet -Package $pkg -Sheet $Sheet -Title $Title -Columns $Columns -Rows $Rows -Note $Note); return $true }
            catch {
                Write-Warning ("Tab '{0}' could not be written (rows are in Findings.json): {1}" -f $Sheet, $_.Exception.Message)
                try { if ($null -ne $pkg.Workbook.Worksheets[$Sheet]) { $pkg.Workbook.Worksheets.Delete($Sheet) } } catch { }
                if ($script:OrangeTabs.Contains($Sheet)) { [void]$script:OrangeTabs.Remove($Sheet) }
                return $false
            }
        }
        $sortRows = { param($rows) @($rows | Sort-Object @{ e = { $statOrder[$_.Status] } }, @{ e = { $sevOrder[$_.Severity] } }, Id) }
        [void](& $addTab 'Attack Disruption' 'Attack Disruption Prerequisites And Related Settings' (@('Workload') + $script:DataColumns) (& $sortRows $ad) 'Focus of the review: every check that automatic attack disruption depends on')
        foreach ($pf in $script:PrefixSheets.Keys) {
            $rows = @($All | Where-Object { (Get-FindingPrefix $_) -eq $pf })
            if ($rows.Count -eq 0 -and @('ALP') -contains $pf) { continue }   # optional section not run
            $sheet = $script:PrefixSheets[$pf][0]
            $cols = if ($pf -eq 'SSC') { @('Workload') + $script:DataColumns } else { $script:DataColumns }
            $note = if ($rows.Count -eq 0) { 'Section skipped or not run' } else { '' }
            [void](& $addTab $sheet $script:PrefixSheets[$pf][1] $cols (& $sortRows $rows) $note)
            $st = Get-TabState $rows
            $nF = @($rows | Where-Object { Test-IsFinding $_ }).Count
            $areas.Add(@($script:PrefixSheets[$pf][1], $sheet,
                $(switch ($st) { 'Finding' { 'Findings' } 'OK' { 'Assessed' } default { 'Not assessed' } }),
                $(if ($rows.Count -eq 0) { 'skipped (switch) or not run' }
                  elseif ($st -eq 'NotAssessed') { 'could not be read: ' + (@($rows | Select-Object -First 1).CurrentValue) }
                  else { "{0} check(s): {1} Fail, {2} Warning, {3} Pass, {4} Manual, {5} Error" -f $rows.Count, (& $cnt $rows 'Fail'), (& $cnt $rows 'Warning'), (& $cnt $rows 'Pass'), (& $cnt $rows 'Manual'), (& $cnt $rows 'Error') })))
        }
        $other = @($All | Where-Object { $script:PrefixSheets.Keys -notcontains (Get-FindingPrefix $_) })
        if ($other.Count) { [void](& $addTab 'Other' 'Other Findings' (@('Workload') + $script:DataColumns) $other '') }
        $errs = @($All | Where-Object { $_.Status -eq 'Error' })
        [void](& $addTab 'Collection Errors' 'Collection Errors (Settings That Could Not Be Read)' @('Id', 'Workload', 'Check', 'CurrentValue', 'Notes') $errs 'usually a missing licence, role or consent')
        [void](& $addTab 'All Findings' 'All Findings' (@('Workload') + $script:DataColumns) @($All | Sort-Object Id) 'one row per check, for filtering and pivoting')

        # ---- Chart data (hidden tab) and Summary tab -----------------------------------------------------
        try {
            $cd = $pkg.Workbook.Worksheets.Add('ChartData')
            $stats = @('Fail', 'Warning', 'Pass', 'Manual', 'Info', 'Error')
            $cd.Cells[1, 1].Value = 'Status'; $cd.Cells[1, 2].Value = 'Checks'
            for ($i = 0; $i -lt $stats.Count; $i++) { $cd.Cells[(2 + $i), 1].Value = $stats[$i]; $cd.Cells[(2 + $i), 2].Value = [int](& $cnt $All $stats[$i]) }
            $cd.Cells[10, 1].Value = 'Area'; $cd.Cells[10, 2].Value = 'Fail'; $cd.Cells[10, 3].Value = 'Warning'; $cd.Cells[10, 4].Value = 'Pass'; $cd.Cells[10, 5].Value = 'Other'
            $ar = @($script:PrefixSheets.Keys | Where-Object { $pf = $_; @($All | Where-Object { (Get-FindingPrefix $_) -eq $pf -and $_.Status -ne 'Manual' }).Count -gt 0 })
            for ($i = 0; $i -lt $ar.Count; $i++) {
                $pf = $ar[$i]; $rows = @($All | Where-Object { (Get-FindingPrefix $_) -eq $pf })
                $cd.Cells[(11 + $i), 1].Value = $script:PrefixSheets[$pf][0]
                $cd.Cells[(11 + $i), 2].Value = [int](& $cnt $rows 'Fail'); $cd.Cells[(11 + $i), 3].Value = [int](& $cnt $rows 'Warning')
                $cd.Cells[(11 + $i), 4].Value = [int](& $cnt $rows 'Pass')
                $cd.Cells[(11 + $i), 5].Value = [int]($rows.Count - (& $cnt $rows 'Fail') - (& $cnt $rows 'Warning') - (& $cnt $rows 'Pass'))
            }
            $open = @($All | Where-Object { Test-IsFinding $_ })
            $cd.Cells[30, 1].Value = 'Severity'; $cd.Cells[30, 2].Value = 'Fail'; $cd.Cells[30, 3].Value = 'Warning'
            $sevs = @('High', 'Medium', 'Low')
            for ($i = 0; $i -lt 3; $i++) {
                $cd.Cells[(31 + $i), 1].Value = $sevs[$i]
                $cd.Cells[(31 + $i), 2].Value = @($open | Where-Object { $_.Severity -eq $sevs[$i] -and $_.Status -eq 'Fail' }).Count
                $cd.Cells[(31 + $i), 3].Value = @($open | Where-Object { $_.Severity -eq $sevs[$i] -and $_.Status -eq 'Warning' }).Count
            }
            $cd.Cells[40, 1].Value = 'Status'; $cd.Cells[40, 2].Value = 'Attack disruption checks'
            for ($i = 0; $i -lt $stats.Count; $i++) { $cd.Cells[(41 + $i), 1].Value = $stats[$i]; $cd.Cells[(41 + $i), 2].Value = [int](& $cnt $ad $stats[$i]) }
            $cd.Hidden = [OfficeOpenXml.eWorkSheetHidden]::Hidden
            $statColors = @($script:XlColors.High, $script:XlColors.Orange, $script:XlColors.OK, $script:XlColors.Purple, $script:XlColors.Blue, $script:XlColors.NotAssessed)

            $ws.View.ShowGridLines = $false
            for ($c = 1; $c -le 12; $c++) { $ws.Column($c).Width = 14.5 }
            $t = Set-XlMerged $ws 1 1 1 12 'Defender XDR Settings Assessment'
            Set-XlFill $t $script:XlColors.Blue; Set-XlFont $t $script:XlColors.White 20 -Bold
            $t.Style.VerticalAlignment = [OfficeOpenXml.Style.ExcelVerticalAlignment]::Center
            $ws.Row(1).Height = 36
            $meta = "{0} ({1})   |   Generated {2} UTC   |   Operator {3}   |   Get-CT-XDR-SettingsAssessment.ps1 v{4}" -f $tenantName, $script:TenantIdText,
                $script:RunEndUtc.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture), $script:Operator, $script:ScriptVersion
            $s2 = Set-XlMerged $ws 2 1 2 12 $meta
            Set-XlFill $s2 $script:XlColors.Purple; Set-XlFont $s2 $script:XlColors.White 10
            $s3 = Set-XlMerged $ws 3 1 3 12 'Read-only assessment: no setting in the tenant was changed. Orange tabs contain findings (Fail or Warning rows shaded orange), grey tabs could not be assessed.'
            Set-XlFont $s3 $script:XlColors.Grey 9 -Italic

            $headline = if (($m.Fail + $m.Warning) -eq 0) { "No open finding: {0} of {1} checks passed, {2} manual, {3} could not be read." -f $m.Pass, $m.Checks, $m.Manual, $m.Error }
                        else { "{0} failed and {1} warning checks of {2} ({3} failed with High severity). Attack disruption: {4} open gap(s) in {5} related checks." -f $m.Fail, $m.Warning, $m.Checks, $m.FailHigh, $m.AdGaps, $m.AdChecks }
            $hl = Set-XlMerged $ws 5 1 5 12 $headline
            $ws.Row(5).Height = 26
            $hl.Style.VerticalAlignment = [OfficeOpenXml.Style.ExcelVerticalAlignment]::Center
            if ($m.FailHigh -gt 0) { Set-XlFill $hl $script:XlColors.RedTint; Set-XlFont $hl $script:XlColors.High 13 -Bold }
            elseif (($m.Fail + $m.Warning) -gt 0) { Set-XlFill $hl $script:XlColors.OrangeTint; Set-XlFont $hl $script:XlColors.Orange 13 -Bold }
            else { Set-XlFill $hl $script:XlColors.TealTint; Set-XlFont $hl $script:XlColors.Teal 13 -Bold }

            Add-XlKpi $ws 7 1  'Checks' $m.Checks 'settings compared with best practice' $false
            Add-XlKpi $ws 7 3  'Failed' $m.Fail ("{0} with High severity" -f $m.FailHigh) ($m.Fail -gt 0)
            Add-XlKpi $ws 7 5  'Warnings' $m.Warning 'partly configured or review' ($m.Warning -gt 0)
            Add-XlKpi $ws 7 7  'Passed' $m.Pass 'matches best practice' $false
            Add-XlKpi $ws 7 9  'Manual checks' $m.Manual 'portal settings without read API' $false
            Add-XlKpi $ws 7 11 'Not readable' $m.Error 'see tab Collection Errors' ($m.Error -gt 0)
            Add-XlKpi $ws 11 1  'Disruption gaps' $m.AdGaps 'attack disruption checks Fail or Warning' ($m.AdGaps -gt 0)
            Add-XlKpi $ws 11 3  'Disruption passed' $m.AdPass ("of {0} related checks" -f $m.AdChecks) $false
            Add-XlKpi $ws 11 5  'Disruption manual' $m.AdManual 'confirm in the portal' $false
            Add-XlKpi $ws 11 7  'Secure Score' $m.SecureScore 'Microsoft Secure Score' ($null -ne $script:SecureScorePct -and $script:SecureScorePct -lt 70)
            $areasFind = @($areas | Where-Object { $_[2] -eq 'Findings' }).Count
            Add-XlKpi $ws 11 9  'Areas with findings' $areasFind ("of {0} areas" -f $areas.Count) ($areasFind -gt 0)
            Add-XlKpi $ws 11 11 'Info items' $m.Info 'inventory, no rating' $false

            [void](Add-XlChart -Ws $ws -Data $cd -Name 'chStatus' -Type 'ColumnClustered' -Title 'Checks By Status' -FirstRow 2 -LastRow 7 `
                -Series @(@{ Name = 'Checks'; Column = 2 }) -Row 14 -Col 0 -Colors $statColors -ByPoint)
            if ($ar.Count -gt 0) {
                [void](Add-XlChart -Ws $ws -Data $cd -Name 'chArea' -Type 'BarStacked' -Title 'Results By Area' -FirstRow 11 -LastRow (10 + $ar.Count) `
                    -Series @(@{ Name = 'Fail'; Column = 2 }, @{ Name = 'Warning'; Column = 3 }, @{ Name = 'Pass'; Column = 4 }, @{ Name = 'Other'; Column = 5 }) -Row 14 -Col 6 `
                    -Colors @($script:XlColors.High, $script:XlColors.Orange, $script:XlColors.OK, $script:XlColors.NotAssessed) -TopDown)
            }
            [void](Add-XlChart -Ws $ws -Data $cd -Name 'chSeverity' -Type 'ColumnStacked' -Title 'Open Findings By Severity' -FirstRow 31 -LastRow 33 `
                -Series @(@{ Name = 'Fail'; Column = 2 }, @{ Name = 'Warning'; Column = 3 }) -Row 31 -Col 0 -Colors @($script:XlColors.High, $script:XlColors.Orange))
            [void](Add-XlChart -Ws $ws -Data $cd -Name 'chDisruption' -Type 'BarClustered' -Title 'Attack Disruption Checks By Status' -FirstRow 41 -LastRow 46 `
                -Series @(@{ Name = 'Attack disruption checks'; Column = 2 }) -Row 31 -Col 6 -Colors $statColors -ByPoint -TopDown)

            $row = 50
            $gaps = @($ad | Where-Object { Test-IsFinding $_ } | Sort-Object @{ e = { $statOrder[$_.Status] } }, @{ e = { $sevOrder[$_.Severity] } }, Id |
                ForEach-Object { , @($_.Id, $_.Check, $_.Status, $_.Severity, $_.Workload, $_.CurrentValue) })
            if ($gaps.Count -eq 0) { $gaps = @(, @('-', 'No open attack disruption gap', '', '', '', '')) }
            $row = Add-XlSummaryTable -Ws $ws -Row $row -Heading 'Attack Disruption Gaps (Details In Tab Attack Disruption)' -Headers @('ID', 'Check', 'Status', 'Severity', 'Workload', 'Current Value') `
                -Spans @(1, 5, 1, 1, 2, 2) -Rows $gaps -ColorFields @(2, 3)
            $high = @($All | Where-Object { $_.Status -eq 'Fail' -and $_.Severity -eq 'High' -and $_.AttackDisruption -ne 'Yes' } | Sort-Object Id |
                ForEach-Object { , @($_.Id, $_.Check, $_.Severity, $_.Workload, $_.PortalPath) })
            if ($high.Count -eq 0) { $high = @(, @('-', 'No other failed High-severity check', '', '', '')) }
            $row = Add-XlSummaryTable -Ws $ws -Row $row -Heading 'Other Failed High-Severity Checks' -Headers @('ID', 'Check', 'Severity', 'Workload', 'Portal Path') `
                -Spans @(1, 5, 1, 2, 3) -Rows $high -ColorFields @(2)
            [void](Add-XlSummaryTable -Ws $ws -Row $row -Heading 'Assessed Areas' -Headers @('Area', 'Tab', 'Status', 'Result') -Spans @(4, 2, 2, 4) -Rows $areas.ToArray() -ColorFields @(2))

            $ws.PrinterSettings.Orientation = [OfficeOpenXml.eOrientation]::Landscape
            $ws.PrinterSettings.FitToPage = $true; $ws.PrinterSettings.FitToWidth = 1; $ws.PrinterSettings.FitToHeight = 0
            Set-XlTabColor $ws 'Summary'
            $ws.View.TabSelected = $true
        } catch {
            Write-Warning ('Summary tab could not be written (topic tabs are kept): ' + $_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')')
            $summaryOk = $false
            foreach ($n in @('Summary', 'ChartData')) { try { if ($null -ne $pkg.Workbook.Worksheets[$n]) { $pkg.Workbook.Worksheets.Delete($n) } } catch { } }
            try { if ($pkg.Workbook.Worksheets.Count -gt 0) { $pkg.Workbook.Worksheets[1].View.TabSelected = $true } } catch { }
        }
        $pkg.Workbook.View.ActiveTab = 0
        if ($pkg.Workbook.Worksheets.Count -eq 0) { throw 'no tab could be written - all results are in Findings.json' }
        $pkg.Save()
    } finally { $pkg.Dispose() }
    Write-Host ("Workbook: {0} ({1}tabs with findings: {2})" -f $Path, $(if ($summaryOk) { 'Summary, ' } else { 'no Summary tab, ' }), ($script:OrangeTabs -join ', '))
}

$script:WorkbookPath = Join-Path $OutputPath 'CT-XDR-SettingsAssessment.xlsx'
$workbookOk = $false
if ($script:ExcelModuleReady) {
    try { Export-AssessmentWorkbook -All $all -Path $script:WorkbookPath; $workbookOk = $true }
    catch { Write-Warning ('Excel workbook not written: ' + $_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')') }
}
if (-not $workbookOk) {
    # Fallback without ImportExcel: a CSV with the same columns (opens in Excel).
    $all | Export-Csv -Path (Join-Path $OutputPath 'Findings.csv') -NoTypeInformation -Encoding UTF8
    Write-Warning 'Fallback: Findings.csv written instead of the Excel workbook.'
}

try { Stop-Transcript | Out-Null } catch { }
try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
$zip = "$OutputPath.zip"
try { Compress-Archive -Path (Join-Path $OutputPath '*') -DestinationPath $zip -Force } catch { Write-Warning "Could not create zip: $($_.Exception.Message)" }

$order = @{ 'Fail' = 0; 'Warning' = 1; 'Error' = 2; 'Manual' = 3; 'Pass' = 4; 'Info' = 5 }
Write-Host ''
Write-Host 'Summary' -ForegroundColor Green
$all | Group-Object Status | Sort-Object { $order[$_.Name] } | ForEach-Object { Write-Host ("  {0,-8} {1}" -f $_.Name, $_.Count) }
Write-Host ''
Write-Host "Results : $OutputPath"
if ($workbookOk) { Write-Host "Workbook: $script:WorkbookPath" -ForegroundColor Green }
Write-Host "Send back: $zip" -ForegroundColor Yellow
#endregion
