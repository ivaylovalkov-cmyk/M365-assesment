#Requires -Version 7.2
<#
.SYNOPSIS
    Exchange Online (email security, mail flow, Mimecast, journaling, RBAC) и Purview (audit, retention). Само четене.
.NOTES
    Стартира се в отделен процес от Invoke-Assessment.ps1, за да няма конфликт на библиотеки с Graph/Az модулите.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$UserPrincipalName,
    [switch]$DeviceCode,
    [switch]$IncludeInboxRules,
    [switch]$SkipPurview
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib/Common.ps1')
Import-Module ExchangeOnlineManagement -ErrorAction Stop

function Get-DnsRecord {
    param([string]$Name, [string]$Type = 'TXT')
    if (Get-Command dig -ErrorAction SilentlyContinue) {
        @(& dig +short $Type $Name 2>$null | Where-Object { $_ } | ForEach-Object { $_.Trim('"') -replace '" "', '' })
    }
    elseif (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        @(Resolve-DnsName -Name $Name -Type $Type -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.Strings) { $_.Strings -join '' } elseif ($_.NameExchange) { "$($_.Preference) $($_.NameExchange)" } elseif ($_.NameHost) { $_.NameHost } })
    }
}

Initialize-AssessmentOutput -Path $OutputPath -Part 'exchange'
$A = '05-Exchange'

Write-Host 'Вход в Exchange Online...' -ForegroundColor Cyan
$p = @{ ShowBanner = $false; ErrorAction = 'Stop' }
if ($UserPrincipalName) { $p.UserPrincipalName = $UserPrincipalName }
if ($DeviceCode) { $p.Device = $true }
Connect-ExchangeOnline @p
Write-Host "`n== Exchange Online ==" -ForegroundColor Cyan

$steps = [ordered]@{
    'organization-config'       = { Get-OrganizationConfig }
    'remote-domains'            = { Get-RemoteDomain }
    # Mimecast / друг шлюз: connectors, enhanced filtering, transport rules
    'inbound-connectors'        = { Get-InboundConnector }
    'outbound-connectors'       = { Get-OutboundConnector }
    'transport-rules'           = { Get-TransportRule -ResultSize Unlimited }
    'transport-config'          = { Get-TransportConfig }
    # Journaling - често се ползва за архив (напр. Mimecast) и изпраща копие на цялата поща навън
    'journal-rules'             = { Get-JournalRule }
    'admin-audit-log-config'    = { Get-AdminAuditLogConfig }
    'dkim'                      = { Get-DkimSigningConfig }
    'connection-filter'         = { Get-HostedConnectionFilterPolicy }
    'antispam-policies'         = { Get-HostedContentFilterPolicy }
    'antispam-rules'            = { Get-HostedContentFilterRule }
    'outbound-spam-policies'    = { Get-HostedOutboundSpamFilterPolicy }
    'outbound-spam-rules'       = { Get-HostedOutboundSpamFilterRule }
    'antimalware-policies'      = { Get-MalwareFilterPolicy }
    'antimalware-rules'         = { Get-MalwareFilterRule }
    'antiphish-policies'        = { Get-AntiPhishPolicy }
    'antiphish-rules'           = { Get-AntiPhishRule }
    'safelinks-policies'        = { Get-SafeLinksPolicy }
    'safelinks-rules'           = { Get-SafeLinksRule }
    'safeattachments-policies'  = { Get-SafeAttachmentPolicy }
    'safeattachments-rules'     = { Get-SafeAttachmentRule }
    'atp-policy-o365'           = { Get-AtpPolicyForO365 }
    'preset-policy-eop-rules'   = { Get-EOPProtectionPolicyRule }
    'preset-policy-atp-rules'   = { Get-ATPProtectionPolicyRule }
    'quarantine-policies'       = { Get-QuarantinePolicy }
    'tenant-allow-block-list'   = { foreach ($t in 'Sender', 'Url', 'FileHash') { Get-TenantAllowBlockListItems -ListType $t | Add-Member -NotePropertyName ListType -NotePropertyValue $t -Force -PassThru } }
    'authentication-policies'   = { Get-AuthenticationPolicy }
    'activesync-org-settings'   = { Get-ActiveSyncOrganizationSettings }
    'sharing-policies'          = { Get-SharingPolicy }
    'mailboxes'                 = { Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward, AuditEnabled, LitigationHoldEnabled, RetentionPolicy, WhenCreated, ArchiveStatus }
    'cas-mailboxes'             = { Get-EXOCasMailbox -ResultSize Unlimited -Properties PopEnabled, ImapEnabled, ActiveSyncEnabled, EwsEnabled, MAPIEnabled, OWAEnabled, SmtpClientAuthenticationDisabled }
    # Exchange RBAC и достъп на приложения (остатъчен достъп)
    'management-role-assignments' = { Get-ManagementRoleAssignment }
    'exo-service-principals'    = { Get-ServicePrincipal }
    'application-access-policies' = { Get-ApplicationAccessPolicy }
    # Проверка дали unified audit log работи и дали акаунтът има право да търси
    'unified-audit-log-test'    = {
        $r = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-1) -EndDate (Get-Date) -ResultSize 20
        [pscustomobject]@{ searchWorks = $true; recordsLast24hSample = @($r).Count; recordTypes = @($r | Select-Object -ExpandProperty RecordType -Unique | ForEach-Object { "$_" }) }
    }
}
foreach ($k in $steps.Keys) {
    Invoke-AssessmentStep -Area $A -Name $k -ScriptBlock { & $steps[$k] | ConvertTo-PlainObject }
}

$accepted = Invoke-AssessmentStep -Area $A -Name 'accepted-domains' -PassThru -ScriptBlock { Get-AcceptedDomain | ConvertTo-PlainObject }

Invoke-AssessmentStep -Area $A -Name 'role-groups' -ScriptBlock {
    foreach ($g in Get-RoleGroup) {
        [pscustomobject]@{
            Name        = $g.Name
            Description = $g.Description
            Roles       = @($g.Roles | ForEach-Object { "$_" })
            Members     = @(Get-RoleGroupMember -Identity $g.Identity -ResultSize Unlimited | ForEach-Object { "$($_.Name) [$($_.RecipientTypeDetails)] $($_.PrimarySmtpAddress)" })
        }
    }
}

Invoke-AssessmentStep -Area $A -Name 'dns-mx-spf-dmarc-dkim' -ScriptBlock {
    foreach ($d in @($accepted | Where-Object { $_ -and $_.DomainName -notlike '*.onmicrosoft.com' })) {
        $dn = $d.DomainName
        [pscustomobject]@{
            domain     = $dn
            domainType = $d.DomainType
            mx         = Get-DnsRecord -Name $dn -Type MX
            spf        = @(Get-DnsRecord -Name $dn -Type TXT | Where-Object { $_ -like 'v=spf1*' })
            dmarc      = @(Get-DnsRecord -Name "_dmarc.$dn" -Type TXT)
            dkim1      = Get-DnsRecord -Name "selector1._domainkey.$dn" -Type CNAME
            dkim2      = Get-DnsRecord -Name "selector2._domainkey.$dn" -Type CNAME
            mtaSts     = @(Get-DnsRecord -Name "_mta-sts.$dn" -Type TXT)
        }
    }
}

if ($IncludeInboxRules) {
    # Бавно при много пощи - търси правила, препращащи поща навън
    Invoke-AssessmentStep -Area $A -Name 'inbox-rules-forwarding' -ScriptBlock {
        foreach ($mb in Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox) {
            try {
                Get-InboxRule -Mailbox $mb.UserPrincipalName -ErrorAction Stop |
                    Where-Object { $_.ForwardTo -or $_.ForwardAsAttachmentTo -or $_.RedirectTo } |
                    ForEach-Object {
                        [pscustomobject]@{
                            Mailbox               = $mb.UserPrincipalName
                            Rule                  = $_.Name
                            Enabled               = $_.Enabled
                            ForwardTo             = @($_.ForwardTo | ForEach-Object { "$_" })
                            ForwardAsAttachmentTo = @($_.ForwardAsAttachmentTo | ForEach-Object { "$_" })
                            RedirectTo            = @($_.RedirectTo | ForEach-Object { "$_" })
                        }
                    }
            }
            catch { Write-Warning "$($mb.UserPrincipalName): $($_.Exception.Message)" }
        }
    }
}

Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue

if (-not $SkipPurview) {
    $P = '07-Purview-Audit'
    Write-Host "`n== Purview (audit, retention) ==" -ForegroundColor Cyan
    try {
        $pp = @{ ShowBanner = $false; ErrorAction = 'Stop' }
        if ($UserPrincipalName) { $pp.UserPrincipalName = $UserPrincipalName }
        Connect-IPPSSession @pp
        $pv = [ordered]@{
            'audit-log-retention-policies' = { Get-UnifiedAuditLogRetentionPolicy }
            'retention-policies'           = { Get-RetentionCompliancePolicy }
            'dlp-policies'                 = { Get-DlpCompliancePolicy }
            'sensitivity-labels'           = { Get-Label }
            'label-policies'               = { Get-LabelPolicy }
            # Alert policies - получателите на известия може да са адреси на стария доставчик
            'alert-policies'               = { Get-ProtectionAlert }
        }
        foreach ($k in $pv.Keys) {
            Invoke-AssessmentStep -Area $P -Name $k -ScriptBlock { & $pv[$k] | ConvertTo-PlainObject }
        }
        Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
    }
    catch {
        Write-Warning "Purview: $($_.Exception.Message)"
        $script:AssessmentState.Errors.Add([pscustomobject]@{ Area = $P; Step = 'connect'; Error = $_.Exception.Message })
    }
}

Write-AssessmentManifest -Extra @{ userPrincipalName = $UserPrincipalName; includeInboxRules = [bool]$IncludeInboxRules }
