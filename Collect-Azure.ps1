#Requires -Version 7.2
<#
.SYNOPSIS
    Azure / Microsoft Sentinel: абонаменти (вкл. CSP и Lighthouse), RBAC, workspace-и, connectors,
    analytics rules, automation, ingestion/retention, разходи и изходящи потоци на данни. Само четене.
.NOTES
    Изисква Azure RBAC (Global Reader НЕ дава достъп до Azure):
      Reader + Microsoft Sentinel Reader + Log Analytics Reader + Cost Management Reader
    на абонамента/resource group-а с workspace-а.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$TenantId,
    [string]$PreviousProviderTenantId = '',
    [int]$CostMonths = 3,
    [switch]$DeviceCode
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib/Common.ps1')
Import-Module Az.Accounts -ErrorAction Stop
$haveLaModule = [bool](Get-Module -ListAvailable Az.OperationalInsights)
if ($haveLaModule) { Import-Module Az.OperationalInsights -ErrorAction Stop }

$SentinelApi = '2024-03-01'
$SentinelPreviewApi = '2024-01-01-preview'

function Get-AzureCost {
    param([string]$SubscriptionId, [int]$Months)
    $from = (Get-Date -Day 1).Date.AddMonths(-$Months)
    $to = (Get-Date).Date
    $lastError = $null
    foreach ($agg in 'Cost', 'PreTaxCost') {
        $body = @{
            type       = 'ActualCost'
            timeframe  = 'Custom'
            timePeriod = @{ from = $from.ToString('yyyy-MM-dd') + 'T00:00:00Z'; to = $to.ToString('yyyy-MM-dd') + 'T23:59:59Z' }
            dataset    = @{
                granularity = 'Monthly'
                aggregation = @{ totalCost = @{ name = $agg; function = 'Sum' } }
                grouping    = @(@{ type = 'Dimension'; name = 'ServiceName' }, @{ type = 'Dimension'; name = 'ResourceGroupName' })
            }
        }
        try {
            $r = Invoke-ArmRequest -Method POST -Path "/subscriptions/$SubscriptionId/providers/Microsoft.CostManagement/query?api-version=2023-11-01" -Body $body
        }
        catch { $lastError = $_; continue }
        $cols = @($r.properties.columns.name)
        $rows = foreach ($row in $r.properties.rows) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = $row[$i] }
            [pscustomobject]$o
        }
        return , @($rows)
    }
    throw $lastError
}

function Invoke-WorkspaceQuery {
    param([string]$CustomerId, [string]$Query)
    if (-not $haveLaModule) { throw 'Липсва модул Az.OperationalInsights' }
    $r = Invoke-AzOperationalInsightsQuery -WorkspaceId $CustomerId -Query $Query -ErrorAction Stop
    if ($r.Error) { throw ($r.Error | ConvertTo-Json -Depth 5 -Compress) }
    Write-Output -NoEnumerate @($r.Results)
}

function Invoke-CollectWorkspace {
    param($Workspace)
    $wid = $Workspace.id
    $wt = 'ws-' + $Workspace.name
    $si = "$wid/providers/Microsoft.SecurityInsights"

    $detail = Invoke-AssessmentStep -Area $A -Name "$wt-workspace" -PassThru -ScriptBlock { Invoke-ArmRequest -Path "$($wid)?api-version=2022-10-01" }

    $paths = [ordered]@{
        'tables'                      = "$wid/tables?api-version=2022-10-01"
        # Data export правила - непрекъснато изпращане на логове към Event Hub / Storage (възможно чужд)
        'data-exports'                = "$wid/dataExports?api-version=2020-08-01"
        'diagnostic-settings'         = "$wid/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"
        'linked-services'             = "$wid/linkedServices?api-version=2020-08-01"
        'sentinel-onboarding'         = "$si/onboardingStates?api-version=$SentinelApi"
        'sentinel-data-connectors'    = "$si/dataConnectors?api-version=$SentinelApi"
        'sentinel-connector-definitions' = "$si/dataConnectorDefinitions?api-version=$SentinelPreviewApi"
        'sentinel-analytics-rules'    = "$si/alertRules?api-version=$SentinelApi"
        'sentinel-automation-rules'   = "$si/automationRules?api-version=$SentinelApi"
        'sentinel-watchlists'         = "$si/watchlists?api-version=$SentinelApi"
        'sentinel-content-packages'   = "$si/contentPackages?api-version=$SentinelApi"
        'sentinel-settings'           = "$si/settings?api-version=$SentinelPreviewApi"
    }
    foreach ($pk in $paths.Keys) {
        Invoke-AssessmentStep -Area $A -Name "$wt-$pk" -ScriptBlock { Invoke-ArmGet -Path $paths[$pk] }
    }

    $customerId = $detail.properties.customerId
    if (-not $customerId) { return }
    $kql = [ordered]@{
        'usage-by-datatype-31d' = @'
Usage
| where TimeGenerated > ago(31d)
| summarize BillableGB = round(sumif(Quantity, IsBillable == true) / 1000, 3), TotalGB = round(sum(Quantity) / 1000, 3), LastRecord = max(TimeGenerated) by DataType, Solution
| order by BillableGB desc
'@
        'usage-daily-31d'       = @'
Usage
| where TimeGenerated > ago(31d) and IsBillable == true
| summarize BillableGB = round(sum(Quantity) / 1000, 3) by Day = bin(TimeGenerated, 1d)
| order by Day asc
'@
        # Category показва MMA ("Direct Agent", спрян от Microsoft) срещу AMA ("Azure Monitor Agent")
        'agents-heartbeat-7d'   = @'
Heartbeat
| where TimeGenerated > ago(7d)
| summarize LastHeartbeat = max(TimeGenerated) by Computer, OSType, Category, Version, ComputerEnvironment
| order by LastHeartbeat desc
'@
        # На кого са назначени инцидентите - ако още работи екипът на стария доставчик
        'incidents-30d'         = @'
SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend AssignedTo = tostring(Owner.assignedTo), OwnerEmail = tostring(Owner.email)
| summarize Incidents = count(), LastModified = max(LastModifiedTime) by Severity, Status, Classification, AssignedTo, OwnerEmail
| order by Incidents desc
'@
        'sentinel-health-7d'    = @'
SentinelHealth
| where TimeGenerated > ago(7d)
| summarize Events = count(), Last = max(TimeGenerated) by SentinelResourceType, SentinelResourceName, Status
| order by Status asc
'@
        # Кой прави заявки към workspace-а (само ако query audit е включен)
        'query-audit-30d'       = @'
LAQueryLogs
| where TimeGenerated > ago(30d)
| summarize Queries = count(), Last = max(TimeGenerated) by AADEmail, AADClientId, RequestClientApp
| order by Queries desc
'@
        # Кой прави промени в Azure (напр. акаунти/приложения на стария доставчик)
        'azure-activity-callers-30d' = @'
AzureActivity
| where TimeGenerated > ago(30d)
| summarize Operations = count(), Last = max(TimeGenerated), SampleOps = make_set(OperationNameValue, 10) by Caller, CallerIpAddress
| order by Operations desc
| take 300
'@
        'workspace-operations-7d' = @'
_LogOperation
| where TimeGenerated > ago(7d)
| summarize Count = count(), Last = max(TimeGenerated), Sample = take_any(Detail) by Category, Operation, Level
'@
    }
    foreach ($qk in $kql.Keys) {
        Invoke-AssessmentStep -Area $A -Name "$wt-kql-$qk" -ScriptBlock { Invoke-WorkspaceQuery -CustomerId $customerId -Query $kql[$qk] }
    }
}

Initialize-AssessmentOutput -Path $OutputPath -Part 'azure'
$A = '06-Azure-Sentinel'

Write-Host 'Вход в Azure...' -ForegroundColor Cyan
try { Update-AzConfig -LoginExperienceV2 Off -Scope Process -WarningAction SilentlyContinue | Out-Null } catch { }
$p = @{ ErrorAction = 'Stop'; WarningAction = 'SilentlyContinue' }
if ($TenantId) { $p.Tenant = $TenantId }
if ($DeviceCode) { $p.UseDeviceAuthentication = $true }
Connect-AzAccount @p | Out-Null
$azCtx = Get-AzContext
$tenant = $azCtx.Tenant.Id
Write-Host ("Акаунт: {0}  Tenant: {1}" -f $azCtx.Account.Id, $tenant)
Write-Host "`n== Azure / Sentinel ==" -ForegroundColor Cyan

# quotaId показва типа абонамент (CSP_*, EnterpriseAgreement_*, PayAsYouGo_* ...);
# managedByTenants показва Azure Lighthouse делегации към други tenant-и.
$subs = Invoke-AssessmentStep -Area $A -Name 'subscriptions' -PassThru -ScriptBlock {
    Invoke-ArmGet -Path '/subscriptions?api-version=2022-12-01' | Where-Object { $_.tenantId -eq $tenant }
}

# Entra ID diagnostic settings - къде отиват sign-in/audit логовете (вкл. Event Hub на трета страна)
Invoke-AssessmentStep -Area $A -Name 'entra-diagnostic-settings' -ScriptBlock {
    Invoke-ArmGet -Path '/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview'
}

foreach ($s in @($subs | Where-Object { $_ })) {
    $sid = $s.subscriptionId
    $st = 'sub-' + $sid.Substring(0, 8)
    Write-Host ("  -- Абонамент: {0} ({1})" -f $s.displayName, $sid) -ForegroundColor DarkCyan

    $res = Invoke-AssessmentStep -Area $A -Name "$st-resources" -PassThru -ScriptBlock {
        Invoke-ArmGet -Path "/subscriptions/$sid/resources?api-version=2021-04-01"
    }
    Invoke-AssessmentStep -Area $A -Name "$st-role-assignments" -ScriptBlock {
        $defs = @{}
        foreach ($ra in (Invoke-ArmGet -Path "/subscriptions/$sid/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01")) {
            $rd = $ra.properties.roleDefinitionId
            if (-not $defs.ContainsKey($rd)) {
                try { $defs[$rd] = (Invoke-ArmRequest -Path "$($rd)?api-version=2022-04-01").properties.roleName } catch { $defs[$rd] = $rd }
            }
            [pscustomobject]@{
                principalId   = $ra.properties.principalId
                principalType = $ra.properties.principalType
                roleName      = $defs[$rd]
                scope         = $ra.properties.scope
                createdOn     = $ra.properties.createdOn
                createdBy     = $ra.properties.createdBy
                description   = $ra.properties.description
            }
        }
    }
    Invoke-AssessmentStep -Area $A -Name "$st-lighthouse-assignments" -ScriptBlock {
        Invoke-ArmGet -Path ("/subscriptions/$sid/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01" + '&$expandRegistrationDefinition=true')
    }
    Invoke-AssessmentStep -Area $A -Name "$st-activitylog-diagnostic-settings" -ScriptBlock {
        Invoke-ArmGet -Path "/subscriptions/$sid/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"
    }
    Invoke-AssessmentStep -Area $A -Name "$st-defender-for-cloud-plans" -ScriptBlock {
        Invoke-ArmGet -Path "/subscriptions/$sid/providers/Microsoft.Security/pricings?api-version=2024-01-01"
    }
    Invoke-AssessmentStep -Area $A -Name "$st-cost-by-service-$($CostMonths)m" -ScriptBlock { Get-AzureCost -SubscriptionId $sid -Months $CostMonths }

    $resList = @($res | Where-Object { $_ })
    foreach ($ws in @($resList | Where-Object { $_.type -eq 'Microsoft.OperationalInsights/workspaces' })) {
        Write-Host ("  -- Workspace: {0}" -f $ws.name) -ForegroundColor DarkCyan
        Invoke-CollectWorkspace -Workspace $ws
    }

    # Playbook-и (Logic Apps): HTTP действия и connections могат да сочат към системи на стария доставчик
    $logicApps = @($resList | Where-Object { $_.type -eq 'Microsoft.Logic/workflows' })
    if ($logicApps.Count) {
        Invoke-AssessmentStep -Area $A -Name "$st-logic-apps" -ScriptBlock {
            foreach ($la in $logicApps) { Invoke-ArmRequest -Path "$($la.id)?api-version=2019-05-01" }
        }
    }
    # Data Collection Rules - destinations на AMA агентите
    $dcrs = @($resList | Where-Object { $_.type -eq 'Microsoft.Insights/dataCollectionRules' })
    if ($dcrs.Count) {
        Invoke-AssessmentStep -Area $A -Name "$st-data-collection-rules" -ScriptBlock {
            foreach ($d in $dcrs) { Invoke-ArmRequest -Path "$($d.id)?api-version=2022-06-01" }
        }
    }
}

Write-AssessmentManifest -Extra @{
    account                  = $azCtx.Account.Id
    tenantId                 = $tenant
    previousProviderTenantId = $PreviousProviderTenantId
    subscriptionsVisible     = @($subs | Where-Object { $_ }).Count
}
