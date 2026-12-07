#Requires -Version 7.2
<#
.SYNOPSIS
    Събира данни от Microsoft Graph: лицензи, Entra ID, Defender XDR, Intune. Само четене.
.NOTES
    Обикновено се стартира от Invoke-Assessment.ps1. Може и самостоятелно:
    ./Collect-Graph.ps1 -OutputPath ./output/test -TenantId contoso.onmicrosoft.com -Areas Entra
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$TenantId,
    [string]$Areas = 'Licensing,Entra,Defender,Intune',     # разделени със запетая
    [string]$PreviousProviderDomains = '',                   # разделени със запетая
    [string]$PreviousProviderTenantId = '',
    [int]$SignInDays = 30,
    [switch]$DeviceCode
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib/Common.ps1')
foreach ($c in 'Licensing', 'Entra', 'Defender', 'Intune') { . (Join-Path $PSScriptRoot "collectors/$c.ps1") }

$areaList = @($Areas -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$prevDomains = @($PreviousProviderDomains -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

Initialize-AssessmentOutput -Path $OutputPath -Part 'graph'
Write-Host 'Вход в Microsoft Graph (ще се отвори браузър)...' -ForegroundColor Cyan
$ctx = Connect-AssessmentGraph -TenantId $TenantId -DeviceCode:$DeviceCode
Write-Host ("Акаунт: {0}  Tenant: {1}" -f $ctx.Account, $ctx.TenantId)

if ('Licensing' -in $areaList) { Invoke-CollectLicensing }
if ('Entra' -in $areaList) { Invoke-CollectEntra -PreviousProviderDomains $prevDomains -PreviousProviderTenantId $PreviousProviderTenantId -SignInDays $SignInDays }
if ('Defender' -in $areaList) { Invoke-CollectDefender }
if ('Intune' -in $areaList) { Invoke-CollectIntune }

Write-AssessmentManifest -Extra @{
    account  = $ctx.Account
    tenantId = $ctx.TenantId
    scopes   = @($ctx.Scopes)
    areas    = $areaList
}
Disconnect-MgGraph | Out-Null
