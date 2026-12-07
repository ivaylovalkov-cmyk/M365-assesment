#Requires -Version 7.2
<#
.SYNOPSIS
    Стартира събирането на данни за M365 / Defender / Entra / Intune / Exchange / Sentinel assessment.
    Всичко е само за четене. Всяка част се изпълнява в отделен pwsh процес (без конфликти между модулите).

.EXAMPLE
    ./Invoke-Assessment.ps1 -TenantId client.onmicrosoft.com -UserPrincipalName ivaylo@client.com `
        -PreviousProviderDomains oldprovider.com,oldprovider.bg

.EXAMPLE
    # Само Entra и остатъчен достъп (работи само с Global Reader + consent)
    ./Invoke-Assessment.ps1 -TenantId client.onmicrosoft.com -Areas Entra -PreviousProviderDomains oldprovider.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$UserPrincipalName,
    [ValidateSet('Licensing', 'Entra', 'Defender', 'Intune', 'Exchange', 'Azure')]
    [string[]]$Areas = @('Licensing', 'Entra', 'Defender', 'Intune', 'Exchange', 'Azure'),
    [string[]]$PreviousProviderDomains = @(),
    [string]$PreviousProviderTenantId,
    [string]$OutputPath,
    [int]$SignInDays = 30,
    [int]$CostMonths = 3,
    [switch]$IncludeInboxRules,
    [switch]$SkipPurview,
    [switch]$DeviceCode
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# Проверка на модулите
$need = @{ 'Microsoft.Graph.Authentication' = 'Licensing|Entra|Defender|Intune'; 'ExchangeOnlineManagement' = 'Exchange'; 'Az.Accounts' = 'Azure'; 'Az.OperationalInsights' = 'Azure' }
$missing = foreach ($m in $need.Keys) {
    if (($Areas -match $need[$m]) -and -not (Get-Module -ListAvailable $m)) { $m }
}
if ($missing) {
    Write-Host 'Липсващи модули. Инсталирай с:' -ForegroundColor Yellow
    Write-Host ("  Install-Module {0} -Scope CurrentUser" -f ($missing -join ', '))
    return
}

if (-not $OutputPath) {
    $safeTenant = $TenantId -replace '[^\w\.\-]', '_'
    $OutputPath = Join-Path $root ("output/{0}-{1:yyyyMMdd-HHmm}" -f $safeTenant, (Get-Date))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$OutputPath = (Resolve-Path $OutputPath).Path
Write-Host "Изход: $OutputPath" -ForegroundColor Cyan

$common = @('-NoProfile', '-File')
$results = [ordered]@{}

$graphAreas = @($Areas | Where-Object { $_ -in 'Licensing', 'Entra', 'Defender', 'Intune' })
if ($graphAreas.Count) {
    $a = $common + @((Join-Path $root 'Collect-Graph.ps1'), '-OutputPath', $OutputPath, '-TenantId', $TenantId,
        '-Areas', ($graphAreas -join ','), '-SignInDays', $SignInDays)
    if ($PreviousProviderDomains.Count) { $a += @('-PreviousProviderDomains', ($PreviousProviderDomains -join ',')) }
    if ($PreviousProviderTenantId) { $a += @('-PreviousProviderTenantId', $PreviousProviderTenantId) }
    if ($DeviceCode) { $a += '-DeviceCode' }
    & pwsh @a
    $results['Graph'] = $LASTEXITCODE
}

if ('Exchange' -in $Areas) {
    $a = $common + @((Join-Path $root 'Collect-Exchange.ps1'), '-OutputPath', $OutputPath)
    if ($UserPrincipalName) { $a += @('-UserPrincipalName', $UserPrincipalName) }
    if ($IncludeInboxRules) { $a += '-IncludeInboxRules' }
    if ($SkipPurview) { $a += '-SkipPurview' }
    if ($DeviceCode) { $a += '-DeviceCode' }
    & pwsh @a
    $results['Exchange'] = $LASTEXITCODE
}

if ('Azure' -in $Areas) {
    $a = $common + @((Join-Path $root 'Collect-Azure.ps1'), '-OutputPath', $OutputPath, '-TenantId', $TenantId, '-CostMonths', $CostMonths)
    if ($PreviousProviderTenantId) { $a += @('-PreviousProviderTenantId', $PreviousProviderTenantId) }
    if ($DeviceCode) { $a += '-DeviceCode' }
    & pwsh @a
    $results['Azure'] = $LASTEXITCODE
}

Write-Host "`n================ Обобщение ================" -ForegroundColor Cyan
foreach ($mf in Get-ChildItem -Path $OutputPath -Filter 'manifest-*.json') {
    $m = Get-Content $mf.FullName -Raw | ConvertFrom-Json
    $ok = @($m.steps | Where-Object Status -EQ 'OK').Count
    $er = @($m.errors).Count
    Write-Host ("{0,-10} {1,4} OK   {2,4} грешки" -f $m.part, $ok, $er)
}
foreach ($k in $results.Keys) {
    if ($results[$k] -ne 0) { Write-Host ("{0}: процесът завърши с код {1} (виж изхода по-горе)" -f $k, $results[$k]) -ForegroundColor Yellow }
}
Write-Host "Данни: $OutputPath"
