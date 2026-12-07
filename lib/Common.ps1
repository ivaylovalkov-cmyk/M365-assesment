#Requires -Version 7.2
<#
    Общи функции за колекторите на M365 assessment-а.
    Всички заявки са само за четене. Единствените POST заявки са към read-only API-та:
    Advanced Hunting (runHuntingQuery), Cost Management query и Log Analytics query.
#>

$script:AssessmentState = @{
    OutDir  = $null
    Part    = $null
    Started = Get-Date
    Steps   = [System.Collections.Generic.List[object]]::new()
    Errors  = [System.Collections.Generic.List[object]]::new()
}

# Scope-ове за Microsoft Graph (всички са read-only). Изискват еднократен admin consent от Global Admin.
$script:GraphScopes = @(
    'Directory.Read.All'
    'Organization.Read.All'
    'Policy.Read.All'
    'AuditLog.Read.All'
    'RoleManagement.Read.All'
    'Application.Read.All'
    'Reports.Read.All'
    'IdentityRiskyUser.Read.All'
    'CrossTenantInformation.ReadBasic.All'
    'SecurityEvents.Read.All'
    'ThreatHunting.Read.All'
    'CustomDetection.Read.All'
    'DeviceManagementConfiguration.Read.All'
    'DeviceManagementManagedDevices.Read.All'
    'DeviceManagementApps.Read.All'
    'DeviceManagementServiceConfig.Read.All'
    'DeviceManagementRBAC.Read.All'
)

# Tenant-и на Microsoft (собственици на first-party приложения) - не се третират като "чужди".
$script:MicrosoftTenantIds = @(
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
    '72f988bf-86f1-41af-91ab-2d7cd011db47'
    '33e01921-4d64-4f8c-a055-5bdaffd5e33d'
    'cdc5aeea-15c5-4db6-b079-fcadd2505dc2'
)

#region Изход

function Initialize-AssessmentOutput {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Part
    )
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    $script:AssessmentState.OutDir = (Resolve-Path -LiteralPath $Path).Path
    $script:AssessmentState.Part = $Part
    $script:AssessmentState.Started = Get-Date
}

function Save-AssessmentData {
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Name,
        $Data
    )
    $dir = Join-Path $script:AssessmentState.OutDir $Area
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $safeName = $Name -replace '[^\w\.\-]', '_'
    $file = Join-Path $dir "$safeName.json"
    ConvertTo-Json -InputObject $Data -Depth 25 -EnumsAsStrings -WarningAction SilentlyContinue |
        Set-Content -LiteralPath $file -Encoding utf8
    $file
}

function Get-ItemCount {
    param($InputObject)
    if ($null -eq $InputObject) { return 0 }
    if ($InputObject -is [string]) { return 1 }
    if ($InputObject -is [System.Collections.ICollection]) { return $InputObject.Count }
    return 1
}

function Get-ShortError {
    param([string]$Message, [string]$Detail)
    $text = $Message
    if ($Detail) {
        $inner = $Detail
        try {
            $j = $Detail | ConvertFrom-Json -ErrorAction Stop
            if ($j.error.message) { $inner = "$($j.error.code): $($j.error.message)" }
        } catch { }
        $text = "$Message | $inner"
    }
    if ($text.Length -gt 600) { $text = $text.Substring(0, 600) + '...' }
    $text
}

<#
    Изпълнява една стъпка: стартира scriptblock-а, записва резултата в <Area>/<Name>.json и
    отбелязва грешката, без да спира останалите стъпки (напр. липсващ лиценз или права).
    ВНИМАНИЕ: scriptblock-ът вижда променливите на извикващия; вътрешните са с префикс __.
#>
function Invoke-AssessmentStep {
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [switch]$PassThru
    )
    Write-Host ("  [{0}] {1} ... " -f $Area, $Name) -NoNewline
    $__sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $__result = & $ScriptBlock
        $__count = Get-ItemCount $__result
        Save-AssessmentData -Area $Area -Name $Name -Data $__result | Out-Null
        Write-Host ("OK ({0})" -f $__count) -ForegroundColor Green
        $script:AssessmentState.Steps.Add([pscustomobject]@{
                Area = $Area; Step = $Name; Status = 'OK'; Count = $__count
                Seconds = [math]::Round($__sw.Elapsed.TotalSeconds, 1)
            })
        if ($PassThru) { Write-Output -NoEnumerate $__result }
    }
    catch {
        $__err = Get-ShortError -Message $_.Exception.Message -Detail $_.ErrorDetails.Message
        Write-Host 'ГРЕШКА' -ForegroundColor Yellow
        Write-Host ("      {0}" -f $__err) -ForegroundColor DarkYellow
        $script:AssessmentState.Steps.Add([pscustomobject]@{
                Area = $Area; Step = $Name; Status = 'Error'; Count = 0
                Seconds = [math]::Round($__sw.Elapsed.TotalSeconds, 1)
            })
        $script:AssessmentState.Errors.Add([pscustomobject]@{ Area = $Area; Step = $Name; Error = $__err })
    }
}

function Write-AssessmentManifest {
    param([hashtable]$Extra = @{})
    $m = [ordered]@{
        part      = $script:AssessmentState.Part
        started   = $script:AssessmentState.Started.ToString('o')
        finished  = (Get-Date).ToString('o')
        machine   = [Environment]::MachineName
        psVersion = $PSVersionTable.PSVersion.ToString()
    }
    foreach ($k in $Extra.Keys) { $m[$k] = $Extra[$k] }
    $m.steps = $script:AssessmentState.Steps
    $m.errors = $script:AssessmentState.Errors
    $file = Join-Path $script:AssessmentState.OutDir ("manifest-{0}.json" -f $script:AssessmentState.Part)
    ConvertTo-Json -InputObject $m -Depth 10 | Set-Content -LiteralPath $file -Encoding utf8

    $ok = @($script:AssessmentState.Steps | Where-Object Status -EQ 'OK').Count
    $err = $script:AssessmentState.Errors.Count
    Write-Host ''
    Write-Host ("[{0}] Готово: {1} успешни стъпки, {2} с грешка. Manifest: {3}" -f $m.part, $ok, $err, $file) -ForegroundColor Cyan
}

<#
    Превръща "богати" обекти (напр. от Exchange Online) в плоски PSCustomObject-и,
    за да се сериализират чисто в JSON.
#>
function ConvertTo-PlainValue {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString('o') }
    if ($Value -is [timespan] -or $Value -is [enum] -or $Value -is [guid]) { return $Value.ToString() }
    if ($Value -is [string] -or $Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = foreach ($i in $Value) {
            if ($null -eq $i) { $null }
            elseif ($i -is [string] -or ($i -is [ValueType] -and $i -isnot [datetime])) { $i }
            else { $i.ToString() }
        }
        return , @($list)
    }
    return $Value.ToString()
}

function ConvertTo-PlainObject {
    param([Parameter(ValueFromPipeline)]$InputObject)
    process {
        if ($null -eq $InputObject) { return }
        if ($InputObject -is [string] -or $InputObject -is [ValueType]) { return $InputObject }
        $h = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) {
            if ($p.Name -in 'RunspaceId', 'PSComputerName', 'PSShowComputerName', 'PSSourceJobInstanceId') { continue }
            try { $h[$p.Name] = ConvertTo-PlainValue $p.Value } catch { $h[$p.Name] = "<грешка: $($_.Exception.Message)>" }
        }
        [pscustomobject]$h
    }
}

#endregion

#region Microsoft Graph

function Connect-AssessmentGraph {
    param([string]$TenantId, [switch]$DeviceCode)
    if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
        throw 'Липсва модул Microsoft.Graph.Authentication: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    $p = @{ NoWelcome = $true; ContextScope = 'Process'; ErrorAction = 'Stop' }
    if ($TenantId) { $p.TenantId = $TenantId }
    if ($DeviceCode) { $p.UseDeviceCode = $true }
    try {
        Connect-MgGraph @p -Scopes $script:GraphScopes
    }
    catch {
        Write-Warning "Неуспешен вход с пълния набор от scope-ове (най-често липсва admin consent): $($_.Exception.Message)"
        Write-Warning 'Опитвам вход само с вече одобрените scope-ове. Стъпките без права ще бъдат отбелязани с грешка.'
        Connect-MgGraph @p
    }
    $ctx = Get-MgContext
    $missing = @($script:GraphScopes | Where-Object { $_ -notin $ctx.Scopes })
    if ($missing.Count) { Write-Warning ("Липсващи scope-ове: {0}" -f ($missing -join ', ')) }
    $ctx
}

function Invoke-GraphRequest {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Uri,
        [hashtable]$Headers = @{},
        $Body
    )
    $attempt = 0
    while ($true) {
        try {
            $p = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject'; Headers = $Headers; ErrorAction = 'Stop' }
            if ($null -ne $Body) {
                $p.Body = ($Body | ConvertTo-Json -Depth 20)
                $p.ContentType = 'application/json'
            }
            return Invoke-MgGraphRequest @p
        }
        catch {
            $status = $null
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            if ($attempt -lt 4 -and $status -in 429, 500, 502, 503, 504) {
                $attempt++
                Start-Sleep -Seconds ([math]::Pow(2, $attempt) * 3)
                continue
            }
            throw
        }
    }
}

<#
    GET към Graph със странициране. Връща List с елементите от "value",
    или самия обект, ако отговорът не е колекция.
#>
function Invoke-GraphGet {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [switch]$Beta,
        [switch]$Advanced,
        [int]$Max = 0
    )
    $base = if ($Beta) { 'https://graph.microsoft.com/beta' } else { 'https://graph.microsoft.com/v1.0' }
    $next = if ($Uri -match '^https://') { $Uri } else { "$base/$($Uri.TrimStart('/'))" }
    $headers = @{}
    if ($Advanced) { $headers['ConsistencyLevel'] = 'eventual' }
    $items = [System.Collections.Generic.List[object]]::new()
    while ($next) {
        $resp = Invoke-GraphRequest -Uri $next -Headers $headers
        if ($null -eq $resp) { break }
        if (-not ($resp.PSObject.Properties.Name -contains 'value')) { return $resp }
        foreach ($v in $resp.value) { $items.Add($v) }
        $next = $resp.'@odata.nextLink'
        if ($Max -gt 0 -and $items.Count -ge $Max) { break }
    }
    Write-Output -NoEnumerate $items
}

function Invoke-HuntingQuery {
    param([Parameter(Mandatory)][string]$Query)
    $resp = Invoke-GraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' -Body @{ Query = $Query }
    Write-Output -NoEnumerate @($resp.results)
}

#endregion

#region Azure Resource Manager

function Invoke-ArmRequest {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Path,
        $Body
    )
    $attempt = 0
    while ($true) {
        $p = @{ Method = $Method; ErrorAction = 'Stop' }
        if ($Path -match '^https://') { $p.Uri = $Path } else { $p.Path = $Path }
        if ($null -ne $Body) { $p.Payload = ($Body | ConvertTo-Json -Depth 20) }
        $r = Invoke-AzRestMethod @p
        if ($attempt -lt 4 -and $r.StatusCode -in 429, 500, 502, 503, 504) {
            $attempt++
            Start-Sleep -Seconds ([math]::Pow(2, $attempt) * 5)
            continue
        }
        if ($r.StatusCode -ge 400) {
            $msg = $r.Content
            try {
                $j = $r.Content | ConvertFrom-Json -ErrorAction Stop
                if ($j.error.message) { $msg = "$($j.error.code): $($j.error.message)" }
            } catch { }
            throw "ARM $($r.StatusCode) $Method $Path -> $msg"
        }
        if ([string]::IsNullOrWhiteSpace($r.Content)) { return $null }
        return ($r.Content | ConvertFrom-Json -Depth 100)
    }
}

function Invoke-ArmGet {
    param([Parameter(Mandatory)][string]$Path, [int]$Max = 0)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Path
    while ($next) {
        $r = Invoke-ArmRequest -Path $next
        if ($null -eq $r) { break }
        if (-not ($r.PSObject.Properties.Name -contains 'value')) { return $r }
        foreach ($v in $r.value) { $items.Add($v) }
        $next = $r.nextLink
        if ($Max -gt 0 -and $items.Count -ge $Max) { break }
    }
    Write-Output -NoEnumerate $items
}

#endregion
