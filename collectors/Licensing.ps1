# 1. Лицензи и основни tenant данни

function Invoke-CollectLicensing {
    $A = '01-Licensing'
    Write-Host "`n== Лицензи и tenant ==" -ForegroundColor Cyan

    Invoke-AssessmentStep -Area $A -Name 'organization' -ScriptBlock { Invoke-GraphGet -Uri 'organization' }
    Invoke-AssessmentStep -Area $A -Name 'subscribed-skus' -ScriptBlock { Invoke-GraphGet -Uri 'subscribedSkus' }
    # Дати на подновяване/изтичане и дали абонаментът е trial
    Invoke-AssessmentStep -Area $A -Name 'subscriptions' -ScriptBlock { Invoke-GraphGet -Uri 'directory/subscriptions' }
    Invoke-AssessmentStep -Area $A -Name 'group-based-licensing' -ScriptBlock {
        Invoke-GraphGet -Advanced -Uri 'groups?$filter=assignedLicenses/$count ne 0&$count=true&$select=id,displayName,assignedLicenses,licenseProcessingState&$top=999'
    }

    # Отчети за активност (CSV) - за неизползвани лицензи. Ако в tenant-а е включено скриване на имената
    # в отчетите (Reports > Privacy), потребителите ще бъдат с хеширани имена.
    $reports = [ordered]@{
        'report-m365-active-users-D30' = "reports/getOffice365ActiveUserDetail(period='D30')"
        'report-m365-apps-usage-D30'   = "reports/getM365AppUserDetail(period='D30')?`$format=text/csv"
        'report-mailbox-usage-D30'     = "reports/getMailboxUsageDetail(period='D30')"
    }
    foreach ($rk in $reports.Keys) {
        Invoke-AssessmentStep -Area $A -Name $rk -ScriptBlock {
            $dir = Join-Path $script:AssessmentState.OutDir $A
            if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $csv = Join-Path $dir "$rk.csv"
            Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/$($reports[$rk])" -OutputFilePath $csv -ErrorAction Stop
            [pscustomobject]@{ csvFile = (Split-Path $csv -Leaf); rows = [math]::Max(0, @(Get-Content -LiteralPath $csv).Count - 1) }
        }
    }
}
