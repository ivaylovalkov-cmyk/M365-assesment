# 2. Microsoft Defender XDR: устройства и onboarding, конфигурация на защитата, Secure Score,
#    custom detections, наличие на данни по продукти, RMM/чужди агенти (остатъчен достъп).
#    Политиките за AV/ASR/EDR/firewall и exclusions идват от Intune колектора (configurationPolicies).

function Invoke-CollectDefender {
    $A = '03-Defender'
    Write-Host "`n== Defender XDR ==" -ForegroundColor Cyan

    Invoke-AssessmentStep -Area $A -Name 'secure-score-history-90d' -ScriptBlock {
        $scores = Invoke-GraphGet -Max 90 -Uri 'security/secureScores?$top=90'
        foreach ($s in $scores) {
            [pscustomobject]@{ date = $s.createdDateTime; currentScore = $s.currentScore; maxScore = $s.maxScore; licensedUserCount = $s.licensedUserCount; activeUserCount = $s.activeUserCount; enabledServices = $s.enabledServices }
        }
    }
    Invoke-AssessmentStep -Area $A -Name 'secure-score-latest' -ScriptBlock { Invoke-GraphGet -Max 1 -Uri 'security/secureScores?$top=1' }
    Invoke-AssessmentStep -Area $A -Name 'secure-score-control-profiles' -ScriptBlock { Invoke-GraphGet -Uri 'security/secureScoreControlProfiles' }
    Invoke-AssessmentStep -Area $A -Name 'custom-detection-rules' -ScriptBlock { Invoke-GraphGet -Beta -Uri 'security/rules/detectionRules' }

    $rmm = "'screenconnect','connectwise','teamviewer','anydesk','splashtop','n-able','solarwinds','take control','datto','kaseya','ninjarmm','ninjaone','atera','logmein','gotoassist','goto resolve','bomgar','beyondtrust','remotepc','rustdesk','meshcentral','pulseway','syncro','action1','zoho assist','manageengine','dameware','supremo','islonline','realvnc','tightvnc','ultravnc'"
    $agents = "'arctic wolf','rapid7','insight agent','sentinelone','crowdstrike','sophos','huntress','blackpoint','qualys','tenable','nessus','wazuh','elastic','splunk','nxlog','logrhythm','qradar','trend micro','eset','bitdefender','kaspersky','symantec','mcafee','trellix','cylance','carbon black','cortex','sysmon','velociraptor','osquery'"

    $queries = [ordered]@{
        # Всички устройства, видени от Defender (вкл. открити, но неонбордвани - OnboardingStatus)
        'devices'                  = @'
DeviceInfo
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, *) by DeviceId
'@
        # AV режим (active/passive/EDR block), версии на engine/platform, tamper protection и т.н.
        'devices-av-info'          = @'
DeviceTvmInfoGathering
| summarize arg_max(Timestamp, *) by DeviceId
| project DeviceId, DeviceName, OSPlatform, Timestamp, AdditionalFields
'@
        'secure-config-summary'    = @'
DeviceTvmSecureConfigurationAssessment
| summarize Devices = dcount(DeviceId), Compliant = dcountif(DeviceId, IsCompliant == 1), NonCompliant = dcountif(DeviceId, IsApplicable == 1 and IsCompliant == 0) by ConfigurationId, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact
| join kind=leftouter (DeviceTvmSecureConfigurationAssessmentKB | project ConfigurationId, ConfigurationName, RiskDescription) on ConfigurationId
| project-away ConfigurationId1
| order by NonCompliant desc
'@
        'security-controls-per-device' = @'
DeviceTvmSecureConfigurationAssessment
| where ConfigurationCategory == "Security controls"
| project DeviceId, DeviceName, OSPlatform, ConfigurationId, ConfigurationSubcategory, IsApplicable, IsCompliant, Timestamp
'@
        'vulnerabilities-summary'  = @'
DeviceTvmSoftwareVulnerabilities
| summarize Devices = dcount(DeviceId), CVEs = dcount(CveId) by SoftwareVendor, SoftwareName, VulnerabilitySeverityLevel
| order by Devices desc
| take 500
'@
        'alerts-30d-summary'       = @'
AlertInfo
| where Timestamp > ago(30d)
| summarize Alerts = count(), Last = max(Timestamp) by Title, Severity, ServiceSource, DetectionSource, Category
| order by Alerts desc
| take 500
'@
        'asr-events-30d'           = @'
DeviceEvents
| where Timestamp > ago(30d) and ActionType startswith "Asr"
| summarize Events = count(), Devices = dcount(DeviceId) by ActionType
| order by Events desc
'@
        # Кои Defender продукти реално подават данни (MDE, MDO, MDI, MDCA, Entra ID P2)
        'data-sources-7d'          = @'
union isfuzzy=true withsource=TableName DeviceInfo, DeviceEvents, DeviceLogonEvents, EmailEvents, UrlClickEvents, IdentityLogonEvents, IdentityDirectoryEvents, IdentityInfo, CloudAppEvents, AADSignInEventsBeta, AlertInfo
| where Timestamp > ago(7d)
| summarize Rows = count(), Last = max(Timestamp) by TableName
'@
        # RMM / remote access инструменти - типичен канал за остатъчен достъп на стар доставчик
        'remote-access-software'   = @"
DeviceTvmSoftwareInventory
| where SoftwareName has_any ($rmm) or SoftwareVendor has_any ($rmm)
| summarize Devices = dcount(DeviceId), Versions = make_set(SoftwareVersion, 10), SampleDevices = make_set(DeviceName, 10) by SoftwareVendor, SoftwareName
| order by Devices desc
"@
        # Други EDR/SIEM/log агенти, които може да изпращат данни навън
        'third-party-agents'       = @"
DeviceTvmSoftwareInventory
| where SoftwareName has_any ($agents) or SoftwareVendor has_any ($agents)
| summarize Devices = dcount(DeviceId), Versions = make_set(SoftwareVersion, 10), SampleDevices = make_set(DeviceName, 10) by SoftwareVendor, SoftwareName
| order by Devices desc
"@
        'remote-access-processes-7d' = @"
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessVersionInfoProductName has_any ($rmm) or ProcessVersionInfoCompanyName has_any ($rmm)
| summarize Executions = count(), Devices = dcount(DeviceId), Last = max(Timestamp) by FileName, ProcessVersionInfoCompanyName, ProcessVersionInfoProductName
| order by Devices desc
"@
    }
    foreach ($q in $queries.Keys) {
        Invoke-AssessmentStep -Area $A -Name "hunting-$q" -ScriptBlock { Invoke-HuntingQuery -Query $queries[$q] }
    }
}
