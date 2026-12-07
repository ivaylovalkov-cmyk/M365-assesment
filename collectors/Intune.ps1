# 4. Intune: устройства, compliance, конфигурационни и endpoint security политики
#    (вкл. Defender AV/ASR/EDR/firewall и exclusions), Autopilot, приложения, RBAC и конектори.

function Invoke-CollectIntune {
    $A = '04-Intune'
    Write-Host "`n== Intune ==" -ForegroundColor Cyan

    $simple = [ordered]@{
        'managed-devices'              = { Invoke-GraphGet -Uri 'deviceManagement/managedDevices' }
        'entra-devices'                = { Invoke-GraphGet -Uri 'devices?$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,profileType,isCompliant,isManaged,accountEnabled,approximateLastSignInDateTime,registrationDateTime&$top=999' }
        'tenant-settings'              = { Invoke-GraphGet -Beta -Uri 'deviceManagement?$select=settings,intuneAccountId,subscriptionState' }
        'compliance-policies'          = { Invoke-GraphGet -Beta -Uri 'deviceManagement/deviceCompliancePolicies?$expand=assignments' }
        'compliance-state-summary'     = { Invoke-GraphGet -Uri 'deviceManagement/deviceCompliancePolicyDeviceStateSummary' }
        'device-configurations'        = { Invoke-GraphGet -Beta -Uri 'deviceManagement/deviceConfigurations?$expand=assignments' }
        'enrollment-configurations'    = { Invoke-GraphGet -Beta -Uri 'deviceManagement/deviceEnrollmentConfigurations' }
        'autopilot-profiles'           = { Invoke-GraphGet -Beta -Uri 'deviceManagement/windowsAutopilotDeploymentProfiles' }
        'autopilot-devices'            = { Invoke-GraphGet -Uri 'deviceManagement/windowsAutopilotDeviceIdentities' }
        'app-protection-policies'      = { Invoke-GraphGet -Uri 'deviceAppManagement/managedAppPolicies' }
        'mobile-apps'                  = { Invoke-GraphGet -Beta -Uri 'deviceAppManagement/mobileApps?$filter=isAssigned eq true' }
        'feature-update-profiles'      = { Invoke-GraphGet -Beta -Uri 'deviceManagement/windowsFeatureUpdateProfiles' }
        'quality-update-profiles'      = { Invoke-GraphGet -Beta -Uri 'deviceManagement/windowsQualityUpdateProfiles' }
        'scripts'                      = { Invoke-GraphGet -Beta -Uri 'deviceManagement/deviceManagementScripts' }
        'remediation-scripts'          = { Invoke-GraphGet -Beta -Uri 'deviceManagement/deviceHealthScripts' }
        # MDE <-> Intune конектор (статус на интеграцията, compliance по риск)
        'mobile-threat-defense-connectors' = { Invoke-GraphGet -Uri 'deviceManagement/mobileThreatDefenseConnectors' }
        'device-management-partners'   = { Invoke-GraphGet -Uri 'deviceManagement/deviceManagementPartners' }
        # Intune RBAC - може да има назначения за стария доставчик
        'rbac-role-definitions'        = { Invoke-GraphGet -Beta -Uri 'deviceManagement/roleDefinitions' }
        'rbac-role-assignments'        = { Invoke-GraphGet -Beta -Uri 'deviceManagement/roleAssignments' }
    }
    foreach ($k in $simple.Keys) { Invoke-AssessmentStep -Area $A -Name $k -ScriptBlock $simple[$k] }

    # Settings catalog + Endpoint security (Defender AV, exclusions, ASR, EDR, firewall, BitLocker, LAPS ...)
    Invoke-AssessmentStep -Area $A -Name 'configuration-policies-with-settings' -ScriptBlock {
        $pols = Invoke-GraphGet -Beta -Uri 'deviceManagement/configurationPolicies'
        foreach ($pol in $pols) {
            $pol | Add-Member -NotePropertyName settings -NotePropertyValue (Invoke-GraphGet -Beta -Uri "deviceManagement/configurationPolicies/$($pol.id)/settings") -Force
            $pol | Add-Member -NotePropertyName assignments -NotePropertyValue (Invoke-GraphGet -Beta -Uri "deviceManagement/configurationPolicies/$($pol.id)/assignments") -Force
            $pol
        }
    }
    # По-стари Endpoint security шаблони (intents)
    Invoke-AssessmentStep -Area $A -Name 'endpoint-security-intents' -ScriptBlock {
        $intents = Invoke-GraphGet -Beta -Uri 'deviceManagement/intents'
        foreach ($it in $intents) {
            $it | Add-Member -NotePropertyName settings -NotePropertyValue (Invoke-GraphGet -Beta -Uri "deviceManagement/intents/$($it.id)/settings") -Force
            $it | Add-Member -NotePropertyName assignments -NotePropertyValue (Invoke-GraphGet -Beta -Uri "deviceManagement/intents/$($it.id)/assignments") -Force
            $it
        }
    }
}
