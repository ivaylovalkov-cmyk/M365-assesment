# 3. Microsoft Entra ID: MFA, Conditional Access, привилегировани роли, legacy auth,
#    остатъчен достъп на предишния доставчик (акаунти, приложения, DAP, cross-tenant).

function Invoke-CollectEntra {
    param(
        [string[]]$PreviousProviderDomains = @(),
        [string]$PreviousProviderTenantId,
        [int]$SignInDays = 30
    )
    $A = '02-Entra'
    $tenantId = (Get-MgContext).TenantId
    $since = (Get-Date).ToUniversalTime().AddDays(-$SignInDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-Host "`n== Entra ID ==" -ForegroundColor Cyan

    #region Политики и tenant настройки
    $simple = [ordered]@{
        'security-defaults'             = { Invoke-GraphGet -Uri 'policies/identitySecurityDefaultsEnforcementPolicy' }
        'authorization-policy'          = { Invoke-GraphGet -Uri 'policies/authorizationPolicy' }
        'authentication-methods-policy' = { Invoke-GraphGet -Uri 'policies/authenticationMethodsPolicy' }
        'authentication-strengths'      = { Invoke-GraphGet -Uri 'policies/authenticationStrengthPolicies' }
        'conditional-access-policies'   = { Invoke-GraphGet -Uri 'identity/conditionalAccess/policies' }
        'named-locations'               = { Invoke-GraphGet -Uri 'identity/conditionalAccess/namedLocations' }
        'admin-consent-request-policy'  = { Invoke-GraphGet -Uri 'policies/adminConsentRequestPolicy' }
        'cross-tenant-access-default'   = { Invoke-GraphGet -Uri 'policies/crossTenantAccessPolicy/default' }
        'group-settings'                = { Invoke-GraphGet -Uri 'groupSettings' }
        'administrative-units'          = { Invoke-GraphGet -Uri 'directory/administrativeUnits' }
        'user-registration-details'     = { Invoke-GraphGet -Uri 'reports/authenticationMethods/userRegistrationDetails' }
        'risky-users'                   = { Invoke-GraphGet -Uri 'identityProtection/riskyUsers' }
        # DAP (стари delegated admin права на партньори)
        'partner-contracts-dap'         = { Invoke-GraphGet -Uri 'contracts' }
        'groups'                        = { Invoke-GraphGet -Uri 'groups?$select=id,displayName,description,groupTypes,securityEnabled,mailEnabled,isAssignableToRole,membershipRule,onPremisesSyncEnabled,createdDateTime&$top=999' }
    }
    foreach ($k in $simple.Keys) { Invoke-AssessmentStep -Area $A -Name $k -ScriptBlock $simple[$k] }

    $crossTenantPartners = Invoke-AssessmentStep -Area $A -Name 'cross-tenant-access-partners' -PassThru -ScriptBlock {
        Invoke-GraphGet -Uri 'policies/crossTenantAccessPolicy/partners'
    }

    $domains = Invoke-AssessmentStep -Area $A -Name 'domains' -PassThru -ScriptBlock { Invoke-GraphGet -Uri 'domains' }
    $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })
    if ($federated.Count) {
        Invoke-AssessmentStep -Area $A -Name 'domain-federation' -ScriptBlock {
            foreach ($d in $federated) {
                [pscustomobject]@{ domain = $d.id; federation = Invoke-GraphGet -Uri "domains/$($d.id)/federationConfiguration" }
            }
        }
    }
    #endregion

    #region Потребители
    $users = Invoke-AssessmentStep -Area $A -Name 'users' -PassThru -ScriptBlock {
        $sel = 'id,displayName,userPrincipalName,mail,otherMails,accountEnabled,userType,createdDateTime,creationType,externalUserState,externalUserStateChangeDateTime,companyName,department,jobTitle,onPremisesSyncEnabled,onPremisesLastSyncDateTime,assignedLicenses,passwordPolicies,lastPasswordChangeDateTime'
        try {
            # signInActivity изисква Entra ID P1 и AuditLog.Read.All
            Invoke-GraphGet -Uri "users?`$select=$sel,signInActivity"
        }
        catch {
            Write-Host '(без signInActivity) ' -NoNewline -ForegroundColor DarkYellow
            Invoke-GraphGet -Uri "users?`$select=$sel&`$top=999"
        }
    }
    #endregion

    #region Привилегировани роли
    Invoke-AssessmentStep -Area $A -Name 'role-definitions' -ScriptBlock {
        Invoke-GraphGet -Beta -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,isPrivileged,templateId'
    }
    $activeRoles = Invoke-AssessmentStep -Area $A -Name 'role-assignments-active' -PassThru -ScriptBlock {
        Invoke-GraphGet -Uri 'roleManagement/directory/roleAssignments?$expand=principal'
    }
    $eligibleRoles = Invoke-AssessmentStep -Area $A -Name 'role-eligibility-schedules' -PassThru -ScriptBlock {
        Invoke-GraphGet -Uri 'roleManagement/directory/roleEligibilitySchedules?$expand=principal'
    }
    # Показва кои назначения са постоянни и кои с крайна дата (PIM, P2)
    Invoke-AssessmentStep -Area $A -Name 'role-assignment-schedules' -ScriptBlock {
        Invoke-GraphGet -Uri 'roleManagement/directory/roleAssignmentSchedules?$expand=principal'
    }
    $roleGroupIds = @(@($activeRoles; $eligibleRoles) | Where-Object { $_ -and $_.principal.'@odata.type' -eq '#microsoft.graph.group' } |
            ForEach-Object { $_.principalId } | Sort-Object -Unique)
    if ($roleGroupIds.Count) {
        Invoke-AssessmentStep -Area $A -Name 'role-group-members' -ScriptBlock {
            foreach ($g in $roleGroupIds) {
                [pscustomobject]@{
                    groupId = $g
                    members = Invoke-GraphGet -Uri "groups/$g/transitiveMembers?`$select=id,displayName,userPrincipalName,userType,accountEnabled"
                }
            }
        }
    }
    #endregion

    #region Приложения и service principals
    $sps = Invoke-AssessmentStep -Area $A -Name 'service-principals' -PassThru -ScriptBlock {
        Invoke-GraphGet -Uri 'servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,accountEnabled,createdDateTime,publisherName,verifiedPublisher,appRoleAssignmentRequired,homepage,replyUrls,notificationEmailAddresses,tags,signInAudience,passwordCredentials,keyCredentials&$top=999'
    }
    $apps = Invoke-AssessmentStep -Area $A -Name 'app-registrations' -PassThru -ScriptBlock {
        Invoke-GraphGet -Uri 'applications?$top=999'
    }
    Invoke-AssessmentStep -Area $A -Name 'app-registration-owners' -ScriptBlock {
        foreach ($app in @($apps | Where-Object { $_ })) {
            $owners = Invoke-GraphGet -Uri "applications/$($app.id)/owners?`$select=id,displayName,userPrincipalName"
            if ($owners.Count) { [pscustomobject]@{ appId = $app.appId; displayName = $app.displayName; owners = $owners } }
        }
    }
    Invoke-AssessmentStep -Area $A -Name 'delegated-permission-grants' -ScriptBlock { Invoke-GraphGet -Uri 'oauth2PermissionGrants' }

    # Application permissions към ключови API-та (кой "чужд" app чете поща, логове, Defender и т.н.)
    Invoke-AssessmentStep -Area $A -Name 'application-permissions' -ScriptBlock {
        $resources = [ordered]@{
            'Microsoft Graph'                      = '00000003-0000-0000-c000-000000000000'
            'Office 365 Exchange Online'           = '00000002-0000-0ff1-ce00-000000000000'
            'Office 365 SharePoint Online'         = '00000003-0000-0ff1-ce00-000000000000'
            'Office 365 Management APIs'           = 'c5393580-f805-4401-95e8-94b7a6ef2fc2'
            'WindowsDefenderATP'                   = 'fc780465-2017-40d4-a0c5-307022471b92'
            'Microsoft Threat Protection'          = '8ee8fdad-f234-4243-8f3b-15c294843740'
            'Log Analytics API'                    = 'ca7f3f0b-7d91-482c-8e09-c5d840d0eac5'
            'Windows Azure Service Management API' = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
            'Microsoft Intune API'                 = 'c161e42e-d4df-4a3d-9b42-e7a3c31f59d4'
        }
        foreach ($resName in $resources.Keys) {
            try {
                $res = Invoke-GraphGet -Uri "servicePrincipals(appId='$($resources[$resName])')?`$select=id,appId,displayName,appRoles"
            }
            catch { continue }   # API-то не е в tenant-а
            $roleMap = @{}
            foreach ($r in $res.appRoles) { $roleMap[$r.id] = $r.value }
            foreach ($a in (Invoke-GraphGet -Uri "servicePrincipals/$($res.id)/appRoleAssignedTo")) {
                [pscustomobject]@{
                    resource             = $resName
                    clientDisplayName    = $a.principalDisplayName
                    clientSpId           = $a.principalId
                    principalType        = $a.principalType
                    permission           = $roleMap[$a.appRoleId]
                    createdDateTime      = $a.createdDateTime
                }
            }
        }
    }
    #endregion

    #region Sign-in логове (последните N дни)
    Invoke-AssessmentStep -Area $A -Name 'signins-legacy-auth' -ScriptBlock {
        $legacy = 'Exchange ActiveSync', 'IMAP4', 'POP3', 'Authenticated SMTP', 'Other clients', 'Exchange Web Services',
        'MAPI Over HTTP', 'Offline Address Book', 'Outlook Anywhere (RPC over HTTP)', 'Autodiscover',
        'Exchange Online PowerShell', 'Reporting Web Services', 'Universal Outlook'
        foreach ($c in $legacy) {
            try {
                $rows = Invoke-GraphGet -Max 5000 -Uri "auditLogs/signIns?`$filter=createdDateTime ge $since and clientAppUsed eq '$c'&`$top=1000"
            }
            catch { Write-Warning "legacy auth '$c': $($_.Exception.Message)"; continue }
            foreach ($r in $rows) {
                [pscustomobject]@{
                    clientAppUsed           = $c
                    createdDateTime         = $r.createdDateTime
                    userPrincipalName       = $r.userPrincipalName
                    appDisplayName          = $r.appDisplayName
                    ipAddress               = $r.ipAddress
                    country                 = $r.location.countryOrRegion
                    errorCode               = $r.status.errorCode
                    failureReason           = $r.status.failureReason
                    conditionalAccessStatus = $r.conditionalAccessStatus
                }
            }
        }
    }

    # Кои приложения (service principals) реално се автентикират - напр. app на стария доставчик
    Invoke-AssessmentStep -Area $A -Name 'signins-serviceprincipals-summary' -ScriptBlock {
        $rows = Invoke-GraphGet -Beta -Max 50000 -Uri "auditLogs/signIns?`$filter=createdDateTime ge $since and signInEventTypes/any(t: t eq 'servicePrincipal')&`$top=1000"
        $rows | Group-Object appId, resourceDisplayName | ForEach-Object {
            $f = $_.Group[0]
            [pscustomobject]@{
                appId               = $f.appId
                appDisplayName      = $f.appDisplayName
                servicePrincipalId  = $f.servicePrincipalId
                resourceDisplayName = $f.resourceDisplayName
                signIns             = $_.Count
                failures            = @($_.Group | Where-Object { $_.status.errorCode -ne 0 }).Count
                lastSignIn          = ($_.Group | Sort-Object createdDateTime -Descending | Select-Object -First 1).createdDateTime
                ipAddresses         = @($_.Group.ipAddress | Sort-Object -Unique | Select-Object -First 20)
            }
        }
    }
    #endregion

    #region Чужди tenant-и (собственици на приложения, cross-tenant партньори, DAP)
    Invoke-AssessmentStep -Area $A -Name 'foreign-tenants' -ScriptBlock {
        $ids = @()
        $ids += @($sps | Where-Object { $_ } | ForEach-Object { $_.appOwnerOrganizationId })
        $ids += @($crossTenantPartners | Where-Object { $_ } | ForEach-Object { $_.tenantId })
        if ($PreviousProviderTenantId) { $ids += $PreviousProviderTenantId }
        $ids = $ids | Where-Object { $_ -and $_ -ne $tenantId -and $_ -notin $script:MicrosoftTenantIds } | Sort-Object -Unique | Select-Object -First 200
        foreach ($t in $ids) {
            $spCount = @($sps | Where-Object { $_ -and $_.appOwnerOrganizationId -eq $t }).Count
            try {
                $info = Invoke-GraphGet -Uri "tenantRelationships/findTenantInformationByTenantId(tenantId='$t')"
                [pscustomobject]@{ tenantId = $t; displayName = $info.displayName; defaultDomainName = $info.defaultDomainName; servicePrincipals = $spCount }
            }
            catch {
                [pscustomobject]@{ tenantId = $t; displayName = $null; defaultDomainName = $null; servicePrincipals = $spCount; error = $_.Exception.Message }
            }
        }
    }
    #endregion

    #region Съвпадения с предишния доставчик
    if ($PreviousProviderDomains.Count -or $PreviousProviderTenantId) {
        Invoke-AssessmentStep -Area $A -Name 'previous-provider-matches' -ScriptBlock {
            $patterns = @($PreviousProviderDomains | ForEach-Object { [regex]::Escape($_) })
            $rx = if ($patterns.Count) { '(?i)(' + ($patterns -join '|') + ')' } else { $null }
            function Test-Match($text) { $rx -and $text -and ($text -match $rx) }

            foreach ($u in @($users | Where-Object { $_ })) {
                $hay = @($u.userPrincipalName, $u.mail, $u.companyName) + @($u.otherMails) -join ' '
                if (Test-Match $hay) {
                    [pscustomobject]@{ type = 'user'; id = $u.id; name = $u.displayName; detail = $u.userPrincipalName; userType = $u.userType; enabled = $u.accountEnabled; lastSignIn = $u.signInActivity.lastSignInDateTime }
                }
            }
            foreach ($s in @($sps | Where-Object { $_ })) {
                $hay = @($s.publisherName, $s.verifiedPublisher.displayName, $s.homepage) + @($s.replyUrls) + @($s.notificationEmailAddresses) -join ' '
                if ((Test-Match $hay) -or ($PreviousProviderTenantId -and $s.appOwnerOrganizationId -eq $PreviousProviderTenantId)) {
                    [pscustomobject]@{ type = 'servicePrincipal'; id = $s.id; name = $s.displayName; detail = "appId=$($s.appId) owner=$($s.appOwnerOrganizationId)"; userType = $null; enabled = $s.accountEnabled; lastSignIn = $null }
                }
            }
            foreach ($ap in @($apps | Where-Object { $_ })) {
                $hay = @($ap.publisherDomain, $ap.displayName) + @($ap.web.redirectUris) -join ' '
                if (Test-Match $hay) {
                    [pscustomobject]@{ type = 'appRegistration'; id = $ap.id; name = $ap.displayName; detail = "appId=$($ap.appId)"; userType = $null; enabled = $null; lastSignIn = $null }
                }
            }
            foreach ($p in @($crossTenantPartners | Where-Object { $_ })) {
                if ($PreviousProviderTenantId -and $p.tenantId -eq $PreviousProviderTenantId) {
                    [pscustomobject]@{ type = 'crossTenantPartner'; id = $p.tenantId; name = $null; detail = 'Cross-tenant access policy'; userType = $null; enabled = $null; lastSignIn = $null }
                }
            }
        }
    }
    #endregion
}
