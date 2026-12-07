# M365 Security Assessment: събиране на данни

Скриптове само за четене за оценка на средата, наследена от предишния доставчик. Покриват:
лицензи, Entra ID, Defender XDR, Intune, Exchange Online, Mimecast routing, Purview audit, Azure и Sentinel.
Нищо не се променя в tenant-а.

| Скрипт | Какво събира | Нужни права |
|---|---|---|
| `Collect-Graph.ps1` | Лицензи, Entra ID, Defender XDR (Advanced Hunting, Secure Score), Intune | Global Reader + admin consent (виж т. 1) |
| `Collect-Exchange.ps1` | Exchange Online, Mimecast connectors, journaling, DNS, Purview audit/retention | Global Reader (за audit search може да трябва *View-Only Audit Logs*) |
| `Collect-Azure.ps1` | Абонаменти, CSP/Lighthouse, RBAC, Sentinel, ingestion, retention, разходи | Azure RBAC (виж т. 2) |
| `Invoke-Assessment.ps1` | Пуска горните, всеки в отделен процес | |

## 1. Еднократен admin consent (прави го Global Admin на клиента)

Global Reader не може сам да одобри права на приложението *Microsoft Graph Command Line Tools*.
Global Admin изпълнява следното и **отбелязва „Consent on behalf of your organization“**:

```powershell
Connect-MgGraph -Scopes Directory.Read.All,Organization.Read.All,Policy.Read.All,AuditLog.Read.All,RoleManagement.Read.All,Application.Read.All,Reports.Read.All,IdentityRiskyUser.Read.All,CrossTenantInformation.ReadBasic.All,SecurityEvents.Read.All,ThreatHunting.Read.All,CustomDetection.Read.All,DeviceManagementConfiguration.Read.All,DeviceManagementManagedDevices.Read.All,DeviceManagementApps.Read.All,DeviceManagementServiceConfig.Read.All,DeviceManagementRBAC.Read.All
```

Всички scope-ове са `*.Read*`. Без consent скриптът влиза само с вече одобрените права.
Стъпките, за които няма права, се отбелязват с грешка в `manifest-graph.json`.

## 2. Azure роли за Sentinel (възлага Owner / User Access Administrator)

На абонамента (или resource group-а) с Log Analytics workspace-а:

- **Reader**
- **Microsoft Sentinel Reader**
- **Log Analytics Reader**
- **Cost Management Reader**

Ако абонаментът е **CSP през предишния доставчик**, Cost Management може да не върне данни.
В този случай доставчикът контролира и фактурирането на Azure.

## 3. Стартиране

```bash
cd ~/GIT/M365-assesment
pwsh ./Invoke-Assessment.ps1 -TenantId <client>.onmicrosoft.com -UserPrincipalName <твоят-акаунт> -PreviousProviderDomains <домейн-на-стария-доставчик>
```

- По-кратък първи пуск само с Entra и остатъчния достъп: `-Areas Entra`
- Ако знаеш tenant ID-то на предишния доставчик, добави `-PreviousProviderTenantId <guid>`
- Правила в пощите, които препращат навън: `-IncludeInboxRules` (бавно, обхожда всяка поща)
- Ако браузърът не се отваря: `-DeviceCode` (може да е блокиран от Conditional Access)

Входът става по веднъж за Graph, Exchange, Purview и Azure. Данните се записват в `output/<tenant>-<дата>/`.
Папката е в `.gitignore` и съдържа данни на клиента, така че не я споделяй извън екипа.

## 4. Ръчни проверки (не се събират през API с read права)

Направи скрийншот или експорт и го сложи в `output/<run>/manual/`:

**Остатъчен достъп (приоритет)**
- [ ] M365 Admin Center → Settings → **Partner relationships**: GDAP връзки, роли, срок, reseller/CSP
- [ ] Azure Portal → **Service providers** (Lighthouse), ако Azure ролите още не са дадени
- [ ] Defender XDR → Settings → **Email notifications**: получатели на инциденти/уязвимости
- [ ] Defender XDR → Settings → Endpoints → **Indicators** (allow/block) и **Device groups**
- [ ] Defender XDR → Settings → **Permissions** (Unified RBAC / custom роли)
- [ ] Mimecast Administration Console: акаунти на доставчика, journaling/archiving, API приложения
- [ ] On-prem AD: акаунти/групи на доставчика, VPN достъп, RMM конзола (ако не е открита от Defender)

**Конфигурация**
- [ ] Defender XDR → Settings → Endpoints → **Advanced features** (tamper protection, EDR in block mode, Live response, custom network indicators ...)
- [ ] Defender XDR → Settings → Endpoints → **Onboarding/Offboarding** и **Auto remediation** нива по групи
- [ ] Microsoft Purview → Audit: дали е *Audit (Standard)* или *Premium*

## Структура на изхода

```
output/<tenant>-<дата>/
  01-Licensing/   02-Entra/   03-Defender/   04-Intune/
  05-Exchange/    06-Azure-Sentinel/          07-Purview-Audit/
  manifest-graph.json  manifest-exchange.json  manifest-azure.json
```
