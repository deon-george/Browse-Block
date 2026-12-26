# BrowseBlock | വെബ് സുരക്ഷാ മോഡ്യൂളുകൾ

**Implementation knowledge base · Modules 2–6 · ഡിസംബർ 2026**

ഒരു പേജ് തുറക്കുമ്പോൾ BrowseBlock ഏത് തെളിവ് ശേഖരിക്കുന്നു, അതിൽ നിന്ന് എന്ത് തീരുമാനിക്കുന്നു, ആ തീരുമാനം എങ്ങനെ പരിശോധിക്കാം എന്നീ ചോദ്യങ്ങൾക്കുള്ള ഗൈഡാണിത്. പട്ടികയിലെ മോഡ്യൂൾ തിരഞ്ഞെടുത്താൽ അതിന്റെ വിശദീകരണം വായിക്കാം.

| മോഡ്യൂൾ | പ്രധാന ചോദ്യം | BB Web റിപ്പോർട്ട് |
|---|---|---|
| [2 · XSS](#module-2) | URL-ൽ നിന്നുള്ള ഡാറ്റ നേരിട്ട് HTML അല്ലെങ്കിൽ code ആയി ഉപയോഗിക്കുന്നുണ്ടോ? | XSS Reports |
| [3 · Credential harvesting](#module-3) | Login വിവരങ്ങൾ എവിടേക്കാണ് അയയ്ക്കുന്നത്? | Credential Harvesting Reports |
| [4 · Malicious redirect](#module-4) | ബ്രൗസർ ഏത് വഴിയാണ് ഈ വിലാസത്തിലെത്തിയത്? | Redirect Reports |
| [5 · Clickjacking](#module-5) | കാണുന്ന ബട്ടണിനു മുകളിൽ മറ്റൊരു frame ക്ലിക്ക് സ്വീകരിക്കുന്നുണ്ടോ? | Clickjacking Reports |
| [6 · Cryptojacking](#module-6) | Mining client-ന്റെയും pool connection-ന്റെയും സൂചനകൾ ഒരുമിച്ചുണ്ടോ? | Cryptojacking Reports |

[ലോക്കൽ ഡെമോകൾ](#demo) · [ടെസ്റ്റുകൾ](#tests) · [പ്രശ്നപരിഹാരം](#help)

## ഒരു finding എങ്ങനെ റിപ്പോർട്ടാകുന്നു?

1. [Manifest](../extension/manifest.json) അനുസരിച്ച് Chrome പേജിൽ content scripts ലോഡ് ചെയ്യുന്നു. ഇവ പേജിലെ HTML ഘടകങ്ങളും അവയിലെ മാറ്റങ്ങളും നിരീക്ഷിക്കുന്നു. [Service worker](../extension/background.js) navigation, network events എന്നിവയും സ്വീകരിക്കുന്നു.
2. ഓരോ മോഡ്യൂളും സ്വന്തം നിയമങ്ങൾ പ്രയോഗിക്കുന്നു. Module 4 അന്തിമ URL പരിശോധിക്കാൻ Module 1-ന്റെ XGBoost മോഡലും hostname പരിശോധിക്കാൻ Module 3-ന്റെ ലോക്കൽ പട്ടികയും ഉപയോഗിക്കുന്നു. അഞ്ചു മോഡ്യൂളുകൾക്കും പൊതുവായ ഒരു ML score ഇല്ല.
3. Chrome-ന്റെ **Declarative Net Request (DNR)** ചട്ടം പൊരുത്തപ്പെട്ടാൽ ബ്രൗസറിന് request തടയാനോ വഴിതിരിച്ചുവിടാനോ കഴിയും. DOM പരിശോധനയ്ക്കുള്ള മുന്നറിയിപ്പ് പേജ് ലോഡ് ചെയ്ത ശേഷവും വരാം.
4. [Reporting](../extension/reporting.js) റിപ്പോർട്ടുകൾ Chrome local storage-ൽ സൂക്ഷിച്ച് `POST /api/reports` വഴി അയയ്ക്കുന്നു. API ലഭ്യമല്ലെങ്കിൽ worker വീണ്ടും ശ്രമിക്കും. ഒരേ റിപ്പോർട്ടിന്റെ പുതിയ പതിപ്പ് തിരിച്ചറിയാൻ ID, revision എന്നിവ ഉപയോഗിക്കുന്നു.
5. [FastAPI](../backend/app.py) തെളിവുകൾ പരിശോധിച്ച് വിശദീകരണം ചേർക്കുന്നു. [PostgreSQL](../backend/db.py) റിപ്പോർട്ടുകൾ സൂക്ഷിക്കുന്നു. [BB Web](../dashboard/src/main.jsx) തുറന്നിരിക്കുമ്പോൾ അഞ്ചു സെക്കൻഡ് ഇടവിട്ട് വിവരങ്ങൾ പുതുക്കുന്നു.

### റിപ്പോർട്ട് വായിക്കേണ്ട വിധം

| ഫീൽഡ് | അർത്ഥം | ഉദാഹരണം |
|---|---|---|
| Verdict | കണ്ടെത്തിയ അപകടസാധ്യത | High Threat |
| Reason / evidence | തീരുമാനത്തിലേക്ക് നയിച്ച സൂചനകൾ | സുതാര്യമായ iframe ബട്ടണിനു മുകളിൽ ക്ലിക്ക് സ്വീകരിക്കുന്നു |
| Action | BrowseBlock സ്വീകരിച്ച നടപടി | Warn |
| Outcome | യഥാർത്ഥത്തിൽ സംഭവിച്ചത് | Warning shown |

**Warning shown** എന്നത് മുന്നറിയിപ്പ് ഉപയോക്താവിന് കാണിച്ചുവെന്നാണ്. **Blocked** എന്നത് ബന്ധപ്പെട്ട request തടഞ്ഞതായി രേഖപ്പെടുത്തിയതാണ്. [പൊതുവായ മുന്നറിയിപ്പ്](../extension/alert-content.js) പേജുമായുള്ള ഇടപെടൽ താൽക്കാലികമായി തടയും. പശ്ചാത്തല scripts അല്ലെങ്കിൽ network പ്രവർത്തനം തുടർന്നേക്കാം. [Leave page](../extension/alerts.js) മുൻപത്തെ പേജിലേക്ക് മടങ്ങും. അത് ലഭ്യമല്ലെങ്കിൽ New Tab തുറക്കും.

### Automatic monitoring, Scan current tab

[Manual scan](../extension/tab-scan.js) നിലവിലെ പേജിലെ scripts, forms, frames എന്നിവ വീണ്ടും പരിശോധിക്കുന്നു. Redirect-ന് രേഖപ്പെടുത്തിയ navigation chain-ഉം mining-ന് നിലവിലെ scripts-ഉം സമീപകാല network signals-ഉം ഉപയോഗിക്കുന്നു. ഇവയ്ക്കൊപ്പം പേജിന്റെ URL-ഉം QR destinations-ഉം പരിശോധിക്കുന്നതിനാൽ popup-ൽ ഏഴ് വരികളുണ്ട്.

ഏറ്റവും ഉയർന്ന severity ആണ് അന്തിമ ഫലത്തിൽ വരുന്നത്. ലഭ്യമല്ലാത്ത പരിശോധനകൾക്ക് **Incomplete** കാണാം. പഴയ alert-നു കാരണമായ ഘടകം പിന്നീട് നീക്കിയിട്ടുണ്ടെങ്കിൽ പുതിയ scan-ൽ അത് കണ്ടെത്തണമെന്നില്ല. ഒരുമിച്ചുള്ള ഫലം popup-ലാണ്. ഓരോ മോഡ്യൂളിന്റെയും രേഖപ്പെടുത്തിയ സംഭവങ്ങൾ dashboard-ൽ പ്രത്യേകം ലഭിക്കും.

<a id="module-2"></a>
## Module 2 · Cross-site scripting (XSS)

**സാഹചര്യം.** ഒരു കടയുടെ search പേജ് URL-ൽ നിന്നുള്ള ഭാഗം നേരിട്ട് HTML ആയി പ്രദർശിപ്പിക്കുന്നു. ആ ഡാറ്റ എവിടെ നിന്നെത്തി എന്നതാണ് *source*. അതിനെ HTML അല്ലെങ്കിൽ executable code ആയി കൈകാര്യം ചെയ്യുന്ന സ്ഥാനമാണ് *sink*.

**നടപ്പാക്കൽ.** [Content script](../extension/modules/xss/content.js) നിലവിലുള്ളതും പുതുതായി ചേർക്കുന്നതുമായ script ഘടകങ്ങൾ പരിശോധിക്കുന്നു. MutationObserver വഴി കിട്ടുന്ന മാറ്റങ്ങൾ 40 ms വീതം കൂട്ടിച്ചേർക്കുന്നു. [Detector](../extension/modules/xss/detector.js) പരമാവധി 32,768 JavaScript string units ഉള്ള inline script Acorn ഉപയോഗിച്ച് Abstract Syntax Tree (AST) ആക്കി മാറ്റുന്നു. ഇതിലൂടെ script പ്രവർത്തിപ്പിക്കാതെ അതിന്റെ ഘടന വായിക്കാം.

| കണ്ടെത്തൽ | തീരുമാനം |
|---|---|
| `location.hash`, `location.search`, `location.href` എന്നിവയിൽനിന്ന് നേരിട്ട് `innerHTML`, `outerHTML`, `document.write`, `document.writeln` അല്ലെങ്കിൽ `eval` എന്നതിലേക്ക് ഡാറ്റ പോകുന്നു | High Threat |
| സ്ഥിരമായ string `atob` വഴി decode ചെയ്ത് നേരിട്ട് `eval` ഉപയോഗിക്കുന്നു | High Threat |
| HTTPS പേജ് മറ്റൊരു host-ൽ നിന്ന് HTTP script സൂചിപ്പിക്കുന്നു | Suspicious |
| [DNR rule](../extension/modules/xss/rules.json) ഉൾപ്പെടുത്തിയ jsDelivr Ledger Connect Kit 1.1.5–1.1.7 script request | Chrome തടയും. Rule feedback ലഭിച്ചാൽ Blocked രേഖപ്പെടുത്തും |

ഒരേ route-ൽ ഒരേ source–sink ജോഡി ആവർത്തിക്കുന്നത് ഒഴിവാക്കുന്നു. [Worker](../extension/modules/xss/module.js) അനുവദിച്ച വിഭാഗങ്ങൾ പരിശോധിക്കുന്നു. [Backend](../backend/xss.py) അവയിൽ നിന്ന് `scriptAnalysis` തയ്യാറാക്കുന്നു. Script body റിപ്പോർട്ടിൽ അയയ്ക്കുന്നില്ല.

**പരിധി.** ഒരിക്കലും വിളിക്കാത്ത function-ലുള്ള pattern പോലും കണ്ടെത്താം. അതുകൊണ്ട് alert മാത്രം ഉപയോഗിച്ച് code പ്രവർത്തിച്ചെന്ന് ഉറപ്പിക്കാനാകില്ല. പല variables വഴിയുള്ള data flow, external script-ന്റെ ഉള്ളടക്കം, parse ചെയ്യാനാകാത്ത വലിയ scripts എന്നിവ നഷ്ടപ്പെടാം.

<a id="module-3"></a>
## Module 3 · Credential harvesting

**സാഹചര്യം.** ഒരു login form കാണിക്കുന്ന ബ്രാൻഡും പേജ് പ്രവർത്തിക്കുന്ന domain-ഉം വിവരങ്ങൾ സ്വീകരിക്കുന്ന domain-ഉം തമ്മിൽ പൊരുത്തക്കേടുണ്ടോ എന്ന് പരിശോധിക്കുന്നു.

1. [Observer](../extension/modules/credentials/content.js) form, തുറന്ന shadow roots, submit button-ന്റെ destination override എന്നിവ പരിശോധിക്കുന്നു. Username, password, OTP fields ഉണ്ടോ എന്ന് മാത്രം തിരിച്ചറിയുന്നു. ടൈപ്പ് ചെയ്ത മൂല്യങ്ങൾ വായിക്കുന്നില്ല.
2. [Detector](../extension/modules/credentials/detector.js) Public Suffix List ഉപയോഗിച്ച് സൈറ്റിന്റെ അടിസ്ഥാന domain കണ്ടെത്തുന്നു. ഉദാഹരണമായി `shop.example.co.uk`, `login.example.co.uk` എന്നിവ ഒരേ സൈറ്റായി കണക്കാക്കാം. [Brand പട്ടിക](../extension/modules/credentials/intelligence.json) Google, Microsoft, GitHub, PayPal എന്നിവ ഉൾക്കൊള്ളുന്നു.
3. `CREDENTIAL_REPUTATION` വഴി page, destination hostnames [worker](../extension/modules/credentials/module.js) പരിശോധിക്കുന്നു. [2026 ഡിസംബർ 9-ലെ snapshot](../extension/modules/credentials/known_hosts/manifest.json) 489,304 വ്യത്യസ്ത hostnames 64 compressed ഫയലുകളായി സൂക്ഷിക്കുന്നു. ആവശ്യമായ ഭാഗം മാത്രം വായിക്കുന്നു. പട്ടികയിലെ പരിശോധനയ്ക്ക് മുഴുവൻ hostname പൊരുത്തപ്പെടണം.
4. കണ്ടെത്തലുകൾ `CREDENTIAL_FINDING` വഴി റിപ്പോർട്ട് ചെയ്യുന്നു. [Backend](../backend/credentials.py) തെളിവുകൾ വീണ്ടും വിലയിരുത്തി `credentialAnalysis` നൽകുന്നു.

**വിധി മനസ്സിലാക്കാൻ ചില ഉദാഹരണങ്ങൾ**

| സാഹചര്യം | പ്രതീക്ഷിക്കുന്ന ഫലം |
|---|---|
| Page അല്ലെങ്കിൽ destination hostname പട്ടികയിൽ ഉണ്ട് | High Threat |
| Password അല്ലെങ്കിൽ OTP form HTTP-യിലേക്ക് അയയ്ക്കുന്നു, അല്ലെങ്കിൽ brand mismatch ഉണ്ട് | High Threat |
| Password form വ്യക്തമായി GET submission ഉപയോഗിക്കുന്നു | High Threat |
| മറ്റൊരു സൈറ്റിലേക്ക് password മാത്രം POST ചെയ്യുന്നു, മറ്റ് അപകടസൂചനകളില്ല | Suspicious |
| അതേ cross-site form-ൽ username കൂടി ഉണ്ട് | High Threat |

**തടയൽ.** Native submit event വന്നപ്പോൾ reputation പരിശോധന ബാക്കിയാണെങ്കിൽ പരമാവധി 2.5 സെക്കൻഡ് കാത്ത് വീണ്ടും ശ്രമിക്കും. High Threat ആണെങ്കിൽ submit തടഞ്ഞ് ചോദിക്കും. **Submit anyway** തിരഞ്ഞെടുത്താലും destination ഉൾപ്പെടുന്ന signature വീണ്ടും പരിശോധിക്കും. പൊരുത്തപ്പെട്ടാൽ ഒരു തവണ മാത്രം അനുവദിക്കും. Suspicious submission മുന്നറിയിപ്പില്ലാതെ രേഖപ്പെടുത്താം.

**പരിധി.** സാധാരണ submit event ഇല്ലാതെ പേജ് നേരിട്ട് network വഴി വിവരങ്ങൾ അയയ്ക്കുന്നത് ഈ നിയന്ത്രണം പൂർണ്ണമായി തടയില്ല. പട്ടികയിൽ hostname ഇല്ലെന്നത് വിശ്വാസ്യതയുടെ ഉറപ്പല്ല.

<a id="module-4"></a>
## Module 4 · Malicious redirect

**സാഹചര്യം.** ഒരു offer പേജിൽ നിന്ന് ബ്രൗസർ പല വിലാസങ്ങളിലൂടെ മറ്റൊരു സൈറ്റിലെത്തുന്നു. ഓരോ മാറ്റവും ഒരു *hop* ആണ്. അവസാന സൈറ്റിന്റെ അപകടസാധ്യതയും അവിടെ എത്തിയ വഴിയും പ്രത്യേകം പരിശോധിക്കുന്നു.

| വിവരം | എങ്ങനെ ലഭിക്കുന്നു |
|---|---|
| HTTP 301, 302, 303, 307, 308 | `webRequest.onBeforeRedirect` വഴി server നൽകിയ മാറ്റം |
| HTML meta refresh | [Content script](../extension/modules/redirect/content.js) നിലവിലുള്ളതും പുതുതായി ചേർക്കുന്നതുമായ refresh declaration-ൽ നിന്ന് destination hostname കണ്ടെത്തുന്നു |
| Client-side navigation | `webNavigation.onCommitted` നൽകുന്ന `client_redirect` സൂചന |
| User interaction | കഴിഞ്ഞ 3 സെക്കൻഡിൽ വിശ്വസനീയ click അല്ലെങ്കിൽ keydown ഉണ്ടായിരുന്നോ എന്ന വിവരം മാത്രം |

[Worker](../extension/modules/redirect/module.js) tab, request, destination എന്നിവ ചേർത്ത് പരമാവധി 20 hops സൂക്ഷിക്കുന്നു. തുടർച്ചയായ client redirects തമ്മിൽ 30 സെക്കൻഡിൽ കുറവാണെങ്കിൽ പഴയ chain ഉപയോഗിക്കാം. അന്തിമ host ആയിരിക്കും റിപ്പോർട്ടിന്റെ target.

**[തീരുമാന നിയമങ്ങൾ](../extension/modules/redirect/detector.js)**

- **High Threat** ലഭിക്കാൻ അന്തിമ host phishing പട്ടികയിൽ ഉണ്ടാകുക, Module 1 URL ഫലം High Threat ആകുക, അല്ലെങ്കിൽ DNR interception സ്ഥിരീകരിക്കുക എന്നിവയിൽ ഒന്ന് മതി.
- **Suspicious** ലഭിക്കാവുന്ന സൂചനകൾ ഒന്നിലധികം host ഉള്ള chain-ൽ ഒരു host ആവർത്തിക്കുക, HTTPS-ൽ നിന്ന് HTTP-യിലേക്ക് മാറുക, അവസാന മൂന്ന് hops പത്ത് സെക്കൻഡിനുള്ളിൽ സംഭവിക്കുകയും chain-ൽ കുറഞ്ഞത് മൂന്ന് cross-site hops ഉണ്ടാവുകയും ചെയ്യുക എന്നിവയാണ്.
- അപകടസൂചനകളില്ലാത്ത സാധാരണ redirect-ന് incident ഉണ്ടാവില്ല. ഉദാഹരണമായി HTTPS login വഴി കടന്ന് അതേ സൈറ്റിലെ account പേജിൽ എത്തുന്നത് മാത്രം ഒരു finding ആകില്ല.

**തടയൽ.** [Static rules](../extension/modules/redirect/rules.json) ഉൾപ്പെടുത്തിയ 54 exact hosts-ലേക്കുള്ള top-level request അതേ tab-ലെ [warning page](../extension/modules/redirect/blocked.html) വഴി തടയും. നേരിട്ട് ആ വിലാസം തുറന്നാലും ഈ rule ബാധകമാണ്. അതിനാൽ Blocked എന്ന രേഖ മാത്രം redirect നടന്നതിന് തെളിവാകില്ല. പട്ടികയുടെ ബാക്കി ഭാഗം പരിശോധിക്കുമ്പോഴേക്കും പേജ് തുറന്നിരിക്കാം.

**പരിധി.** Chrome നൽകുന്ന വിവരങ്ങളിൽ നിന്ന് കൃത്യമായി ഏത് JavaScript function ആണ് navigation ആരംഭിച്ചതെന്ന് ഉറപ്പിക്കാനാവില്ല. [Backend](../backend/redirects.py) ലഭ്യമായ chain ഉപയോഗിച്ച് `redirectAnalysis` നൽകുന്നു. പഴയ chain ലഭ്യമല്ലെങ്കിൽ manual scan അത് പുനർനിർമിക്കില്ല.

<a id="module-5"></a>
## Module 5 · Clickjacking

**സാഹചര്യം.** കാണുന്നത് coupon button ആണെങ്കിലും അതിനു മുകളിലെ സുതാര്യമായ iframe ആയിരിക്കാം click സ്വീകരിക്കുന്നത്. [Detector](../extension/modules/clickjacking/detector.js) പേജ് വരച്ചിരിക്കുന്ന രീതിയും pointer എത്തുന്ന ഘടകവും താരതമ്യം ചെയ്യുന്നു.

1. [Observer](../extension/modules/clickjacking/content.js) DOM മാറ്റം, scroll, resize എന്നിവയ്ക്കുശേഷം layout വീണ്ടും പരിശോധിക്കുന്നു. Viewport-നു പുറത്ത്, വിസ്തീർണമില്ലാത്ത, കാണാനാവാത്ത അല്ലെങ്കിൽ pointer events സ്വീകരിക്കാത്ത frames ഒഴിവാക്കുന്നു.
2. Frame-ന്റെയും parent ഘടകങ്ങളുടെയും opacity ഗുണിച്ച് effective opacity കണ്ടെത്തുന്നു. ഇത് 0.35-ൽ കൂടുതലാണെങ്കിൽ തുടർപരിശോധനയില്ല.
3. കാണുന്ന ഭാഗത്തിന്റെ വീതിയിലും ഉയരത്തിലും 20%, 50%, 80% സ്ഥാനങ്ങൾ ചേർത്ത് ഒൻപത് പോയിന്റുകളിൽ `elementsFromPoint` ഉപയോഗിക്കുന്നു. മുകളിൽ frame-ഉം താഴെ പ്രവർത്തനക്ഷമമായ control-ഉം ഉണ്ടോ എന്ന് നോക്കുന്നു.
4. [Worker](../extension/modules/clickjacking/module.js) overlap ഉള്ളതും opacity 0.10 അല്ലെങ്കിൽ അതിൽ താഴെയുള്ളതുമായ frame-ന് High Threat നൽകുന്നു. അതിനു മുകളിൽ 0.35 വരെ overlap ഉണ്ടെങ്കിൽ Suspicious. Overlap കിട്ടിയില്ലെങ്കിലും positioned frame-ന് positive z-index ഉണ്ടെങ്കിൽ Suspicious ലഭിക്കാം.

**കണക്കുദാഹരണം.** Parent opacity 0.5, frame opacity 0.2. രണ്ടും ഗുണിക്കുമ്പോൾ 0.10. ആ frame ബട്ടണിനു മുകളിലായി pointer സ്വീകരിക്കുന്നുവെങ്കിൽ High Threat ആണ്.

**തടയലും പരിധിയും.** [Subframe rules](../extension/modules/clickjacking/rules.json) Module 4-ലെ അതേ host sample ഉപയോഗിച്ച് iframe request തടയുന്നു. Layout finding വന്നാൽ frame സ്വയം നീക്കം ചെയ്യുന്നില്ല. ചെറിയ overlap, animation, shadow DOM controls എന്നിവ sampling-ൽ നഷ്ടപ്പെടാം. [Backend](../backend/clickjacking.py) host ബന്ധവും reputation-ഉം ചേർത്ത് `clickjackingAnalysis` തയ്യാറാക്കുന്നു.

<a id="module-6"></a>
## Module 6 · Cryptojacking

**സാഹചര്യം.** ഉപയോക്താവിന്റെ ഉപകരണത്തിൽ cryptocurrency mining നടക്കാനുള്ള സൂചനകൾ പരിശോധിക്കുന്നു. [Observer](../extension/modules/cryptojacking/content.js) inline script patterns, resource metadata എന്നിവയും [worker](../extension/modules/cryptojacking/module.js) network requests-ഉം പരിശോധിക്കുന്നു. ഓരോ top-level document-നും പ്രത്യേകം 60 സെക്കൻഡ് കാലയളവാണ്.

| [Policy](../extension/modules/cryptojacking/policy.json) signal | സൂചന | പോയിന്റ് |
|---|---|---:|
| script | പട്ടികയിലെ mining script host, path എന്നിവ പൊരുത്തപ്പെട്ടു | 4 |
| inline | CoinHive client constructor pattern | 3 |
| pool | പട്ടികയിലെ WebSocket pool endpoint-ലേക്കുള്ള request | 4 |
| worker | Worker അല്ലെങ്കിൽ SharedWorker resource സൂചന | 1 |
| wasm | WebAssembly resource സൂചന | 1 |

ഒരു വിഭാഗത്തിന്റെ weight ഒരു തവണ മാത്രം കൂട്ടും. ഓരോ signal-ന്റെയും എണ്ണം പരമാവധി മൂന്ന് വരെ രേഖപ്പെടുത്തും. പുതിയ തെളിവ് വന്നാൽ അതേ report ID-യുടെ revision ഉയരും.

| ഒരേ സമയപരിധിക്കുള്ളിലെ തെളിവ് | Score | ഫലം |
|---|---:|---|
| worker + wasm | 2 | Mining-specific സൂചനയില്ല |
| inline മാത്രം | 3 | Suspicious |
| script + inline | 7 | Suspicious. Pool സൂചനയില്ല |
| inline + pool | 7 | High Threat |
| script + pool | 8 | High Threat |

**High Threat** ലഭിക്കാൻ കുറഞ്ഞത് 7 പോയിന്റിനൊപ്പം pool സൂചനയും script അല്ലെങ്കിൽ inline സൂചനയും വേണം. [DNR rule](../extension/modules/cryptojacking/rules.json) അറിയപ്പെടുന്ന script request പ്രത്യേകം തടയും. അതിന്റെ Blocked റിപ്പോർട്ടിന് correlation score ആവശ്യമില്ല.

**പരിധി.** നിലവിലെ signatures ചരിത്രപരമായ Coinhive patterns കേന്ദ്രീകരിച്ചുള്ളതാണ്. CPU ഉപയോഗം, battery drain, ഉപയോക്തൃ സമ്മതം, mining വിജയിച്ചോ എന്നിവ അളക്കുന്നില്ല. [Backend](../backend/cryptojacking.py) ലഭിച്ച signals ഉപയോഗിച്ച് `miningAnalysis` നൽകുന്നു.

<a id="demo"></a>
## ലോക്കൽ ഡെമോകൾ

Chrome-ൽ BrowseBlock ലോഡ് ചെയ്തശേഷം repository root-ൽ നിന്ന് ആവശ്യമുള്ള command ഓടിക്കുക. ഒരുമിച്ച് ഉപയോഗിക്കുമ്പോൾ ഓരോ server-നും പ്രത്യേകം terminal തുറക്കുക. ഡെമോയ്ക്ക് മുമ്പും ശേഷവും **Scan current tab** ഫലം താരതമ്യം ചെയ്യുക.

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory "XSS attack testing"
python3 -m http.server 8081 --bind 127.0.0.1 --directory "Clickjacking attack testing"
python3 -m http.server 8082 --bind 127.0.0.1 --directory "Cryptojacking attack testing"
```

| തുറക്കേണ്ട പേജ് | തിരഞ്ഞെടുക്കേണ്ട ബട്ടൺ | പ്രതീക്ഷിക്കേണ്ടത് |
|---|---|---|
| [XSS shop](http://127.0.0.1:8080/) | Run XSS test | പ്രവർത്തിക്കാത്ത function-ലെ pattern കണ്ടെത്തി XSS warning വരും |
| [Clickjacking shop](http://127.0.0.1:8081/) | Run Clickjacking test | Dummy coupon സ്ക്രീനിൽ കാണുന്നുവെങ്കിൽ blank sandboxed frame കാരണം High Threat വരും |
| [Cryptojacking shop](http://127.0.0.1:8082/) | Run Cryptojacking test | Comment-ലെ pattern കാരണം Suspicious വരും. Miner പ്രവർത്തിക്കില്ല |

**Reset demo** ഉപയോഗിച്ച് പേജ് ആദ്യാവസ്ഥയിലാക്കാം. Server നിർത്താൻ Ctrl+C അമർത്തുക. BB Web ബന്ധിപ്പിച്ചിട്ടുണ്ടെങ്കിൽ ഡെമോ സംഭവങ്ങളും റിപ്പോർട്ടുകളിൽ വരാം. Module 3, 4 എന്നിവയ്ക്ക് താഴെയുള്ള ഒറ്റപ്പെട്ട browser fixtures ഉപയോഗിക്കാം. യഥാർത്ഥ login വിവരങ്ങളോ അപകടകരമായ സൈറ്റുകളോ ആവശ്യമില്ല.

<a id="tests"></a>
## ടെസ്റ്റുകളും തെളിവുകളും

Repository root-ൽ നിന്ന് താഴെയുള്ള commands പ്രവർത്തിപ്പിക്കാം. ആദ്യ ഗ്രൂപ്പ് Chrome തുറക്കാതെ detector, worker, popup, alert, demo എന്നിവയുടെ പെരുമാറ്റം പരിശോധിക്കുന്നു.

```bash
node tests/xss.mjs
node tests/credentials.mjs
node tests/redirects.mjs
node tests/clickjacking.mjs
node tests/cryptojacking.mjs
node tests/extension.mjs
node tests/tab-scan.mjs
node tests/alerts.mjs
node tests/storefronts.mjs
backend/venv/bin/python -m unittest discover -s tests -v
```

[Playwright, Chromium, PostgreSQL സജ്ജീകരണം](../README.md#verification) പൂർത്തിയാക്കിയശേഷം browser tests പ്രത്യേകം നടത്താം.

```bash
export BB_PLAYWRIGHT=/tmp/bb-playwright/node_modules/playwright
node tests/xss-browser.cjs
node tests/credentials-browser.cjs
node tests/redirects-browser.cjs
node tests/clickjacking-browser.cjs
node tests/cryptojacking-browser.cjs
```

**ഈ പതിപ്പിന്റെ പരിശോധന.** പത്ത് Node test files വിജയിച്ചു. Python-ൽ എട്ട് tests വിജയിച്ചു. `BB_TEST_DATABASE_URL` ലഭ്യമല്ലാത്തതിനാൽ രണ്ട് PostgreSQL API tests ഒഴിവായി. ഈ പരിശോധനയിൽ live Chrome fixtures ഓടിച്ചിട്ടില്ല. [Registry](../extension/modules.json) കാണിക്കുന്ന Active എന്നത് മോഡ്യൂൾ രജിസ്റ്റർ ചെയ്തിട്ടുണ്ട് എന്നാണ്.

<a id="help"></a>
## പ്രശ്നപരിഹാരം

| കാണുന്ന പ്രശ്നം | ആദ്യം പരിശോധിക്കേണ്ടത് |
|---|---|
| Extension update കഴിഞ്ഞ് Incomplete വരുന്നു | `chrome://extensions` വഴി Reload ചെയ്തശേഷം നിലവിലെ HTTP(S) tab refresh ചെയ്യുക. Redirect chain ലഭിക്കാൻ പേജ് വീണ്ടും തുറക്കേണ്ടിവരാം |
| URL സുരക്ഷിതമായിട്ടും High Threat വരുന്നു | ഏഴ് വരികളിൽ അപകടസൂചന നൽകിയ വരി കണ്ടെത്തുക. Form, script, iframe, QR എന്നിവയ്ക്ക് സ്വതന്ത്ര ഫലങ്ങളുണ്ട് |
| Alert വന്നു, dashboard ശൂന്യമാണ് | [BB Web](http://127.0.0.1:8765/) ലഭ്യമാണോ, ശരിയായ period തിരഞ്ഞെടുത്തോ, Incident history-യിൽ filter ഉണ്ടോ എന്ന് പരിശോധിക്കുക. അടുത്ത sync വരെ കാത്തിരിക്കുക |
| Suspicious സംഭവം Recent threats-ൽ ഇല്ല | ബന്ധപ്പെട്ട module report തുറക്കുക. Threat filter എല്ലാ നിരീക്ഷണങ്ങളും ഉൾക്കൊള്ളില്ല |
| Redirect, phishing കാർഡുകൾ ഒരുമിച്ചു വന്നു | Module 1 URL-ഉം Module 4 അവിടേക്കുള്ള വഴിയും വിലയിരുത്തി. ഒരേ document-ന് രണ്ട് കാർഡുകളും ഒരു പൊതുവായ modal-ഉം വരാം |
| Mining demo-യിൽ popup warning വന്നില്ല | Inline signal മാത്രം 3 പോയിന്റാണ്. Cryptojacking വരിയിൽ Suspicious ഉണ്ടോ എന്ന് നോക്കുക |

### കോഡ് മാറ്റുമ്പോൾ

- Host snapshot പുതുക്കുമ്പോൾ [importer](../scripts/import-phishing-hosts.py), [browser data generator](../scripts/build-credential-data.py), [redirect, iframe rules generator](../scripts/build-redirect-rules.py) എന്നിവയുടെ വ്യത്യസ്ത ചുമതലകൾ ശ്രദ്ധിക്കുക. [README](../README.md#module-3-credential-harvesting-checks) നൽകുന്ന ക്രമത്തിൽ മാറ്റം പരിശോധിക്കുക.
- Mining policy മാറ്റിയാൽ worker request filters, DNR rules, backend scoring, tests എന്നിവ ഒരുമിച്ച് പരിശോധിക്കുക.
- Evidence fields മാറ്റിയാൽ പഴയ queued reports വായിക്കാനാകുമെന്ന് ഉറപ്പാക്കുക. Form values, script bodies, URL query എന്നിവ റിപ്പോർട്ടുകളിലേക്ക് ചേർക്കരുത്. കൂടുതൽ വിവരങ്ങൾക്ക് [AGENTS.md](../AGENTS.md) കാണുക.
