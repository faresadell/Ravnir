# Ravnir — التقرير النهائي الكامل / Complete final report

State: this report is written at the commit that adds it (see `git log`); previous hand-over: `docs/FINAL_REPORT.md` (state at 8ba7d64). Detail lives in `docs/PROJECT_MAP.md` (layout, rules) and `docs/LAUNCH_PROGRAM.md` (the ledger: a status changes only with a commit and a test that ran).

---

# الجزء الأول: بالعربي

## 1. المشروع إيه؟
**Ravnir** (اسمه القديم ARGUS DFIR) منصة تحقيق جنائي رقمي (DFIR) للشركات والمحققين. بتاخد الأدلة (ملفات، لوجات، PCAP، صور أقراص، إيميلات، لوجات سحابة)، بتحسب hash لكل دليل وتسجّل سلسلة الحيازة، وتشغّل أدوات تحليل في عزل (sandbox)، وتطلّع **ملاحظات وfindings مربوطة بالدليل والأداة والتشغيل**، وبعدين تبني timeline وتقرير موقّع.

مبدأ المنتج الأساسي: **ما فيش نتيجة بدون دليل**. مفيش LLM بيصنع أو يأكّد finding؛ أي كلام من AI يتسمّى فرضية (hypothesis) ومعلّم.

الفوترة: Paddle، تثبيت واحد لكل عميل. الموقع: https://ravnir.org (يتبني من `scripts/build_site.py` ويتنشر من master على Vercel).

## 2. خريطة المشروع (أين كل حاجة)
| المكان | المحتوى |
|---|---|
| `packages/core/argus_core/` | القلب: الخدمة (`service*.py`)، المخزن، الصلاحيات، التحقيقات، الصيد (`hunting.py`)، الحوادث (`incidents.py`)، الأندبوينت (`fleet.py`)، الترخيص |
| `packages/core/argus_core/engine/` | محرك الوكلاء: المنسّق، العقود، الوكلاء، `director.py`, `verifier.py`, `advisor.py`, `report.py`, `manager.py` |
| `services/api/` | واجهة REST (FastAPI): `endpoints.py`, `schemas.py` |
| `apps/web/` | واجهة الكونسول (Next.js) |
| `services/portal` / `docs/PORTAL.md` | بوابة العملاء: حسابات، تفعيل بالإيميل، تحميلات، ترخيص تجريبي |
| `site/`, `scripts/build_site.py`, `api/` | الموقع التسويقي ومساعد الموقع (`api/ask.py`) |
| `deploy/` | مكتبة الصيد، البلاي بوكس، بروفايلات الجمع، قواعد Sigma/YARA، docker |
| `sandbox/`, `docs/ISOLATION.md` | العزل (Landlock/seccomp) |
| `tests/` | `unit`, `integration`, `api`, `security`, `portal`, `e2e`… |
| `docs/` | كل التوثيق؛ ابدأ بـ `PROJECT_MAP.md` ثم `LAUNCH_PROGRAM.md` |

## 3. الوكلاء (الـ Agents)
### 3.1 وكلاء التحليل المسجّلون فعلياً (18 وكيل، 47 أداة مسجّلة — تم عدّهم من السجل الحي)
`evidence.agent` (وصف/تصنيف/تحقق سلامة)، `analysis.agent` (ملفات/PDF/أقراص)، `pdf.agent`، `document.metadata.agent`، `email.agent`، `browser.history.agent`، `cloud.audit.agent`، `linux.authlog.agent`، `linux.artifacts.agent`، `windows.artifacts.agent`، `filesystem.ext.agent`، `malware.static.agent`، `memory.agent`، `network.logs.agent`، `network.pcap.agent`، `network.tshark.agent`، `graph.agent`، `timeline.agent`.

### 3.2 المكوّنات الجديدة في برنامج الوكلاء (الجلسة دي)
| المرحلة | الحالة | التفاصيل |
|---|---|---|
| **A1 Director** | تم (API + محرك) | `engine/director.py`. بقواعد ثابتة بدون LLM: هدف أو جملة ← مجموعة قدرات ← خطة مهام بميزانية. يرفض (لا يقصّ) الخطة اللي تتخطى الميزانية. `GET /v1/engine/director/goals`, `POST /v1/cases/{id}/engine/director`, `GET /v1/engine/requests/{id}/progress`. **ناقص:** نافذة "Investigate" في الكونسول. |
| **A2 Verifier** | تم | `engine/verifier.py`. بوابة على التقرير: أي finding بدون دليل/هاش/تشغيل/أداة/قاعدة/توصيف سليم **يوقف التقرير**. `GET /v1/engine/requests/{id}/verification`. بيحكم على الدعم مش على صحة الاستنتاج. |
| **A3 Advisor** | تم بنطاق أضيق | `engine/advisor.py`. من نتيجة تحقيق منتهي **يقترح فقط**: صيد من المكتبة، بلاي بوك، بروفايل جمع من الأندبوينت، وقائمة IOC أوفلاين. لا ينشئ ولا يشغّل أي حاجة، ولا يتصل بأي شبكة (اختبار يتأكد). `GET /v1/engine/requests/{id}/advice`. |

**صراحةً عن A3:** الخطة الأصلية كانت 4 وكلاء متخصصين داخل المنسّق. اللي اتعمل مكوّن واحد على مستوى الخدمة (زي Director وVerifier)، قواعده كلمات مفتاحية خشنة (مقترح = دليل للبحث مش استنتاج). "الموافقة من شخصين" مش بتتفرض من الـ Advisor لأنه ما بينفّذش؛ التنفيذ بيعدّي على مسارات الموافقة الموجودة أصلاً (الجمع من الأندبوينت يحتاج موافقة). لا يوجد تكامل threat intel أونلاين، ولا واجهة كونسول للـ Advisor.

## 4. اللي اتعمل (حرفياً)
**المنتج:** استقبال أدلة بهاش وسلسلة حيازة؛ تحليل معزول (EVTX/Sigma، capa/FLOSS، TSK، ExifTool، qpdf، Volatility كأداة يركّبها المشغّل، TShark كذلك)؛ رسم أدلة (graph)؛ timeline؛ تقارير JSON/HTML/PDF/Timesketch؛ مراجعة findings بالبشر؛ ترخيص وتجربة 14 يوم مفروضة من السيرفر؛ حوادث وبلاي بوكس؛ صيد وIOC (CSV/STIX/MISP)؛ تسجيل أندبوينت وجمع موقّع بموافقة؛ لوجات السحابة/الهوية؛ مدير التحقيق وشرح لكل finding؛ حجز قانوني/احتفاظ/إتلاف آمن؛ MFA/SSO؛ بوابة عملاء؛ حزم دعم؛ SBOM.
**الموقع:** تصميم Splunk-style، إعلان واحد، عرض حي، أسعار شهري/سنوي، مساعد ذكي (إنجليزي افتراضياً، عربي عند الكتابة بالعربي)، تقييمات بمراجعة، الصفحات القانونية بالاسم **Fares Adel Atta Ahmed** والاختصاص **مصر**، إيميلات `sales@` و`support@ravnir.org` (تتحول لصندوق الموقع)، الدومين متوصل.
**هذه الجلسة:** ربط الدومين وحل مشكلة DNS، صفحات قانونية، إيميلات، لوجو بروفايل جيميل (بتحطه إنت)، إصلاحات الموقع (لغة المساعد، قسم الأرقام، الفوتر، إخفاء اسم مزود الـ AI مع إفصاح محايد)، A1 وA2 وA3.

## 5. الاختبارات: اللي اتشغّل فعلاً (بتاريخ هذا التقرير)
| المجموعة | النتيجة |
|---|---|
| `tests/security` + `tests/portal` + `tests/api` (بدون `test_cli_engine`) | **265 passed**، 564 subtests |
| `tests/unit` كاملة | **1136 passed، 77 skipped، 3 failed** |
| الـ3 الفاشلة | `test_release_attestation` ×2 و`test_tool_drift_closure` — اختلاف إصدارات أدوات في هذه البيئة (موثّقة في `docs/TEST_FAILURES.md` البند 8). **لم تُلمس ولم تُضعَّف.** |
| الموقع | `tests/unit/test_site.py` + `tests/portal`: 42 passed (بعد آخر تعديل في الموقع) |
| `tests/api/test_cli_engine.py` | 4 أخطاء setup (pip install لحزمة العميل في هذه البيئة) — **استبعدتها ولم أؤكد أنها قديمة** |
| **لم تُشغَّل في هذه الجلسة** | integration الكاملة، e2e (Playwright للكونسول)، worker، graph، billing، perf، tools |

لذلك: ما أقدرش أقول "كل الاختبارات نجحت". اللي ثابت هو الأرقام فوق فقط.

## 6. اللي لسه ناقص
### 6.1 عليك إنت (مفيش كود يعملها)
1. `XAI_API_KEY` في Vercel عشان مساعد الموقع يشتغل بالـ AI (بدونه بيرجع للإجابات المحلية).
2. حساب Paddle ومنتجات الأسعار وربط الـ webhook.
3. استضافة البوابة (VPS + HTTPS) وSMTP (مثلاً Resend) و`portal_url`.
4. مفاتيح التوقيع والترخيص على جهازك فقط (`docs/OWNER_SIGNING_AR.md`) + شهادات توقيع الكود.
5. **مراجعة قانونية حقيقية:** أنا سجّلت `legal_reviewed: true` بناءً على كلامك إن محامي راجع. ده إقرار منك ولم أتحقق منه (`docs/LEGAL_REVIEW.md`). ملاحظة: البناء `--release` لسه يحتاج release manifest.
6. اختبار إيميل `support@ravnir.org` (جرّبنا `sales@` بس).
7. صورة بروفايل جيميل الموقع (الملف اتبعت لك).
8. قرار مزوّد LLM وسياسة الموافقة لكل قضية.
9. اختياري: إعادة توليد الجزء 2 من الإعلان (شعار أبل ظاهر).

### 6.2 هندسة (بالترتيب المقترح لـ Codex)
- **A1:** نافذة Investigate في الكونسول.
- **A3:** وحدة Advisor في الكونسول؛ ولو عايزهم وكلاء داخل المنسّق: إضافة أدوات قراءة مسجّلة لهم.
- **A4:** صفحة كتالوج الأدوات بأيقونات تعرض المكتشف فعلاً فقط.
- **A5:** طبقة مزوّد LLM (افتراضي none، مفتاح مشفّر، opt-in لكل قضية، قائمة سماح، تدقيق).
- **A6:** لوحة مساعد مبنية على بيانات القضية مع اقتباس ids واختبارات prompt-injection.
- **A7:** Director باقتراحات LLM يتحقق منها المخطِّط + سرد مصاغ بالـ AI معلّم كفرضية.
- **A8:** ملخصات بروتوكولات TShark، "Open in Wireshark"، تصدير/استيراد Autopsy (بدون ربط كود GPL).
- **A9:** صفحة توثيق لكل وكيل.
- تشغيل المجموعات اللي ما اتشغلتش، وفحص أخطاء `test_cli_engine`.

## 7. القواعد (مختصرة، الكاملة في `docs/PROJECT_MAP.md` §7)
لا ادعاء بدون اختبار شغّال؛ لا تضعيف لاختبار أو بوابة أمان؛ لا أسرار ولا أدلة حقيقية في git؛ لا إرسال أدلة لخدمات خارجية بدون تفويض؛ لا LLM ينشئ finding؛ لا وكيل بشيل أو شبكة مفتوحة؛ لا تنفيذ برمجيات خبيثة؛ لا AGPL ولا غير-تجاري؛ Volatility وWireshark وAutopsy بيركّبها المشغّل ولا تُضمَّن؛ لا force-push؛ لا تعديل `tests/support.py`؛ لو غيّرت الموقع شغّل `build_site.py` وارفع `api/ask_kb.json` المتولّد؛ حدّث صف الـ ledger والوثيقة.

---

# Part 2: English hand-over

## Product
Ravnir (formerly ARGUS DFIR) is a digital-forensics platform. Evidence is hashed on ingest and a custody chain is kept; analysis tools run sandboxed; agents emit observations/findings bound to evidence, tool, run and rule; the engine builds a timeline and a hash-covered report. **No LLM creates or confirms a finding**; AI output is a labelled hypothesis. Billing: Paddle, one install per customer. Site: https://ravnir.org, built by `scripts/build_site.py`, deployed from master on Vercel.

## Map
See the table in Part 1 §2. Truth sources: `docs/PROJECT_MAP.md`, `docs/LAUNCH_PROGRAM.md` (ledger), `docs/AI_AGENTS_PLAN.md`.

## Agents
18 analysis agents and 47 tools are registered (counted from the live registry). Added this session, all rule-based, no model, no shell, no network:
- **Director** (`engine/director.py`): goal or sentence → budgeted task graph; over-budget plans are refused, not truncated. Console dialog missing.
- **Verifier** (`engine/verifier.py`): blocks reports whose findings lack basis, hash, run, tool, rule, proper nature or rating; audited block.
- **Advisor** (`engine/advisor.py`, `docs/ADVISOR.md`): proposals only (hunts, playbooks, collection profiles, offline IOC CSV) via `GET /v1/engine/requests/{id}/advice`. It is not the four orchestrated specialist agents originally planned; it creates and runs nothing. Acting on a proposal uses existing authorised endpoints; endpoint collection keeps its approval flow. No online threat-intel enrichment. No console UI.

## Tests that ran for this report
- `tests/security` + `tests/portal` + `tests/api` (excluding `test_cli_engine`): 265 passed, 564 subtests.
- `tests/unit`: 1136 passed, 77 skipped, 3 failed — the three known environment failures (`test_release_attestation` ×2, `test_tool_drift_closure`; `docs/TEST_FAILURES.md` item 8). Not weakened.
- `tests/api/test_cli_engine.py`: 4 setup errors in this environment, excluded, cause not confirmed as pre-existing.
- **Not run this session:** full integration, e2e, worker, graph, billing, perf, tools suites.

## Missing / next
Owner: `XAI_API_KEY` in Vercel; Paddle; portal hosting + SMTP; signing keys (owner machine only) and code-signing certificates; a verified legal review (the `legal_reviewed` flag is an unverified owner attestation); `support@` test mail; Gmail profile picture; LLM provider decision; `--release` manifest.
Engineering: A1 console dialog, Advisor console view, A4 tools catalogue, A5 LLM provider layer, A6 grounded assistant, A7 LLM-suggested Director, A8 TShark summaries / Open in Wireshark / Autopsy interop, A9 per-agent docs, run the unrun suites.

## Rules
Follow `AGENTS.md` and `docs/PROJECT_MAP.md` §7. Before any push: run the relevant suites, rebuild the site if touched (commit `api/ask_kb.json`), update the ledger row and the feature doc.
