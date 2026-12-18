"use client";

/* Getting-started tour: a spotlight walks through the console and says, in plain words, what each part is for
   and in which order a case is worked. It opens by itself the first time a user signs in on this browser,
   and from the Guide button in the top bar at any time. It only explains: it changes nothing on the server. */

import Link from "next/link";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Compass, X } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { useMe } from "@/lib/session";

type Text = { en: string; ar: string };
type Step = { target?: string; title: Text; body: Text; flow?: Text[]; cta?: { href: string; label: Text } };

const STEPS: Step[] = [
  {
    title: { en: "Welcome to Ravnir", ar: "أهلاً بك في Ravnir" },
    body: {
      en: "This short tour shows where everything is and the order a case is worked in. It takes about a minute, and you can reopen it from the Guide button at the top.",
      ar: "الجولة القصيرة دي بتوريك مكان كل حاجة والترتيب اللي بتشتغل بيه على القضية. هتاخد حوالي دقيقة، وتقدر تفتحها تاني من زر الدليل اللي فوق.",
    },
  },
  {
    target: '[data-guide="/"]',
    title: { en: "Dashboard", ar: "لوحة المتابعة" },
    body: {
      en: "Your starting point: open cases, recent investigations, findings by severity and anything that needs your attention.",
      ar: "نقطة البداية: القضايا المفتوحة، آخر التحقيقات، النتائج حسب الخطورة، وأي حاجة محتاجة انتباهك.",
    },
  },
  {
    target: '[data-guide="/cases"]',
    title: { en: "Cases", ar: "القضايا" },
    body: {
      en: "Every investigation lives in a case. Create one, then add evidence to it. Only members of a case can see what is inside.",
      ar: "كل تحقيق بيكون جوه قضية. اعمل قضية، وبعدين ضيف لها الأدلة. أعضاء القضية بس هما اللي يقدروا يشوفوا محتواها.",
    },
  },
  {
    title: { en: "How a case is worked", ar: "إزاي بتشتغل على قضية" },
    body: {
      en: "Inside a case, the tabs follow the work from left to right:",
      ar: "جوه القضية، التبويبات ماشية مع الشغل من البداية للنهاية:",
    },
    flow: [
      { en: "Evidence: upload files; each is hashed with SHA-256 as it arrives and stored read-only", ar: "الأدلة: ارفع الملفات؛ كل ملف بيتحسب له SHA-256 وهو بيترفع ويتخزن للقراءة فقط" },
      { en: "Integrity: re-check any item against the hash recorded on intake", ar: "السلامة: اتأكد إن أي دليل لسه مطابق للبصمة اللي اتسجلت أول ما اترفع" },
      { en: "Investigations: run the analysis tools over the evidence you choose", ar: "التحقيقات: شغّل أدوات التحليل على الأدلة اللي تختارها" },
      { en: "Findings and timeline: each finding links back to its evidence, tool and run", ar: "النتائج والخط الزمني: كل نتيجة مربوطة بالدليل والأداة والتشغيل اللي طلعت منه" },
      { en: "Reports: export a report with its own SHA-256 to hand over", ar: "التقارير: صدّر تقرير ببصمة SHA-256 خاصة بيه عشان تسلّمه" },
    ],
  },
  {
    target: '[data-guide="/incidents"]',
    title: { en: "Incidents", ar: "الحوادث" },
    body: {
      en: "When something is confirmed, open an incident, apply a response playbook and track each task. High-impact actions need a second responder's approval.",
      ar: "لما حاجة تتأكد، افتح حادثة، طبّق خطة استجابة جاهزة، وتابع كل مهمة. الإجراءات الخطيرة محتاجة موافقة مستجيب تاني.",
    },
  },
  {
    target: '[data-guide="/hunts"]',
    title: { en: "Threat hunting", ar: "صيد التهديدات" },
    body: {
      en: "Search the recorded results of your cases with ready-made hunts mapped to MITRE ATT&CK, or write your own. Each run states exactly what data it covered.",
      ar: "دوّر في نتائج قضاياك المسجلة باستخدام عمليات صيد جاهزة مربوطة بـ MITRE ATT&CK، أو اكتب واحدة بنفسك. كل تشغيل بيوضح بالظبط البيانات اللي غطّاها.",
    },
  },
  {
    target: '[data-guide="/endpoints"]',
    title: { en: "Endpoints", ar: "الأجهزة" },
    body: {
      en: "Enrol machines and collect evidence from them under approval. Collections arrive in a case like any other evidence.",
      ar: "سجّل الأجهزة واجمع منها أدلة بعد الموافقة. اللي بيتجمع بيدخل القضية زي أي دليل تاني.",
    },
  },
  {
    target: '[data-guide="/tools"]',
    title: { en: "Tools and capabilities", ar: "الأدوات والقدرات" },
    body: {
      en: "See which analysis tools are installed on this server, their versions, and what each one can and cannot analyse.",
      ar: "شوف أدوات التحليل المتثبتة على السيرفر ده، إصداراتها، وكل أداة تقدر تحلل إيه وما تقدرش تحلل إيه.",
    },
  },
  {
    target: '[data-guide="/license"]',
    title: { en: "Licence", ar: "الترخيص" },
    body: {
      en: "Your plan, seats and how many trial days are left. Load a new licence file here when you buy or renew.",
      ar: "خطتك، عدد المستخدمين، وفاضل كام يوم في الفترة التجريبية. حمّل ملف الترخيص الجديد من هنا لما تشتري أو تجدد.",
    },
  },
  {
    target: '[data-guide="prefs"]',
    title: { en: "Language and theme", ar: "اللغة والمظهر" },
    body: {
      en: "Switch between English and Arabic, and between dark and light, at any time.",
      ar: "بدّل بين العربي والإنجليزي، وبين الوضع الداكن والفاتح، في أي وقت.",
    },
  },
  {
    title: { en: "You are ready", ar: "كده أنت جاهز" },
    body: {
      en: "Start with a case and one evidence file. The rest of the work follows from there.",
      ar: "ابدأ بقضية وملف دليل واحد. وباقي الشغل بيمشي من هناك.",
    },
    cta: { href: "/cases", label: { en: "Go to cases", ar: "روح للقضايا" } },
  },
];

const PAD = 6;
type Box = { x: number; y: number; w: number; h: number } | null;

function visible(sel?: string): Element | null {
  if (!sel) return null;
  const el = document.querySelector(sel);
  if (!el) return null;
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0 && r.right > 0 && r.left < innerWidth ? el : null;
}

export function useGuide() {
  const me = useMe();
  const key = `ravnir.guide.v1.${me.username}`;
  const [open, setOpen] = useState(false);
  useEffect(() => {
    try {
      if (!localStorage.getItem(key)) setOpen(true);
    } catch {
      /* storage unavailable: the tour stays available from the Guide button */
    }
  }, [key]);
  const close = useCallback(() => {
    setOpen(false);
    try {
      localStorage.setItem(key, "seen");
    } catch {
      /* ignore */
    }
  }, [key]);
  return { open, start: () => setOpen(true), close };
}

export function GuideButton({ onClick }: { onClick: () => void }) {
  const { lang } = useI18n();
  return (
    <button className="btn btn-ghost btn-sm" onClick={onClick} data-guide="guide" title={lang === "ar" ? "جولة تعريفية" : "Getting-started tour"}>
      <Compass size={15} /> <span className="hide-sm">{lang === "ar" ? "الدليل" : "Guide"}</span>
    </button>
  );
}

export function Guide({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { lang } = useI18n();
  const L = (x: Text) => x[lang];
  const steps = STEPS;
  const [i, setI] = useState(0);
  const [box, setBox] = useState<Box>(null);
  const card = useRef<HTMLDivElement>(null);
  const step = steps[i];

  useEffect(() => {
    if (open) setI(0);
  }, [open]);

  const measure = useCallback(() => {
    const el = visible(step?.target);
    if (!el) return setBox(null);
    el.scrollIntoView({ block: "nearest" });
    const r = el.getBoundingClientRect();
    setBox({ x: r.left - PAD, y: r.top - PAD, w: r.width + PAD * 2, h: r.height + PAD * 2 });
  }, [step]);

  useLayoutEffect(() => {
    if (!open) return;
    measure();
    addEventListener("resize", measure);
    return () => removeEventListener("resize", measure);
  }, [open, measure]);

  useEffect(() => {
    if (open) card.current?.focus();
  }, [open, i]);

  // Steps whose target is hidden on this screen (narrow layout, role without that page) are skipped.
  const move = useCallback(
    (d: 1 | -1) => {
      let j = i + d;
      while (j > 0 && j < steps.length - 1 && steps[j]?.target && !visible(steps[j]?.target)) j += d;
      if (j < 0) return;
      if (j >= steps.length) return onClose();
      setI(j);
    },
    [i, steps, onClose],
  );

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      else if (e.key === "ArrowRight") move(lang === "ar" ? -1 : 1);
      else if (e.key === "ArrowLeft") move(lang === "ar" ? 1 : -1);
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, [open, move, onClose, lang]);

  if (!open || !step) return null;

  // Place the card beside the spotlight (towards the content) with an arrow pointing at it, or centred when there is none.
  const CW = 380;
  let pos: React.CSSProperties = { left: "50%", top: "50%", transform: "translate(-50%, -50%)" };
  let side: "start" | "end" | "top" | null = null;
  let arrow: React.CSSProperties = {};
  if (box) {
    const rtl = lang === "ar";
    const roomEnd = rtl ? box.x : innerWidth - (box.x + box.w);
    const top = Math.min(Math.max(box.y + box.h / 2 - 60, 16), innerHeight - 340);
    const cy = box.y + box.h / 2 - top;                                   // arrow height inside the card
    if (roomEnd > CW + 40) {
      const left = rtl ? box.x - CW - 26 : box.x + box.w + 26;
      pos = { left, top };
      side = rtl ? "end" : "start";
      arrow = { top: Math.min(Math.max(cy, 22), 300) };
    } else {
      const left = Math.min(Math.max(box.x + box.w / 2 - CW / 2, 16), innerWidth - CW - 16);
      pos = { left, top: Math.min(box.y + box.h + 22, innerHeight - 300) };
      side = "top";
      arrow = { left: Math.min(Math.max(box.x + box.w / 2 - left, 22), CW - 22) };
    }
  }
  const last = i === steps.length - 1;

  return (
    <div className="guide" role="dialog" aria-modal="true" aria-labelledby="guide-title">
      <div className={box ? "guide-hole" : "guide-hole guide-hole-none"} style={box ? { left: box.x, top: box.y, width: box.w, height: box.h } : undefined} />
      <div className={`guide-card${side ? ` guide-from-${side}` : ""}`} ref={card} tabIndex={-1} style={pos} key={i}>
        {side && <span className={`guide-arrow guide-arrow-${side}`} style={arrow} aria-hidden="true" />}
        <div className="guide-top">
          <span className="guide-count">
            {i + 1} / {steps.length}
          </span>
          <button className="btn btn-ghost btn-sm btn-icon" onClick={onClose} aria-label={lang === "ar" ? "إغلاق الجولة" : "Close the tour"}>
            <X size={16} />
          </button>
        </div>
        <h2 id="guide-title">{L(step.title)}</h2>
        <p aria-live="polite">{L(step.body)}</p>
        {step.flow && (
          <ol className="guide-flow">
            {step.flow.map((f, k) => (
              <li key={k}>{L(f)}</li>
            ))}
          </ol>
        )}
        <div className="guide-bar" aria-hidden="true">
          <span style={{ width: `${((i + 1) / steps.length) * 100}%` }} />
        </div>
        <div className="guide-actions">
          {i > 0 && (
            <button className="btn btn-sm" onClick={() => move(-1)}>
              {lang === "ar" ? <ArrowRight size={15} /> : <ArrowLeft size={15} />} {lang === "ar" ? "السابق" : "Back"}
            </button>
          )}
          <div className="spacer" />
          {!last && (
            <button className="btn btn-ghost btn-sm" onClick={onClose}>
              {lang === "ar" ? "تخطي" : i === 0 ? "Skip the tour" : "Skip"}
            </button>
          )}
          {last && step.cta ? (
            <Link className="btn btn-primary btn-sm" href={step.cta.href} onClick={onClose}>
              {L(step.cta.label)}
            </Link>
          ) : (
            <button className="btn btn-primary btn-sm" onClick={() => move(1)}>
              {i === 0 ? (lang === "ar" ? "ابدأ الجولة" : "Start the tour") : lang === "ar" ? "التالي" : "Next"}{" "}
              {lang === "ar" ? <ArrowLeft size={15} /> : <ArrowRight size={15} />}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
