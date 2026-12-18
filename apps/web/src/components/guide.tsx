"use client";

/* Getting-started tour: a spotlight walks through the console and says, in plain words, what each part is for
   and in which order a case is worked. It opens by itself the first time a user signs in on this browser,
   and from the Guide button in the top bar at any time. It only explains: it changes nothing on the server. */

import Link from "next/link";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Compass, X } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { useMe } from "@/lib/session";

type Text = { en: string; ar: string; fr?: string; de?: string; es?: string };
type Step = { target?: string; title: Text; body: Text; flow?: Text[]; cta?: { href: string; label: Text } };

const STEPS: Step[] = [
  {
    title: { en: "Welcome to Ravnir", fr: "Bienvenue dans Ravnir", de: "Willkommen bei Ravnir", es: "Bienvenido a Ravnir",  ar: "أهلاً بك في Ravnir" },
    body: {
      en: "This short tour shows where everything is and the order a case is worked in. It takes about a minute, and you can reopen it from the Guide button at the top.", fr: "Cette courte visite montre où se trouve chaque élément et dans quel ordre un dossier se traite. Elle dure environ une minute ; vous pouvez la rouvrir avec le bouton Guide en haut.", de: "Diese kurze Tour zeigt, wo sich alles befindet und in welcher Reihenfolge ein Fall bearbeitet wird. Sie dauert etwa eine Minute; Sie können sie jederzeit über die Schaltfläche Guide oben erneut öffnen.", es: "Este breve recorrido muestra dónde está cada cosa y en qué orden se trabaja un caso. Dura alrededor de un minuto y puede volver a abrirlo con el botón Guía de arriba.", 
      ar: "الجولة القصيرة دي بتوريك مكان كل حاجة والترتيب اللي بتشتغل بيه على القضية. هتاخد حوالي دقيقة، وتقدر تفتحها تاني من زر الدليل اللي فوق.",
    },
  },
  {
    target: '[data-guide="/"]',
    title: { en: "Dashboard", fr: "Tableau de bord", de: "Dashboard", es: "Panel",  ar: "لوحة المتابعة" },
    body: {
      en: "Your starting point: open cases, recent investigations, findings by severity and anything that needs your attention.", fr: "Votre point de départ : dossiers ouverts, investigations récentes, constats par gravité et tout ce qui demande votre attention.", de: "Ihr Ausgangspunkt: offene Fälle, aktuelle Untersuchungen, Befunde nach Schweregrad und alles, was Ihre Aufmerksamkeit braucht.", es: "Su punto de partida: casos abiertos, investigaciones recientes, hallazgos por gravedad y todo lo que requiere su atención.", 
      ar: "نقطة البداية: القضايا المفتوحة، آخر التحقيقات، النتائج حسب الخطورة، وأي حاجة محتاجة انتباهك.",
    },
  },
  {
    target: '[data-guide="/cases"]',
    title: { en: "Cases", fr: "Dossiers", de: "Fälle", es: "Casos",  ar: "القضايا" },
    body: {
      en: "Every investigation lives in a case. Create one, then add evidence to it. Only members of a case can see what is inside.", fr: "Chaque investigation vit dans un dossier. Créez-en un, puis ajoutez-y des preuves. Seuls les membres d'un dossier voient son contenu.", de: "Jede Ermittlung gehört zu einem Fall. Legen Sie einen an und fügen Sie Beweismittel hinzu. Nur Mitglieder eines Falls sehen seinen Inhalt.", es: "Cada investigación vive en un caso. Cree uno y añádale evidencia. Solo los miembros de un caso ven su contenido.", 
      ar: "كل تحقيق بيكون جوه قضية. اعمل قضية، وبعدين ضيف لها الأدلة. أعضاء القضية بس هما اللي يقدروا يشوفوا محتواها.",
    },
  },
  {
    title: { en: "How a case is worked", fr: "Comment un dossier se traite", de: "So wird ein Fall bearbeitet", es: "Cómo se trabaja un caso",  ar: "إزاي بتشتغل على قضية" },
    body: {
      en: "Inside a case, the tabs follow the work from left to right:", fr: "Dans un dossier, les onglets suivent le travail de gauche à droite :", de: "In einem Fall folgen die Reiter der Arbeit von links nach rechts:", es: "Dentro de un caso, las pestañas siguen el trabajo de izquierda a derecha:", 
      ar: "جوه القضية، التبويبات ماشية مع الشغل من البداية للنهاية:",
    },
    flow: [
      { en: "Evidence: upload files; each is hashed with SHA-256 as it arrives and stored read-only", fr: "Preuves : téléversez des fichiers ; chacun est haché en SHA-256 à la réception et stocké en lecture seule", de: "Beweismittel: Dateien hochladen; jede wird beim Eingang mit SHA-256 gehasht und schreibgeschützt gespeichert", es: "Evidencia: suba archivos; cada uno se calcula con SHA-256 al llegar y se guarda en solo lectura",  ar: "الأدلة: ارفع الملفات؛ كل ملف بيتحسب له SHA-256 وهو بيترفع ويتخزن للقراءة فقط" },
      { en: "Integrity: re-check any item against the hash recorded on intake", fr: "Intégrité : revérifiez n'importe quel élément par rapport au hachage enregistré à la réception", de: "Integrität: jedes Element erneut gegen den beim Eingang erfassten Hash prüfen", es: "Integridad: vuelva a comprobar cualquier elemento con el hash registrado al recibirlo",  ar: "السلامة: اتأكد إن أي دليل لسه مطابق للبصمة اللي اتسجلت أول ما اترفع" },
      { en: "Investigations: run the analysis tools over the evidence you choose", fr: "Investigations : lancez les outils d'analyse sur les preuves de votre choix", de: "Untersuchungen: die Analysewerkzeuge über die gewählten Beweismittel laufen lassen", es: "Investigaciones: ejecute las herramientas de análisis sobre la evidencia que elija",  ar: "التحقيقات: شغّل أدوات التحليل على الأدلة اللي تختارها" },
      { en: "Findings and timeline: each finding links back to its evidence, tool and run", fr: "Constats et chronologie : chaque constat renvoie à sa preuve, son outil et son exécution", de: "Befunde und Zeitleiste: jeder Befund verweist auf Beweismittel, Werkzeug und Lauf", es: "Hallazgos y cronología: cada hallazgo enlaza con su evidencia, herramienta y ejecución",  ar: "النتائج والخط الزمني: كل نتيجة مربوطة بالدليل والأداة والتشغيل اللي طلعت منه" },
      { en: "Reports: export a report with its own SHA-256 to hand over", fr: "Rapports : exportez un rapport avec son propre SHA-256 pour le transmettre", de: "Berichte: einen Bericht mit eigenem SHA-256 zur Übergabe exportieren", es: "Informes: exporte un informe con su propio SHA-256 para entregarlo",  ar: "التقارير: صدّر تقرير ببصمة SHA-256 خاصة بيه عشان تسلّمه" },
    ],
  },
  {
    target: '[data-guide="/incidents"]',
    title: { en: "Incidents", fr: "Incidents", de: "Vorfälle", es: "Incidentes",  ar: "الحوادث" },
    body: {
      en: "When something is confirmed, open an incident, apply a response playbook and track each task. High-impact actions need a second responder's approval.", fr: "Quand un fait est confirmé, ouvrez un incident, appliquez un playbook de réponse et suivez chaque tâche. Les actions à fort impact exigent l'approbation d'un second intervenant.", de: "Wenn etwas bestätigt ist, eröffnen Sie einen Vorfall, wenden ein Playbook an und verfolgen jede Aufgabe. Folgenreiche Maßnahmen brauchen die Freigabe einer zweiten Person.", es: "Cuando algo se confirma, abra un incidente, aplique un playbook de respuesta y siga cada tarea. Las acciones de alto impacto requieren la aprobación de un segundo responsable.", 
      ar: "لما حاجة تتأكد، افتح حادثة، طبّق خطة استجابة جاهزة، وتابع كل مهمة. الإجراءات الخطيرة محتاجة موافقة مستجيب تاني.",
    },
  },
  {
    target: '[data-guide="/hunts"]',
    title: { en: "Threat hunting", fr: "Chasse aux menaces", de: "Threat Hunting", es: "Búsqueda de amenazas",  ar: "صيد التهديدات" },
    body: {
      en: "Search the recorded results of your cases with ready-made hunts mapped to MITRE ATT&CK, or write your own. Each run states exactly what data it covered.", fr: "Interrogez les résultats enregistrés de vos dossiers avec des chasses prêtes à l'emploi liées à MITRE ATT&CK, ou écrivez les vôtres. Chaque exécution indique exactement les données couvertes.", de: "Durchsuchen Sie die erfassten Ergebnisse Ihrer Fälle mit fertigen, MITRE ATT&CK zugeordneten Hunts oder eigenen. Jeder Lauf nennt genau, welche Daten er abgedeckt hat.", es: "Busque en los resultados registrados de sus casos con búsquedas listas vinculadas a MITRE ATT&CK, o escriba las suyas. Cada ejecución indica exactamente qué datos cubrió.", 
      ar: "دوّر في نتائج قضاياك المسجلة باستخدام عمليات صيد جاهزة مربوطة بـ MITRE ATT&CK، أو اكتب واحدة بنفسك. كل تشغيل بيوضح بالظبط البيانات اللي غطّاها.",
    },
  },
  {
    target: '[data-guide="/endpoints"]',
    title: { en: "Endpoints", fr: "Postes", de: "Endgeräte", es: "Equipos",  ar: "الأجهزة" },
    body: {
      en: "Enrol machines and collect evidence from them under approval. Collections arrive in a case like any other evidence.", fr: "Enrôlez des machines et collectez-y des preuves après approbation. Les collectes arrivent dans un dossier comme toute autre preuve.", de: "Registrieren Sie Rechner und sammeln Sie nach Freigabe Beweismittel von ihnen. Sammlungen landen wie jedes andere Beweismittel in einem Fall.", es: "Registre equipos y recoja evidencia de ellos con aprobación. Lo recogido llega a un caso como cualquier otra evidencia.", 
      ar: "سجّل الأجهزة واجمع منها أدلة بعد الموافقة. اللي بيتجمع بيدخل القضية زي أي دليل تاني.",
    },
  },
  {
    target: '[data-guide="/tools"]',
    title: { en: "Tools and capabilities", fr: "Outils et capacités", de: "Werkzeuge und Fähigkeiten", es: "Herramientas y capacidades",  ar: "الأدوات والقدرات" },
    body: {
      en: "See which analysis tools are installed on this server, their versions, and what each one can and cannot analyse.", fr: "Voyez quels outils d'analyse sont installés sur ce serveur, leurs versions, et ce que chacun peut ou ne peut pas analyser.", de: "Sehen Sie, welche Analysewerkzeuge auf diesem Server installiert sind, ihre Versionen und was jedes analysieren kann und was nicht.", es: "Vea qué herramientas de análisis hay instaladas en este servidor, sus versiones y qué puede y qué no puede analizar cada una.", 
      ar: "شوف أدوات التحليل المتثبتة على السيرفر ده، إصداراتها، وكل أداة تقدر تحلل إيه وما تقدرش تحلل إيه.",
    },
  },
  {
    target: '[data-guide="/license"]',
    title: { en: "Licence", fr: "Licence", de: "Lizenz", es: "Licencia",  ar: "الترخيص" },
    body: {
      en: "Your plan, seats and how many trial days are left. Load a new licence file here when you buy or renew.", fr: "Votre offre, vos sièges et les jours d'essai restants. Chargez ici un nouveau fichier de licence lors d'un achat ou d'un renouvellement.", de: "Ihr Tarif, Ihre Plätze und die verbleibenden Testtage. Laden Sie hier eine neue Lizenzdatei, wenn Sie kaufen oder verlängern.", es: "Su plan, sus puestos y los días de prueba que quedan. Cargue aquí un nuevo archivo de licencia al comprar o renovar.", 
      ar: "خطتك، عدد المستخدمين، وفاضل كام يوم في الفترة التجريبية. حمّل ملف الترخيص الجديد من هنا لما تشتري أو تجدد.",
    },
  },
  {
    target: '[data-guide="prefs"]',
    title: { en: "Language and theme", fr: "Langue et thème", de: "Sprache und Design", es: "Idioma y tema",  ar: "اللغة والمظهر" },
    body: {
      en: "Switch the interface language, and between dark and light, at any time.", fr: "Changez de langue et passez du thème sombre au thème clair à tout moment.", de: "Wechseln Sie jederzeit die Sprache sowie zwischen dunklem und hellem Design.", es: "Cambie de idioma y entre tema oscuro y claro en cualquier momento.", 
      ar: "غيّر لغة الواجهة، وبدّل بين الوضع الداكن والفاتح، في أي وقت.",
    },
  },
  {
    title: { en: "You are ready", fr: "Vous êtes prêt", de: "Sie sind bereit", es: "Ya está listo",  ar: "كده أنت جاهز" },
    body: {
      en: "Start with a case and one evidence file. The rest of the work follows from there.", fr: "Commencez par un dossier et un fichier de preuve. La suite du travail en découle.", de: "Beginnen Sie mit einem Fall und einer Beweisdatei. Der Rest der Arbeit folgt daraus.", es: "Empiece con un caso y un archivo de evidencia. El resto del trabajo sigue desde ahí.", 
      ar: "ابدأ بقضية وملف دليل واحد. وباقي الشغل بيمشي من هناك.",
    },
    cta: { href: "/cases", label: { en: "Go to cases", fr: "Aller aux dossiers", de: "Zu den Fällen", es: "Ir a casos",  ar: "روح للقضايا" } },
  },
];


const UI: Record<string, Record<"en" | "ar" | "fr" | "de" | "es", string>> = {
  guide: { en: "Guide", ar: "الدليل", fr: "Guide", de: "Guide", es: "Guía" },
  tourTitle: { en: "Getting-started tour", ar: "جولة تعريفية", fr: "Visite de prise en main", de: "Einführungstour", es: "Recorrido de introducción" },
  close: { en: "Close the tour", ar: "إغلاق الجولة", fr: "Fermer la visite", de: "Tour schließen", es: "Cerrar el recorrido" },
  back: { en: "Back", ar: "السابق", fr: "Retour", de: "Zurück", es: "Atrás" },
  skipTour: { en: "Skip the tour", ar: "تخطي", fr: "Passer la visite", de: "Tour überspringen", es: "Omitir el recorrido" },
  skip: { en: "Skip", ar: "تخطي", fr: "Passer", de: "Überspringen", es: "Omitir" },
  start: { en: "Start the tour", ar: "ابدأ الجولة", fr: "Commencer la visite", de: "Tour starten", es: "Empezar el recorrido" },
  next: { en: "Next", ar: "التالي", fr: "Suivant", de: "Weiter", es: "Siguiente" },
};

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
    <button className="btn btn-ghost btn-sm" onClick={onClick} data-guide="guide" title={UI.tourTitle![lang]}>
      <Compass size={15} /> <span className="hide-sm">{UI.guide![lang]}</span>
    </button>
  );
}

export function Guide({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { lang } = useI18n();
  const L = (x: Text) => x[lang] ?? x.en;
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
          <button className="btn btn-ghost btn-sm btn-icon" onClick={onClose} aria-label={UI.close![lang]}>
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
              {lang === "ar" ? <ArrowRight size={15} /> : <ArrowLeft size={15} />} {UI.back![lang]}
            </button>
          )}
          <div className="spacer" />
          {!last && (
            <button className="btn btn-ghost btn-sm" onClick={onClose}>
              {i === 0 ? UI.skipTour![lang] : UI.skip![lang]}
            </button>
          )}
          {last && step.cta ? (
            <Link className="btn btn-primary btn-sm" href={step.cta.href} onClick={onClose}>
              {L(step.cta.label)}
            </Link>
          ) : (
            <button className="btn btn-primary btn-sm" onClick={() => move(1)}>
              {i === 0 ? UI.start![lang] : UI.next![lang]}{" "}
              {lang === "ar" ? <ArrowLeft size={15} /> : <ArrowRight size={15} />}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
