"use client";

import { Logo } from "@/components/shell";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState, type FormEvent } from "react";
import { Fingerprint, GitBranch, KeyRound, Lock, LogIn, ShieldCheck, FileText } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { LangPicker } from "@/components/lang-picker";

function LoginForm() {
  const { t } = useI18n();
  const router = useRouter();
  const params = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; name?: string } | null>(null);

  useEffect(() => {
    fetch("/api/v1/auth/oidc/config", { credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => setSso(d))
      .catch(() => setSso(null));
  }, []);

  const ssoError = params.get("sso_error");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(needOtp ? { username: username.trim(), password, otp: otp.trim() } : { username: username.trim(), password }),
      });
      if (!r.ok) {
        const code = ((await r.json().catch(() => ({}))) as { error?: { code?: string } }).error?.code;
        if (code === "mfa_required") {
          setNeedOtp(true);
          return;
        }
        if (r.status === 429) setError(t("login.rate"));
        else if (r.status === 502) setError(t("error.unreachable"));
        else setError(needOtp ? t("login.otp.failed") : t("login.failed"));
        setOtp("");
        return;
      }
      setPassword("");
      setOtp("");
      const next = params.get("next");
      router.replace(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
      router.refresh();
    } catch {
      setError(t("error.unreachable"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="stack" noValidate>
      <div className="field">
        <label htmlFor="username">{t("login.username")}</label>
        <input id="username" className="input" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
      </div>
      <div className="field">
        <label htmlFor="password">{t("login.password")}</label>
        <input id="password" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </div>
      {needOtp && (
        <div className="field">
          <label htmlFor="otp">{t("login.otp")}</label>
          <input id="otp" className="input" inputMode="numeric" autoComplete="one-time-code" value={otp} onChange={(e) => setOtp(e.target.value)} autoFocus maxLength={32} />
          <span className="help">{t("login.otp.help")}</span>
        </div>
      )}
      {!error && ssoError && (
        <div className="form-error" role="alert">
          {t("login.sso.failed")} {params.get("sso_message") || ""}
        </div>
      )}
      {!error && params.get("changed") === "1" && (
        <div className="notice notice-ok" role="status">Password changed. All sessions were signed out; sign in with the new password.</div>
      )}
      {error && (
        <div className="form-error" role="alert">
          {error}
        </div>
      )}
      <button className="btn btn-primary" type="submit" disabled={busy || !username || !password || (needOtp && !otp.trim())} style={{ height: 38 }}>
        {busy ? <span className="spinner" /> : needOtp ? <KeyRound size={15} /> : <Lock size={15} />} {t("action.signin")}
      </button>
      {sso?.enabled && (
        <>
          <div className="faint small" style={{ textAlign: "center" }}>{t("login.or")}</div>
          <a className="btn" href="/api/auth/oidc/start" style={{ height: 38, justifyContent: "center" }}>
            <LogIn size={15} /> {t("login.sso")} {sso.name}
          </a>
        </>
      )}
    </form>
  );
}

export default function LoginPage() {
  const { t } = useI18n();
  const points = [
    [<Fingerprint key="a" size={17} />, t("login.pitch.1")],
    [<ShieldCheck key="b" size={17} />, t("login.pitch.2")],
    [<GitBranch key="c" size={17} />, t("login.pitch.3")],
    [<FileText key="d" size={17} />, t("login.pitch.4")],
  ] as const;
  return (
    <div className="login-wrap">
      <div className="login-art">
        <div className="brand" style={{ padding: 0 }}>
          <span className="brand-mark" style={{ width: 36, height: 36 }}>
            <Logo />
          </span>
          <span>
            <div className="brand-name" style={{ fontSize: 16 }}>Ravnir</div>
            <div className="brand-sub">{t("app.tagline")}</div>
          </span>
        </div>
        <div style={{ maxWidth: 520 }}>
          <h1 style={{ fontSize: 30, lineHeight: 1.2, marginBottom: 14 }}>{t("login.pitch.title")}</h1>
          <p className="muted" style={{ fontSize: 15, marginBottom: 28 }}>{t("login.pitch.body")}</p>
          <div className="stack-sm" style={{ gap: 14 }}>
            {points.map(([icon, text]) => (
              <div key={text} className="row" style={{ gap: 12, flexWrap: "nowrap" }}>
                <span className="kpi-icon">{icon}</span>
                <span>{text}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="faint small">Self-hosted · single-tenant · every action recorded in a hash-chained audit log</div>
      </div>
      <div className="login-panel">
        <div className="login-lang">
          <LangPicker />
        </div>
        <div className="login-card">
          <h2 style={{ fontSize: 20, marginBottom: 6 }}>{t("login.title")}</h2>
          <p className="muted" style={{ marginBottom: 22 }}>{t("login.sub")}</p>
          <Suspense>
            <LoginForm />
          </Suspense>
        </div>
      </div>
    </div>
  );
}
