"use client";

import Link from "next/link";
import { Async, Card, Empty, Notice } from "@/components/ui";
import { useApi } from "@/lib/api";

interface Verification {
  verdict: string;
  checked: number;
  problem_count: number;
  warning_count: number;
  problems: { item_id: string; title: string; check: string; message: string }[];
  warnings: { item_id: string; title: string; check: string; message: string }[];
  note: string;
}
interface Proposal {
  library_id?: string;
  playbook_id?: string;
  profile_id?: string;
  title: string;
  reason: string;
  attack?: string[];
  requires_approval?: boolean;
  approval_steps?: string[];
  platform?: string;
}
interface Advice {
  label: string;
  hunts: Proposal[];
  playbooks: Proposal[];
  collections: Proposal[];
  iocs: { count: number; truncated: boolean; skipped: { type: string; reason: string }[]; csv: string; enrichment: string };
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function VerifierCard({ requestId }: { requestId: string }) {
  const q = useApi<Verification>(`/engine/requests/${requestId}/verification`);
  return (
    <Async q={q}>
      {(v) => (
        <Card title="Verifier" hint="Checks that every finding cites evidence, a hash, a run, a tool and a known rule. It judges support, not correctness.">
          {v.verdict === "passed" ? (
            <p className="small">Passed: {v.checked} finding(s) checked, {v.warning_count} warning(s).</p>
          ) : (
            <Notice tone="danger" title={`Report blocked: ${v.problem_count} problem(s)`}>
              <ul style={{ margin: "4px 0 0", paddingInlineStart: 18 }}>
                {v.problems.map((p, i) => (
                  <li key={i} className="small"><b>{p.check}</b>: {p.message} <span className="faint">({p.title})</span></li>
                ))}
              </ul>
            </Notice>
          )}
          {v.warnings.length > 0 && (
            <ul style={{ margin: "8px 0 0", paddingInlineStart: 18 }} className="small muted">
              {v.warnings.map((w, i) => <li key={i}>{w.check}: {w.message}</li>)}
            </ul>
          )}
        </Card>
      )}
    </Async>
  );
}

export function AdviceView({ requestId }: { requestId: string }) {
  const q = useApi<Advice>(`/engine/requests/${requestId}/advice`);
  return (
    <Async q={q}>
      {(a) => (
        <div className="stack">
          <Notice tone="info" title="Proposals only">
            {a.label}. Nothing here was created or run. Each link opens the normal page, where you choose and, where required, get approval.
          </Notice>
          <Card title="Hunts to consider" flush>
            {a.hunts.length === 0 ? <p className="small muted" style={{ padding: 16 }}>None matched the recorded data.</p> : (
              <table className="table"><tbody>
                {a.hunts.map((h) => (
                  <tr key={h.library_id}><td><b>{h.title}</b><div className="small muted">{h.reason}{h.attack?.length ? ` · ${h.attack.join(", ")}` : ""}</div></td>
                    <td><Link href={"/hunts"} className="small">Open hunts</Link></td></tr>
                ))}
              </tbody></table>
            )}
          </Card>
          <Card title="Incident playbooks" flush>
            {a.playbooks.length === 0 ? <p className="small muted" style={{ padding: 16 }}>No findings pointed to a playbook category.</p> : (
              <table className="table"><tbody>
                {a.playbooks.map((p) => (
                  <tr key={p.playbook_id}><td><b>{p.title}</b><div className="small muted">{p.reason}{p.approval_steps?.length ? ` · approval needed for: ${p.approval_steps.join(", ")}` : ""}</div></td>
                    <td><Link href={"/incidents"} className="small">Open incidents</Link></td></tr>
                ))}
              </tbody></table>
            )}
          </Card>
          <Card title="Endpoint collection profiles" flush>
            {a.collections.length === 0 ? <p className="small muted" style={{ padding: 16 }}>No platform could be inferred.</p> : (
              <table className="table"><tbody>
                {a.collections.map((c) => (
                  <tr key={c.profile_id}><td><b>{c.title}</b><div className="small muted">{c.reason} · {c.platform}{c.requires_approval ? " · needs approval before anything is collected" : ""}</div></td>
                    <td><Link href="/endpoints" className="small">Open endpoints</Link></td></tr>
                ))}
              </tbody></table>
            )}
          </Card>
          <Card title="Indicators as an offline IOC list" hint={a.iocs.enrichment}>
            {a.iocs.count === 0 ? <Empty title="No importable indicators" /> : (
              <div className="row">
                <span className="small">{a.iocs.count} indicator(s){a.iocs.truncated ? " (truncated)" : ""}{a.iocs.skipped.length ? `, ${a.iocs.skipped.length} skipped` : ""}</span>
                <button className="btn btn-sm" onClick={() => download("indicators.csv", a.iocs.csv)}>Download CSV</button>
              </div>
            )}
          </Card>
        </div>
      )}
    </Async>
  );
}
