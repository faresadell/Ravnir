"use client";

import { useCase } from "@/components/case-context";
import { Card } from "@/components/ui";
import { classifications, scopeEvidence } from "@/lib/engine";
import type { EngineRequest } from "@/lib/types";

function save(name: string, document: unknown) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(document, null, 2)], { type: "application/json" }),
  );
  const link = window.document.createElement("a");
  link.download = name;
  link.href = url;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ForensicHandoff({ req }: { req: EngineRequest }) {
  const { caseId, evidence } = useCase();
  const types = classifications(req.result);
  const scope = new Set(scopeEvidence(req));
  const sources = (evidence.data || [])
    .filter(
      (ev) =>
        ev.case_id === caseId && scope.has(ev.id) && ev.state === "available",
    )
    .map((ev) => ({
      evidence_id: ev.id,
      filename: ev.original_filename,
      sha256: ev.sha256,
      size_bytes: ev.size_bytes,
      type: types[ev.id],
    }));
  const disks = sources.filter(
    (ev) => ev.type === "disk_image" || ev.type === "filesystem_image",
  );
  const captures = sources.filter((ev) => ev.type === "pcap");
  if (req.case_id !== caseId || (!disks.length && !captures.length))
    return null;
  const header = { case_id: caseId, request_id: req.id, format_version: 1 };
  return (
    <Card
      title="Forensic handoff"
      hint="Reference lists only. Verify each local working copy against its SHA-256 before opening it in an operator-installed tool."
    >
      <div className="stack-sm">
        {!!disks.length && (
          <button
            className="btn"
            onClick={() =>
              save("autopsy-sources.json", { ...header, sources: disks })
            }
          >
            Autopsy · Download disk source list ({disks.length})
          </button>
        )}
        {captures.map((ev) => {
          const frames = new Set<number>();
          for (const obs of req.result?.observations || []) {
            if (
              obs.source?.agent !== "network.tshark.agent" ||
              !obs.basis?.some(
                (b) =>
                  b.evidence_id === ev.evidence_id && b.sha256 === ev.sha256,
              )
            )
              continue;
            const n = obs.data?.first_frame;
            if (
              typeof n === "number" &&
              Number.isInteger(n) &&
              n > 0 &&
              n <= 200000
            )
              frames.add(n);
          }
          const filter = Array.from(frames)
            .sort((a, b) => a - b)
            .map((n) => "frame.number == " + n)
            .join(" || ");
          return (
            <div key={ev.evidence_id} className="stack-sm">
              <strong className="break">{ev.filename}</strong>
              {filter ? (
                <code className="break">{filter}</code>
              ) : (
                <p>No cited frames. A packet selection is unavailable.</p>
              )}
              <button
                className="btn"
                onClick={() =>
                  save("wireshark-reference.json", {
                    ...header,
                    source: ev,
                    display_filter: filter || null,
                  })
                }
              >
                Wireshark · Download capture reference
              </button>
            </div>
          );
        })}
      </div>
    </Card>
  );
}
