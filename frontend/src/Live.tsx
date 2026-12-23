import { useState } from "react";
import { api, type Scan } from "./api";
import { plural, STATUS } from "./words";

const STAGES: [string, string][] = [
  ["resolving", "Find the repository"], ["downloading", "Download one commit"], ["safety", "Look for dangerous files"],
  ["checking", "Run the checks"], ["finishing", "Write the report"],
];

export function Live({ scan }: { scan: Scan }) {
  const [asked, setAsked] = useState(false);
  const at = STAGES.findIndex(([key]) => key === scan.progress?.stage);
  const cancel = () => {
    setAsked(true);
    api(`/api/scans/${scan.id}/cancel`, "POST").catch(() => setAsked(false));
  };
  return (
    <section>
      <h1>{scan.owner}/{scan.repo}</h1>
      <p className="lead" role="status">{at < 0 ? "Waiting for another scan to end" : STAGES[at]![1]}</p>
      <ol className="stages">
        {STAGES.map(([key, name], i) => (
          <li key={key} className={i < at ? "done" : i === at ? "now" : ""} aria-current={i === at ? "step" : undefined}>
            {name}
            {key === "checking" && i === at && (
              <ul>
                {scan.progress!.checks.map((c) => (
                  <li key={c.key}><span>{c.label}</span><span className="soft">{c.found ? plural(c.found, "problem") : STATUS[c.status]}</span></li>
                ))}
              </ul>
            )}
          </li>
        ))}
      </ol>
      <button className="quiet" onClick={cancel} disabled={asked}>{asked ? "Stopping" : "Cancel scan"}</button>
    </section>
  );
}
