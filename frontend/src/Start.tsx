import { useEffect, useState, type FormEvent } from "react";
import { active, api, type ScanRow } from "./api";
import { level } from "./words";

export function Start({ onStart, onOpen }: { onStart: (address: string) => Promise<void>; onOpen: (id: number) => void }) {
  const [address, setAddress] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [missing, setMissing] = useState<{ tool: string; effect: string }[]>([]);

  useEffect(() => {
    let timer: number | undefined, left = false;
    const load = async () => {
      const rows = await api<ScanRow[]>("/api/scans").catch(() => null);
      if (left) return;
      if (rows) setScans(rows);
      if (rows?.some((s) => active(s.state))) timer = window.setTimeout(load, 3000);
    };
    void load();
    api<{ missing: typeof missing }>("/api/status").then((s) => { if (!left) setMissing(s.missing); }, () => {});
    return () => { left = true; clearTimeout(timer); };
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setSending(true);
    setProblem(null);
    try {
      await onStart(address);
    } catch (error) {
      setProblem((error as Error).message);
      setSending(false);
    }
  }

  return (
    <div className="start">
      <h1>Check a GitHub repository</h1>
      <p className="lead">See what is wrong with a project, and what to fix first. Its code is read, but never run.</p>
      <form onSubmit={submit} noValidate>
        <label htmlFor="address">Repository address</label>
        <div className="ask">
          <input id="address" value={address} onChange={(e) => setAddress(e.target.value)} autoFocus autoComplete="off" spellCheck={false}
            placeholder="https://github.com/owner/project" aria-invalid={!!problem} aria-describedby={problem ? "problem" : undefined} />
          <button className="main" disabled={sending}>Scan repository</button>
        </div>
        {problem && <p id="problem" role="alert" className="alert">{problem}</p>}
      </form>
      <p className="soft small">Everything runs on this computer. GitHub receives the address, and osv.dev receives package names and versions.</p>
      {missing.length > 0 && (
        <section className="missing">
          <h2>Not installed</h2>
          <dl>{missing.map((m) => <div key={m.tool}><dt>{m.tool}</dt><dd>{m.effect}</dd></div>)}</dl>
        </section>
      )}
      {scans.length > 0 && (
        <section>
          <h2>Your scans</h2>
          <ul className="scans">
            {scans.map((s) => (
              <li key={s.id}>
                <a href={`/?scan=${s.id}`} onClick={(e) => { e.preventDefault(); onOpen(s.id); }}>
                  <span className={`points ${level(s.score)}`}>{s.score ?? "–"}</span>
                  <span className="name">{s.owner}/<b>{s.repo}</b></span>
                  <span className="soft small">
                    {s.state === "completed" ? new Date(s.finished!).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })
                      : { waiting: "Waiting", running: "Running", failed: "Failed", cancelled: "Cancelled" }[s.state]}
                  </span>
                </a>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
