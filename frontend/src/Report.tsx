import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { flushSync } from "react-dom";
import { api, type Area, type Finding, type Report as Data, type Scan, type Severity } from "./api";
import { CONTROL, level, plural, SEVERITIES, SEVERITY, SKIPPED, STATUS } from "./words";

/** True while the browser prints or makes a PDF. Paper has no buttons, so everything must be open and shown. */
function usePrinting() {
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    let opened: HTMLDetailsElement[] = [];
    const before = () => {
      flushSync(() => setPrinting(true));
      const closed = [...document.querySelectorAll<HTMLDetailsElement>("details:not([open])")];
      closed.forEach((d) => { d.open = true; });
      opened.push(...closed);
    };
    const after = () => {
      opened.forEach((d) => { d.open = false; });
      opened = [];
      setPrinting(false);
    };
    addEventListener("beforeprint", before);
    addEventListener("afterprint", after);
    return () => { removeEventListener("beforeprint", before); removeEventListener("afterprint", after); };
  }, []);
  return printing;
}

export function Report({ scan, onAgain, onDeleted }: { scan: Scan; onAgain: (address: string) => Promise<void>; onDeleted: () => void }) {
  const [problem, setProblem] = useState<string | null>(null);
  const [sure, setSure] = useState(false);
  const github = `https://github.com/${scan.owner}/${scan.repo}`;
  const report = scan.report;
  const printing = usePrinting();
  const attempt = (work: () => Promise<unknown>) => work().catch((e: Error) => setProblem(e.message));
  return (
    <>
      <div className="title">
        <div>
          <h1><a href={github} target="_blank" rel="noreferrer">{scan.owner}/{scan.repo}</a></h1>
          {report && (
            <p className="soft">
              {report.branch}, commit <a href={`${github}/commit/${report.commit}`} target="_blank" rel="noreferrer"><code>{report.commit.slice(0, 7)}</code></a>.{" "}
              {plural(report.files, "file")}, checked in {plural(report.seconds, "second")}{scan.finished && ` on ${new Date(scan.finished).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}`}.
            </p>
          )}
        </div>
        <div className="actions">
          <button className="main" onClick={() => void attempt(() => onAgain(github + (scan.asked_branch ? `/tree/${scan.asked_branch}` : "")))}>Scan again</button>
          {report && <button className="quiet" onClick={() => print()}>Export PDF</button>}
          <button className="quiet" onBlur={() => setSure(false)} onClick={() => sure ? void attempt(() => api(`/api/scans/${scan.id}`, "DELETE").then(onDeleted)) : setSure(true)}>
            {sure ? "Really delete?" : "Delete"}
          </button>
        </div>
      </div>
      {problem && <p role="alert" className="alert">{problem}</p>}
      {report ? <Body report={report} printing={printing} /> : (
        <p role="alert" className="alert">{scan.state === "cancelled" ? "This scan was cancelled, so there is no report." : scan.error}</p>
      )}
    </>
  );
}

function Body({ report, printing }: { report: Data; printing: boolean }) {
  const { score } = report;
  const threat = report.safety.status === "threat";
  return (
    <>
      <section className={`verdict ${threat ? "bad" : level(score.total)}`}>
        <div className="total" role="img" style={{ "--points": score.total ?? 0 } as CSSProperties} aria-label={score.total === null ? "No score" : `${score.total} of 100 points`}>
          <b>{score.total ?? "–"}</b><span>{score.total === null ? "no score" : "of 100"}</span>
        </div>
        <div>
          <p className="says">{report.verdict}</p>
          {score.reason && <p>{score.reason}</p>}
        </div>
      </section>

      {score.areas.length > 0 && (
        <section>
          <h2>Where the points come from</h2>
          <div className="areas">
            {[...score.areas].sort((a, b) => (a.points ?? 101) - (b.points ?? 101)).map((a) => <AreaRow key={a.key} area={a} />)}
          </div>
        </section>
      )}

      <Findings report={report} printing={printing} />

      <section>
        <h2>What was checked</h2>
        <div className="wide">
          <table>
            <thead><tr><th>Check</th><th>Result</th><th>Files read</th><th>Tool</th></tr></thead>
            <tbody>
              {report.checks.map((c) => (
                <tr key={c.key}>
                  <th scope="row">{c.label}</th>
                  <td>
                    <span className={`status ${c.status}`}>{STATUS[c.status]}</span>
                    {c.status !== "findings" && c.found > 0 && `, ${plural(c.found, "problem")}`}
                    {[c.status === "not_needed" ? null : c.reason, ...c.notes].filter(Boolean).map((n) => <p key={n} className="soft small">{n}</p>)}
                  </td>
                  <td className="number">{c.eligible ? `${c.analysed.toLocaleString()} of ${c.eligible.toLocaleString()}` : ""}</td>
                  <td>{c.tool === "Gitleaks" && c.version === "built in" ? "built in" : `${c.tool} ${c.version ?? ""}`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="two">
        <section>
          <h2>Safety check</h2>
          <ul className="rows">
            {report.safety.controls.map((c) => (
              <li key={c.key}>
                <span>{c.label}{c.gap && <small className="soft">{c.gap}</small>}</span>
                <span className={`status ${c.status}`}>{CONTROL[c.status]}</span>
              </li>
            ))}
          </ul>
          <p className="soft small">Known viruses are not looked for. Nothing found is not a proof that a repository is safe.</p>
        </section>
        <section>
          <h2>What is in the repository</h2>
          <ul className="rows">
            {report.languages.map(([name, lines]) => <li key={name}><span>{name}</span><span className="soft number">{plural(lines, "line")}</span></li>)}
            {report.skipped.map(([why, n]) => <li key={why}><span>Not read: {SKIPPED[why] ?? why}</span><span className="soft number">{plural(n, "file")}</span></li>)}
          </ul>
        </section>
      </div>
    </>
  );
}

function AreaRow({ area }: { area: Area }) {
  return (
    <details>
      <summary>
        <span>{area.name}</span>
        <span className="bar" aria-hidden><i className={level(area.points)} style={{ width: `${area.points ?? 0}%` }} /></span>
        <b className="number">{area.points ?? (area.needed ? "Not checked" : "Not needed")}</b>
      </summary>
      <ul>
        {area.items.map((i) => <li key={i.text} className={i.ok ? "yes" : "no"}>{i.text}</li>)}
        {area.partial && <li className="no">Some of it could not be checked</li>}
        <li className="soft">Counts {area.weight}% of the average</li>
      </ul>
    </details>
  );
}

interface Group { key: string; first: Finding; all: Finding[] }

/** Problems of the same kind are one row, because they usually have the same fix. */
function Findings({ report, printing }: { report: Data; printing: boolean }) {
  const [severity, setSeverity] = useState<Severity | null>(null);
  const [text, setText] = useState("");
  const groups = useMemo(() => {
    const found = new Map<string, Group>();
    const wanted = printing ? "" : text.trim().toLowerCase();
    for (const f of report.findings) {
      if (!printing && severity && f.severity !== severity) continue;
      if (wanted && ![f.title, f.message, f.path, f.rule].some((v) => v?.toLowerCase().includes(wanted))) continue;
      const key = `${f.rule} ${f.severity}`;
      const group = found.get(key);
      if (group) group.all.push(f);
      else found.set(key, { key, first: f, all: [f] });
    }
    return [...found.values()].sort((a, b) => SEVERITIES.indexOf(a.first.severity) - SEVERITIES.indexOf(b.first.severity) || b.all.length - a.all.length);
  }, [report, severity, text, printing]);

  if (!report.findings.length) return null;
  return (
    <section>
      <h2>What to fix, most serious first</h2>
      <div className="filters">
        <div role="group" aria-label="Show only">
          <button aria-pressed={!severity} onClick={() => setSeverity(null)}>All {report.total.toLocaleString()}</button>
          {SEVERITIES.filter((s) => report.counts[s]).map((s) => (
            <button key={s} aria-pressed={severity === s} onClick={() => setSeverity(severity === s ? null : s)}>
              <i className={`dot ${s}`} />{SEVERITY[s]} {report.counts[s]!.toLocaleString()}
            </button>
          ))}
        </div>
        <input type="search" aria-label="Search the problems" placeholder="Search file or problem" value={text} onChange={(e) => setText(e.target.value)} />
      </div>
      {report.findings.length < report.total && <p className="soft small">The report keeps the {report.findings.length.toLocaleString()} most serious of {report.total.toLocaleString()} problems.</p>}
      {!report.excerpts && <p className="soft small">No code is shown, because it is not known which lines hold a password or key.</p>}
      {groups.map((g) => <GroupRow key={g.key} group={g} printing={printing} />)}
      {!groups.length && <p className="soft">No problem matches.</p>}
    </section>
  );
}

function GroupRow({ group: { first, all }, printing }: { group: Group; printing: boolean }) {
  const [shown, setShown] = useState(10);
  const files = new Set(all.map((f) => f.path)).size;
  return (
    <details className="problem">
      <summary>
        <span className={`tag ${first.severity}`}>{SEVERITY[first.severity]}</span>
        <span className="name">{first.title}</span>
        <span className="soft small">{all.length === 1 ? first.path : `${all.length.toLocaleString()} in ${plural(files, "file")}`}</span>
      </summary>
      <div className="inside">
        <p><b>How to fix it:</b> {first.fix}{" "}
          {first.help && <a href={first.help} target="_blank" rel="noreferrer">Read more</a>}
        </p>
        <ul>
          {all.slice(0, printing ? all.length : shown).map((f, i) => (
            <li key={f.id + i}>
              {f.path && (f.github
                ? <a href={f.github} target="_blank" rel="noreferrer"><code>{f.path}{f.line && `:${f.line}`}</code></a>
                : <code>{f.path}{f.line && `:${f.line}`}</code>)}
              <p>{f.message}</p>
              {f.details.ids && <p className="soft small">{f.details.ids.join(", ")}</p>}
              {f.excerpt && (
                <pre tabIndex={0} aria-label={`Lines of ${f.path}`}>
                  {f.excerpt.map((l) => <div key={l.line} className={l.marked ? "marked" : ""}><i>{l.line}</i>{l.text || " "}</div>)}
                </pre>
              )}
            </li>
          ))}
        </ul>
        {all.length > shown && <button className="quiet" onClick={() => setShown(shown + 50)}>Show more, {(all.length - shown).toLocaleString()} left</button>}
      </div>
    </details>
  );
}
