import { useCallback, useEffect, useState } from "react";
import { active, api, ApiError, type Scan } from "./api";
import { Live } from "./Live";
import { Report } from "./Report";
import { Start } from "./Start";

const scanInAddress = () => Number(new URLSearchParams(location.search).get("scan")) || null;

/** The page has two addresses: / for the start and /?scan=3 for one scan. */
export function App() {
  const [id, setId] = useState(scanInAddress);
  const [scan, setScan] = useState<Scan | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const go = useCallback((next: number | null) => {
    history.pushState(null, "", next ? `/?scan=${next}` : "/");
    setId(next);
    scrollTo(0, 0);
  }, []);
  useEffect(() => {
    const back = () => setId(scanInAddress());
    addEventListener("popstate", back);
    return () => removeEventListener("popstate", back);
  }, []);

  // Ask every second while the scan is active
  useEffect(() => {
    setScan(null);
    setProblem(null);
    if (!id) return;
    let timer: number | undefined, left = false;
    const load = async () => {
      let again = true;
      try {
        const next = await api<Scan>(`/api/scans/${id}`);
        if (left) return;
        setScan(next);
        setProblem(null);
        again = active(next.state);
      } catch (error) {
        if (left) return;
        setProblem((error as Error).message);
        again = (error as ApiError).status === 0;
      }
      if (again) timer = window.setTimeout(load, 1000);
    };
    void load();
    return () => { left = true; clearTimeout(timer); };
  }, [id]);

  useEffect(() => {
    document.title = scan && id ? `${scan.owner}/${scan.repo} - RepoDoctor Core` : "RepoDoctor Core";
  }, [scan, id]);

  const start = async (address: string) => {
    const next = await api<Scan>("/api/scans", "POST", { address });
    go(next.id);
  };

  return (
    <>
      <header className="top">
        <a href="/" className="brand" onClick={(e) => { e.preventDefault(); go(null); }}>
          <img src="/icon.svg" alt="" width="28" height="28" />RepoDoctor Core
        </a>
        {id && <button className="quiet" onClick={() => go(null)}>New scan</button>}
      </header>
      <main>
        {!id ? <Start onStart={start} onOpen={go} /> : (
          <>
            {problem && <p role="alert" className="alert">{problem}</p>}
            {!scan ? !problem && <p className="soft">Loading the report</p>
              : active(scan.state) ? <Live scan={scan} />
              : <Report scan={scan} onAgain={start} onDeleted={() => go(null)} />}
          </>
        )}
      </main>
    </>
  );
}
