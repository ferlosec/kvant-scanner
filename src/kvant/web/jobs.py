"""Scans started from the web console.

One scan runs at a time, on its own thread, with the same pipeline, scope rules
and rate limits as a scan from the command line. The page polls `snapshot()`.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from kvant import strings as S

MAX_TARGETS = 64
MAX_LOG = 400


@dataclass
class Job:
    id: str
    targets: list[str]
    mode: str
    state: str = "running"  # running | done | failed
    started: float = field(default_factory=time.time)
    finished: float | None = None
    steps: dict[str, dict[str, Any]] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)
    scan_id: int | None = None
    score: float | None = None
    error: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_log(self, line: str) -> None:
        with self.lock:
            self.log.append(str(line).strip())
            del self.log[:-MAX_LOG]

    def progress(self, event: str, key: str = "", what: str = "", assets: Any = None, findings: Any = None, *_a, **_k) -> None:
        with self.lock:
            st = self.steps.setdefault(key, {"key": key, "what": what, "state": "running", "t0": time.time(),
                                             "assets": 0, "findings": 0, "verdict": "", "ms": None})
            if event == "done":
                st["state"] = "done"
                st["ms"] = int((time.time() - st["t0"]) * 1000)
                st["assets"] = len(assets or [])
                st["findings"] = len(findings or [])
                # checks run side by side, so the assets reported here may belong to a neighbour:
                # the row takes the verdict of the asset that carries its own name
                own = next((x for x in assets or [] if x.name == key), None)
                if own is not None:
                    from kvant.scoring import asset_verdict

                    mine = [f for f in findings or [] if f.asset_id == own.id]
                    st["assets"], st["findings"] = 1, len(mine)
                    st["verdict"] = asset_verdict([f for f in mine if f.status == "counted"])

    # the terminal progress display is a context manager; the pipeline may use either form
    def __call__(self, *a, **k) -> None:
        self.progress(*a, **k)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            steps = [{k: v for k, v in st.items() if k != "t0"} for st in self.steps.values()]
            return {"id": self.id, "state": self.state, "targets": self.targets, "mode": self.mode,
                    "elapsed": round((self.finished or time.time()) - self.started, 1),
                    "steps": steps[-200:], "done": sum(1 for s in steps if s["state"] == "done"), "total": len(steps),
                    "log": self.log[-60:], "scan_id": self.scan_id, "score": self.score, "error": self.error}


JOBS: dict[str, Job] = {}
_LOCK = threading.Lock()


def parse_targets(text: str) -> list[str]:
    """Targets as typed into the form: separated by spaces, commas or new lines."""
    out: list[str] = []
    for t in text.replace(",", " ").split():
        if 0 < len(t) <= 512 and t not in out and not t.startswith("-"):
            out.append(t)
    return out


def running() -> Job | None:
    return next((j for j in JOBS.values() if j.state == "running"), None)


def get(job_id: str) -> Job | None:
    return JOBS.get(job_id)


def start(targets: list[str], mode: str = "check", full: bool = False) -> Job:
    """Starts a scan. Raises ValueError when there is nothing to scan, too much, or one is running."""
    if not targets:
        raise ValueError(S.t("refused.no_target"))
    if len(targets) > MAX_TARGETS:
        raise ValueError(S.t("refused.too_many", n=MAX_TARGETS))
    with _LOCK:
        if running():
            raise ValueError(S.t("refused.busy"))
        job = Job(id=secrets.token_urlsafe(9), targets=targets, mode=mode)
        JOBS[job.id] = job
        for old in sorted(JOBS.values(), key=lambda j: j.started)[:-20]:
            JOBS.pop(old.id, None)
    threading.Thread(target=_run, args=(job, full), name=f"kvant-scan-{job.id}", daemon=True).start()
    return job


def _run(job: Job, full: bool) -> None:
    from kvant import history, pipeline

    try:
        opts = pipeline.Options(targets=list(job.targets), discover=True if job.mode == "map" else None, full=full,
                                log=job.add_log)
        opts.progress = job
        r = pipeline.Scan(opts).run()
        job.score = (r.summary.get("overall") or {}).get("score")
        job.scan_id = history.save(r, "")
        r.settings["scan_id"] = job.scan_id
        if not r.assets:
            job.add_log(S.t("summary.no_services"))
        job.state = "done"
    except Exception as e:  # noqa: BLE001 - the page shows what went wrong instead of a dead spinner
        job.error = f"{type(e).__name__}: {e}"
        job.state = "failed"
    finally:
        job.finished = time.time()
