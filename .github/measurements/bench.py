"""Compare isolated Vitest forks and threads in a disposable Linux CI checkout."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import statistics
import subprocess as sp
import sys
import tempfile
from time import monotonic

BASE = "008736310dd6467e78ff033c08c940b1373054a7"
TREE = "253b8e65ccca00dfb21b4f257034e11d60458420719d21b2dc9122a565285a3c"
IDS = "1e901681ba4a4ad02d09a954f775e0e3b7fd7a2410a9460873885905fae2f04c"
COUNTS = {"src/lib/" + name + ".test.ts": n for name, n in {
    "base": 16, "capabilities": 21, "chattarget": 6, "connection": 22,
    "deeplink": 71, "devicelabel": 11, "discovery": 8, "gitremote": 19,
    "goalGrouping": 9, "http": 6, "id": 9, "markdown": 4, "memory": 24,
    "photoAttachments": 8, "providers": 10, "push": 11, "pushactions": 18,
    "pushpayload": 5, "reachability": 13, "terminal": 3, "theme": 36,
    "vapid": 4, "voice": 3, "websocketSend": 6, "workspaceFiles": 7,
}.items()}
COUNTS["src/pages/skills/shared.test.ts"] = 21
FILES = list(COUNTS)
BLOCK = ["forks", "threads", "threads", "forks"]
ORDER = BLOCK * 5
N = len(ORDER)
SENTINELS = {
    "base": "reports no endpoint before one is configured",
    "markdown": "sanitizes scripts and inline event handlers",
    "discovery": "the registered web fallback returns no instances",
    "push": "registers after permission is granted",
    "pushactions": "routes a pressed action from the plugin event",
    "memory": "renders just now for timestamps under a minute old",
    "reachability": "reports a timeout for the rejection of a real AbortSignal.timeout",
    "deeplink": "uses localhost when no document is available",
    "connection": "invalidates authentication, clears the endpoint, and forgets the address",
    "http": "returns false when fetch rejects",
}
ORDERS = [("push", "pushactions"), ("connection", "http"), ("providers", "theme"),
          ("workspaceFiles", "deeplink"), ("memory", "reachability")]
FILE_LINE = re.compile(r"^\s*✓ (src/[\w/]+\.test\.ts) \((\d+) tests\)(?: \d+ms)?\s*$")
DURATION = r"(\d+(?:\.\d+)?)(ms|s)"
LIMIT = 1030


class Reject(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise Reject(reason)


def capture(cmd, app, env):
    p = sp.run(cmd, cwd=app, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE,
               stderr=sp.DEVNULL, timeout=8)
    check(p.returncode == 0, "preflight-command")
    return p.stdout


def manifest(app, env):
    def git(*args):
        return capture(["git", "--no-lazy-fetch", *args], app, env)
    check(git("rev-parse", "HEAD").strip() == BASE.encode(), "revision")
    tree = git("ls-tree", "-r", "-z", "HEAD")
    check(hashlib.sha256(tree).hexdigest() == TREE, "tree")
    blobs = {}
    for record in tree.decode().rstrip("\0").split("\0"):
        header, name = record.split("\t")
        mode, kind, oid = header.split()
        check(mode in ("100755", "100644") and kind == "blob", "blob-mode")
        blobs[name] = oid
    check(len(blobs) == 775, "blob-count")
    return blobs


def verify(app, blobs, full=False):
    for name, oid in blobs.items():
        if not full and not name.startswith(("web/", "plugins/", "package")):
            continue
        p = app / name
        check(not p.is_symlink() and p.is_file() and p.resolve().is_relative_to(app), "path")
        data = p.read_bytes()
        actual = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        check(actual == oid, "source-drift")
    for root in ("web", "plugins"):
        for directory, dirs, files in os.walk(app / root):
            dirs[:] = [d for d in dirs if d != "node_modules"]
            check(all(not (Path(directory) / d).is_symlink() for d in dirs), "extra-link")
            check(all((Path(directory) / f).relative_to(app).as_posix() in blobs
                      for f in files), "extra-source")
    check(not (app / ".npmrc").exists(), "extra-config")
    package = json.loads((app / "node_modules/vitest/package.json").read_bytes())
    check(package["version"] == "5.1.0", "vitest-version")


def identities(report, web):
    check(report["success"] is True and report["numTotalTests"] == report["numPassedTests"] == 371
          and report["numTotalTestSuites"] == report["numPassedTestSuites"]
          and not any(report[k] for k in ("numFailedTests", "numPendingTests", "numTodoTests",
                                         "numFailedTestSuites", "numPendingTestSuites")), "case-status")
    rows, counts, targeted = set(), {}, set()
    for result in report["testResults"]:
        file = Path(result["name"]).relative_to(web).as_posix()
        check(file not in counts and result["status"] == "passed" and not result["message"], "case-file")
        counts[file] = len(result["assertionResults"])
        for case in result["assertionResults"]:
            check(case["status"] == "passed" and not case["failureMessages"], "case-error")
            name = Path(file).name.removesuffix(".test.ts")
            if case["title"] == SENTINELS.get(name):
                targeted.add(name)
            parts = [*case["ancestorTitles"], case["title"]]
            check(case["fullName"] == " ".join(parts), "case-path")
            key = json.dumps([file, *parts], ensure_ascii=False, separators=(",", ":"))
            check(key not in rows, "duplicate-case")
            rows.add(key)
    check(counts == COUNTS and len(rows) == 371, "case-counts")
    check(targeted == set(SENTINELS), "targeted-cases")
    encoded = json.dumps(sorted(rows), ensure_ascii=False, separators=(",", ":")).encode()
    check(hashlib.sha256(encoded).hexdigest() == IDS, "case-identity")
    return IDS


def parse(lines):
    check(sum(bool(re.match(r"RUN\s+v5\.1\.0\s", s)) for s in lines) == 1, "banner")
    files = [match.groups() for s in lines if (match := FILE_LINE.fullmatch(s))]
    check(len(files) == 26 and {f: int(n) for f, n in files} == COUNTS, "file-counts")
    for title, count in (("Test Files", 26), ("Tests", 371)):
        matches = [s for s in lines if s.startswith(title + " ")]
        check(len(matches) == 1 and re.fullmatch(title + rf"\s+{count} passed \({count}\)", matches[0]), "totals")
    check(not any(re.search(r"(^Errors?\s|^Leaks\s|::error|retry x|repeat x|Unhandled |Coverage enabled|"
                            r"\d+ (skipped|failed|todo)|close timed out|still running|hanging process)", s,
                            re.IGNORECASE) for s in lines), "unexpected-status")
    times = [m for s in lines if (m := re.match(r"Duration\s+" + DURATION, s))]
    starts = [m for s in lines if (m := re.match(r"Isolate\s+(\d+) workers spawned · ~" + DURATION, s))]
    check(len(times) == 1 and len(starts) <= 1, "duration")
    check(not starts or int(starts[0][1]) == 26, "worker-count")
    def ms(m):
        value, unit = m.groups()[-2:]
        return round(float(value) * (1000 if unit == "s" else 1))
    return dict(order=[FILES.index(f) for f, _ in files], passes=371, vitest_ms=ms(times[0]),
                worker_startup_ms=ms(starts[0]) if starts else None)


def permutation(seed):
    a = list(range(26))
    for n in range(26, 0, -1):
        j = int((math.sin(seed) * 10000 % 1) * n)
        a[n-1], a[j] = a[j], a[n-1]
        seed += 1
    return a


def directions(order):
    positions = {FILES[j].split("/")[-1].split(".")[0]: i for i, j in enumerate(order)}
    return [positions[a] < positions[b] for a, b in ORDERS]


def reverse_seed(order):
    original = [None] * 26
    for i, j in zip(permutation(7), order):
        original[i] = j
    target = [not x for x in directions(order)]
    for seed in range(8, 10008):
        if directions([original[j] for j in permutation(seed)]) == target:
            return seed
    raise Reject("reverse-seed")


def sample(sid, proportional=False):
    rss = pss = 0
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            if os.getsid(int(p.name)) != sid:
                continue
            rss += int((p / "statm").read_bytes().split()[1])
            if proportional:
                # A page shared between forks contributes a fraction to each.
                for line in (p / "smaps_rollup").read_bytes().splitlines():
                    if line.startswith(b"Pss:"):
                        pss += int(line.split()[1])
                        break
        except (OSError, IndexError):
            pass
    return rss * os.sysconf("SC_PAGE_SIZE") // 1024, pss


def measure(cmd, app, env, deadline, row):
    import resource
    check(monotonic() + 1 < deadline, "budget")
    raw = bytearray()
    times = {}
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = monotonic()
    end = min(start + 100, deadline)
    peak = peak_pss = next_sample = next_pss = samples = 0
    with sp.Popen(cmd, cwd=app, env=env, start_new_session=True, stdin=sp.DEVNULL,
                  stdout=sp.PIPE, stderr=sp.STDOUT) as proc, selectors.DefaultSelector() as sel:
        try:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                now = monotonic()
                check(now < end, "timeout")
                if now >= next_sample:
                    rss, pss = sample(proc.pid, now >= next_pss)
                    peak = max(peak, rss)
                    if now >= next_pss:
                        next_pss = now + .3
                        if pss:
                            samples += 1
                            peak_pss = max(peak_pss, pss)
                    next_sample = now + .1
                if not sel.select(max(0, min(next_sample, end) - monotonic())):
                    continue
                part = os.read(proc.stdout.fileno(), 65536)
                if not part:
                    break
                raw.extend(part)
                check(len(raw) <= 1048576, "output-limit")
                if "first_file_ms" not in times:
                    for line in raw.decode(errors="replace").splitlines():
                        if re.match(r"RUN\s+v5\.1\.0\s", line.strip()):
                            times.setdefault("banner_ms", round((monotonic()-start)*1000))
                        if FILE_LINE.fullmatch(line):
                            times.setdefault("first_file_ms", round((monotonic()-start)*1000))
            row["exit"] = proc.wait(timeout=max(0, end-monotonic()))
            row["wall_ms"] = round((monotonic()-start)*1000)
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            row.update(times, peak_rss_kib=peak, peak_pss_kib=peak_pss, pss_samples=samples,
                       cpu_ms=round(1000*(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)))
            check(sample(proc.pid)[0] == 0, "orphan")
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    return [s.strip() for s in raw.decode().splitlines()]


def private_env(tmp):
    paths = [str(Path(shutil.which(cmd)).parent) for cmd in ("node", "npm")]
    return dict(PATH=os.pathsep.join(dict.fromkeys([*paths, "/usr/bin", "/bin"])),
                HOME=str(tmp), TMPDIR=str(tmp), LANG="C.UTF-8", CI="true", GITHUB_ACTIONS="true",
                NO_COLOR="1", TZ="UTC", npm_config_userconfig=os.devnull,
                npm_config_cache=str(tmp / "npm"), npm_config_offline="true",
                npm_config_audit="false", npm_config_fund="false", npm_config_update_notifier="false")


# This extra reporter is loaded only on the four serial correctness runs.
REPORTER = """
import { writeFileSync } from "node:fs"
export default class Workers {
  onInit(ctx) { this.ctx = ctx }
  onTestRunEnd(modules, errors) {
    const files = modules.map(m => ({
      file: m.relativeModuleId, id: m.diagnostic().workerId, pool: m.task.pool,
      vite: m.task.viteEnvironment, isolated: m.project.config.isolate,
      configured: m.project.config.pool, concurrency: m.project.config.maxWorkers,
      clean: [...m.children.allTests()].every(t => {
        const d = t.diagnostic()
        return t.result().state === "passed" && d && !d.retryCount && !d.repeatCount && !d.flaky
      })
    }))
    writeFileSync(process.env.WORKER_REPORT, JSON.stringify({
      files, errors: errors.length, spawned: this.ctx.state.workersSpawned
    }))
  }
}
"""


def workers(report, arm):
    files = report["files"]
    check(report["spawned"] == 26 and report["errors"] == 0 and len(files) == 26
          and {d["file"] for d in files} == set(FILES), "workers")
    check({d["id"] for d in files} == set(range(1, 27)), "worker-reuse")
    for d in files:
        dom = d["file"] in ("src/lib/base.test.ts", "src/lib/markdown.test.ts")
        check(d["vite"] == ("client" if dom else "ssr"), "environment")
        check(d["isolated"] is True and d["concurrency"] == 1
              and d["pool"] == d["configured"] == arm and d["clean"] is True, "pool")
    return dict(pool=arm, isolated_workers=26, client_files=2,
                node_files=24, targeted_cases=len(SENTINELS))


def trial(app, tmp, env, deadline, row):
    summary = tmp / "summary.md"
    env = dict(env, GITHUB_STEP_SUMMARY=str(summary), TMPDIR=str(tmp), HOME=str(tmp))
    check("NODE_COMPILE_CACHE" not in env and "NODE_OPTIONS" not in env, "environment")
    cmd = ["npm", "test", "-w", "web"]
    flags = ["--pool=threads"] if row["arm"] == "threads" else []
    report, guard = tmp / "cases.json", tmp / "workers.json"
    if row["seed"]:
        reporter = tmp / "workers.mjs"
        reporter.write_text(REPORTER, encoding="utf-8")
        env["WORKER_REPORT"] = str(guard)
        flags.extend(["--maxWorkers=1", "--sequence.shuffle.files",
                      "--sequence.seed=" + str(row["seed"]), "--reporter=default",
                      "--reporter=json", "--outputFile.json=" + str(report),
                      "--reporter=" + str(reporter)])
    if flags:
        cmd.extend(["--", *flags])
    # The default sequencer reorders files based on previous timings.
    histories = [p / "node_modules/.vite/vitest" for p in (app, app / "web")]
    check(all(not p.exists() and p.resolve().is_relative_to(app) for p in histories), "prior-history")
    lines = measure(cmd, app, env, deadline, row)
    created = [p for p in histories if p.is_dir()]
    if created:
        check(len(created) == 1 and not created[0].is_symlink() and created[0].resolve().is_relative_to(app),
              "history-location")
        shutil.move(str(created[0]), tmp / "history")
    if row["exit"] != 0:
        row["failed_files"] = sorted({FILES.index(m[1]) for line in lines
                                      if (m := re.match(r"[❯×] (src/[\w/]+\.test\.ts) ", line))
                                      and m[1] in FILES})
        raise Reject("command")
    row.update(parse(lines))
    if row["seed"]:
        check(f'Running tests with seed "{row["seed"]}"' in lines, "seed")
        row["ids"] = identities(json.loads(report.read_bytes()), app / "web")
        row["guard"] = workers(json.loads(guard.read_bytes()), row["arm"])
    else:
        expected = ["✅ **26 passes** · 26 total", "✅ **371 passes** · 371 total"]
        text = summary.read_text(encoding="utf-8")
        check(all(s in text for s in expected) and "**Other**" not in text
              and "Flaky Tests" not in text and "expected" not in text, "summary")
    results = list((tmp / "history").rglob("results.json"))
    check(len(results) == 1, "history-count")
    recorded = json.loads(results[0].read_bytes())["projects"][""]["files"]
    check(set(recorded) == set(COUNTS) and all(x["failed"] is False for x in recorded.values()),
          "history-files")


def validate_row(row, arm, seed):
    numeric = ["wall_ms", "cpu_ms", "peak_rss_kib", "banner_ms", "first_file_ms", "vitest_ms",
               "peak_pss_kib", "pss_samples"]
    required = {"index", "arm", "seed", "order", "passes", "exit", "worker_startup_ms",
                *numeric}
    if seed:
        required.update(("ids", "guard"))
    check(set(row) == required and row["arm"] == arm and row["seed"] == seed and row["exit"] == 0,
          "trial")
    check(row["passes"] == 371 and sorted(row["order"]) == list(range(26)), "coverage")
    check(all(type(row[k]) is int and row[k] > 0 for k in numeric)
          and row["banner_ms"] <= row["first_file_ms"] <= row["wall_ms"] <= 100100
          and row["vitest_ms"] <= row["wall_ms"] + 10, "measurements")
    startup = row["worker_startup_ms"]
    check(startup is None or (type(startup) is int and 0 < startup <= row["wall_ms"]), "startup")
    check(row["pss_samples"] >= 3 and row["peak_pss_kib"] <= row["peak_rss_kib"] * 1.1,
          "proportional-memory")
    if seed:
        check(row["ids"] == IDS, "case-pin")
        check(row["guard"] == dict(pool=arm, isolated_workers=26, client_files=2,
                                  node_files=24, targeted_cases=len(SENTINELS)), "parity")


def versions(node, npm):
    check(re.fullmatch(r"v22\.\d+\.\d+", node) and tuple(map(int, node[1:].split("."))) >= (22, 22, 2)
          and re.fullmatch(r"\d+\.\d+\.\d+", npm), "versions")


def validate(doc):
    check(set(doc) == {"revision", "tree", "test_ids", "node", "npm", "platform", "experiment",
                       "cpus", "trials", "status", "elapsed_ms"}, "schema")
    check(doc["status"] == "complete" and doc["revision"] == BASE and doc["tree"] == TREE
          and doc["test_ids"] == IDS and doc["platform"] == "linux"
          and doc["experiment"] == "isolated-threads" and type(doc["cpus"]) is int
          and doc["cpus"] > 0, "source")
    versions(doc["node"], doc["npm"])
    rows = doc["trials"]
    check(len(rows) == N + 4 and sum(r["wall_ms"] for r in rows) <= doc["elapsed_ms"] <= 1080000, "budget")
    for i, (row, arm) in enumerate(zip(rows, ORDER + BLOCK)):
        check(row["index"] == i + 1, "run-order")
        seed = 0 if i < N else (7 if i < N + 2 else reverse_seed(rows[N]["order"]))
        validate_row(row, arm, seed)
    for i in (N, N+1):
        check(directions(rows[i+2]["order"]) == [not x for x in directions(rows[i]["order"])],
              "file-order")
    return compare(rows)


def compare(rows):
    pairs = [sorted(rows[i:i+2], key=lambda r: r["arm"]) for i in range(0, N, 2)]
    metrics = {}
    for k in ("wall_ms", "cpu_ms", "peak_rss_kib", "peak_pss_kib", "banner_ms", "first_file_ms",
              "worker_startup_ms", "vitest_ms"):
        values = [(a[k], b[k]) for a, b in pairs]
        if any(None in pair for pair in values):
            continue
        left, right = zip(*values)
        pct = [round(100*(1-b/a), 2) for a, b in values]
        metrics[k] = dict(forks_median=statistics.median(left), threads_median=statistics.median(right),
                          forks_max=max(left), threads_max=max(right), wins=sum(b < a for a, b in values),
                          paired_median_pct=statistics.median(pct), reductions_pct=pct,
                          forks_first_pct=statistics.median(pct[::2]), threads_first_pct=statistics.median(pct[1::2]))
    return {"pairs": metrics, "timed_pairs": len(pairs), "parity_runs": len(rows)-N}


def run(app, out):
    start = monotonic()
    check(sys.platform == "linux" and Path("/proc").is_dir(), "platform")
    check(not out.exists() and not out.is_symlink() and not out.is_relative_to(app), "output")
    rows = []
    doc = dict(revision=BASE, tree=TREE, test_ids=IDS, platform="linux", trials=rows,
               experiment="isolated-threads",
               status="preflight", cpus=len(os.sched_getaffinity(0)))
    def save():
        doc["elapsed_ms"] = round((monotonic() - start)*1000)
        out.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    try:
        with tempfile.TemporaryDirectory(prefix="web-ci-") as folder:
            root = Path(folder)
            env = private_env(root)
            blobs = manifest(app, env)
            verify(app, blobs, full=True)
            node = capture(["node", "--version"], root, env).decode().strip()
            npm = capture(["npm", "--version"], root, env).decode().strip()
            versions(node, npm)
            doc.update(node=node, npm=npm, status="running")
            save()
            for index, arm in enumerate(ORDER + BLOCK):
                seed = 0 if index < N else (7 if index < N + 2 else reverse_seed(rows[N]["order"]))
                row = dict(index=index+1, arm=arm, seed=seed)
                rows.append(row)
                # Keep the temporary reporter inside Vite's workspace for the serial runs.
                with tempfile.TemporaryDirectory(prefix=".vitest-check-", dir=app if seed else root) as test:
                    trial(app, Path(test), env, start + LIMIT, row)
                validate_row(row, arm, seed)
                verify(app, blobs, full=index == N+3)
                save()
                print(index + 1, arm, row["wall_ms"], "ms", flush=True)
        doc["status"] = "complete"
        save()
        print(json.dumps(validate(doc)))
    except Exception as exc:
        doc["status"] = str(exc) if isinstance(exc, Reject) else type(exc).__name__
        save()
        raise Reject(doc["status"]) from None


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--validate":
            print(json.dumps(validate(json.loads(Path(sys.argv[2]).read_bytes()))))
        else:
            run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    except Exception as exc:
        sys.exit("Rejected " + (str(exc) if isinstance(exc, Reject) else type(exc).__name__))
