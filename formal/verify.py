"""Check the Rill Tamarin theory, Z3 induction obligations and TLC models offline."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent


def run(args, cwd):
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(result.stdout[-4000:])
    return result.stdout


def capture(pattern, output):
    match = re.search(pattern, output, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Missing evidence for {pattern}\n{output[-1800:]}")
    return match.group(1)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prove(theory, temp):
    output = run(["tamarin-prover", str(theory), "--prove", "--quit-on-warning",
                  "+RTS", "-N2", "-RTS"], temp)
    # Tamarin 退出成功也可能存在未完成的证明，必须逐条核对摘要。
    declared = re.findall(r"^lemma\s+(\w+)", theory.read_text(), re.MULTILINE)
    summary = output.partition("summary of summaries:")[2]
    checked = re.findall(r"^\s*(\w+) \((all-traces|exists-trace)\): verified\b",
                         summary, re.MULTILINE)
    if (not declared or sorted(declared) != sorted(name for name, _ in checked)
            or {kind for _, kind in checked} != {"all-traces", "exists-trace"}):
        raise RuntimeError(f"{theory.name}: incomplete proof\n{output[-1800:]}")
    print(f"{theory.name}: {len(checked)} verified", flush=True)
    return {
        "sha256": sha256(theory),
        "tamarin": capture(r"^Tamarin version (\S+)", output),
        "maude": capture(r"^Maude version (\S+)", output),
        "verified": dict(checked),
    }


def prove_replay(path, temp):
    # 每项先输出固定名称，再检查否命题。漏跑、unknown 和 sat 都不能生成成功报告。
    obligations = ("bit_update", "clear_loop", "integer_bounds", "initial",
                   "history_agreement", "reject_unchanged", "preserve_maximum",
                   "preserve_history")
    output = run(["z3", "-smt2", str(path)], temp)
    if output.splitlines() != [line for name in obligations for line in (name, "unsat")]:
        raise RuntimeError(f"{path.name}: incomplete induction proof\n{output[-1800:]}")
    print(f"{path.name}: {len(obligations)} obligations proved", flush=True)
    return {
        "sha256": sha256(path),
        "z3": capture(r"^Z3 version (\S+)", run(["z3", "--version"], temp)),
        "verified": list(obligations),
    }


def tlc_counts(output):
    # Progress 行带千分位，不能用首次出现的 "distinct states found" 统计。
    summary = output.partition("Model checking completed. No error has been found.")[2]
    rows = re.findall(r"^([\d,]+) states generated, ([\d,]+) distinct states found, "
                      r"0 states left on queue\.$", summary, re.MULTILINE)
    if len(rows) != 1:
        raise RuntimeError(f"Missing or ambiguous TLC summary\n{output[-1800:]}")
    return tuple(int(value.replace(",", "")) for value in rows[0])


def check(module, jar, temp):
    cfg = module.with_suffix(".cfg")
    # 隔离 TLC 的状态目录，失败时也不向工作树写入轨迹文件。
    shutil.copy(module, temp)
    shutil.copy(cfg, temp)
    post = capture(r"^POSTCONDITION\s+(\w+)", cfg.read_text())
    output = run(["java", "-XX:+UseParallelGC", "-Xmx512m", "-cp", str(jar),
                  "tlc2.TLC", "-workers", "1", "-fp", "0", "-seed", "1",
                  "-config", cfg.name, module.stem], temp)
    generated, distinct = tlc_counts(output)
    print(f"{module.name}: {distinct} distinct states, {post} passed", flush=True)
    return {
        "sha256": sha256(module),
        "config_sha256": sha256(cfg),
        "tlc": capture(r"^TLC2 Version (.+)$", output),
        "generated": generated,
        "distinct": distinct,
        "depth": int(capture(r"depth of the complete state graph search is (\d+)", output)),
        "postcondition": post,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-report", action="store_true",
                        help="refresh results.json only after all checks pass")
    args = parser.parse_args()
    jar = Path(os.environ.get("TLA2TOOLS_JAR", "tla2tools.jar")).expanduser().resolve()
    if not jar.is_file():
        parser.error("Set TLA2TOOLS_JAR to the path of tla2tools.jar")
    # 记录对照的源码版本，便于定位模型需重新核对的改动。哈希本身不证明等价。
    sources = ("crypto.go", "server.go", "session.go", "std_quic.go", "rail_reality.go",
               "std_quic_fast1rtt.go", "std_quic_mux.go")
    report = {
        "tla2tools_sha256": sha256(jar),
        "go_sha256": {name: sha256(ROOT.parent / "internal/rill" / name) for name in sources},
        "proofs": {}, "models": {},
    }
    with tempfile.TemporaryDirectory() as temp:
        report["proofs"]["rill"] = prove(ROOT / "tamarin" / "rill.spthy", temp)
    with tempfile.TemporaryDirectory() as temp:
        report["proofs"]["ReplayWindow"] = prove_replay(
            ROOT / "state-machine" / "ReplayWindow.smt2", temp)
    for name in ("MultiLane", "ReplayWindow", "Fast1RTT", "KeyPhase"):
        with tempfile.TemporaryDirectory() as temp:
            module = ROOT / "state-machine" / (name + ".tla")
            report["models"][name] = check(module, jar, temp)
    if args.write_report:
        (ROOT / "results.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
        sys.exit(str(error))
