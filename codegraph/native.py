"""Native CodeGraph integration bridging high-order code intelligence capabilities.

Exposes CodeGraph's native features:
- 1-shot exploration (``explore``): verbatim source + dynamic call paths + blast radius.
- Shortest-path graph search (``find_path``): traces calls across interprocedural/dynamic hops.
- Multi-hop blast-radius analysis (``impact``): transitive dependencies.
- Framework routing manifest (``routing_manifest``): native framework route tables.
- Graph topological hygiene (``circular_and_dead_code``): cycles & orphaned components.
- Task-focused context assembly (``build_context``): relevant symbols, relationships & entry points.
- Type hierarchy (``type_hierarchy``): ancestors + descendants across extends/implements.
- Caller/callee edge tables (``callers_json`` / ``callees_json``) and cross-file
  dependency pairs (``file_dependency_pairs``): native edge metadata.
"""
from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess
from pathlib import Path

_logger = logging.getLogger(__name__)

_RUNNER_PATH = Path(__file__).resolve().parent / "native_runner.cjs"
_RUNNER_CODE_CACHE: str | None = None


def _get_runner_code() -> str:
    global _RUNNER_CODE_CACHE
    if _RUNNER_CODE_CACHE is None:
        _RUNNER_CODE_CACHE = _RUNNER_PATH.read_text(encoding="utf-8")
    return _RUNNER_CODE_CACHE


_CLEAN_ENV_KEYS = frozenset({
    "PATH", "NODE_PATH", "LANG", "LC_ALL", "LC_CTYPE",
})


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _CLEAN_ENV_KEYS}
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "CODEGRAPH_NO_DAEMON": "1",
        "CODEGRAPH_TELEMETRY": "0",
        "CODEGRAPH_NO_UPDATE_CHECK": "1",
        "DO_NOT_TRACK": "1",
    })
    return env


def _resolve_repo(repo: str | Path | None = None) -> str:
    if repo is not None and str(repo).strip():
        return str(Path(repo).resolve())
    target = os.environ.get("TARGET_REPO")
    if target and target.strip():
        return str(Path(target).resolve())
    cwd = Path.cwd().resolve()
    if (cwd / ".codegraph").is_dir():
        return str(cwd)
    if (cwd / "cerberus" / ".codegraph").is_dir():
        return str((cwd / "cerberus").resolve())
    return str(cwd)


def _run_node_runner(cmd: str, repo: str, *args: str, timeout: int = 30) -> dict:
    repo_path = _resolve_repo(repo)
    if not (Path(repo_path) / ".codegraph").is_dir():
        return {"error": "NOT_INITIALIZED"}

    from cerberus.sandbox.system_exec import sandbox_lane, system_execute

    if sandbox_lane() == "docker" and getattr(subprocess.run, "__module__", "") == "subprocess":
        runner_code = _get_runner_code()
        escaped_args = " ".join(shlex.quote(str(a)) for a in args)
        sh_cmd = f"node - {shlex.quote(cmd)} {shlex.quote(repo_path)} {escaped_args} << 'EOF'\n{runner_code}\nEOF"
        res = system_execute(repo_path, sh_cmd, timeout=timeout, env=_clean_env())
        if res.error:
            return {"error": res.error}
        if res.exit_code != 0:
            return {"error": res.stderr.strip() or f"EXIT_{res.exit_code}"}
        stdout = res.stdout.strip()
        for line in stdout.splitlines():
            line_str = line.strip()
            if line_str.startswith("{") and line_str.endswith("}"):
                try:
                    return json.loads(line_str)
                except Exception:
                    pass
        try:
            return json.loads(stdout)
        except Exception:
            return {"error": stdout}

    node = shutil.which("node")
    if not node:
        return {"error": "NODE_NOT_FOUND"}

    full_cmd = [node, str(_RUNNER_PATH), cmd, repo_path, *args]
    try:
        proc = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_clean_env(),
        )
        if proc.returncode != 0:
            return {"error": proc.stderr.strip() or f"EXIT_{proc.returncode}"}
        stdout = proc.stdout.strip()
        # Filter experimental warnings if present in stdout
        for line in stdout.splitlines():
            line_str = line.strip()
            if line_str.startswith("{") and line_str.endswith("}"):
                try:
                    return json.loads(line_str)
                except Exception:
                    pass
        return json.loads(stdout)
    except Exception as exc:
        _logger.warning("CodeGraph native runner failed (%s): %s", cmd, exc)
        return {"error": str(exc)}


def explore(query: str, repo: str | None = None, max_files: int = 5, timeout: int = 30) -> str:
    """1-shot exploration: relevant symbols' source + call paths + blast radius."""
    repo_path = _resolve_repo(repo)
    if not (Path(repo_path) / ".codegraph").is_dir():
        return f"(codegraph index unavailable for query: {query})"

    from cerberus.sandbox.system_exec import sandbox_lane, system_shell

    if sandbox_lane() == "docker" and getattr(subprocess.run, "__module__", "") == "subprocess":
        cmd = ["codegraph", "explore", "-p", repo_path, "--max-files", str(max_files), query]
        res = system_shell(cmd, repo=repo_path, timeout=timeout, env=_clean_env())
        if res.error:
            return f"(codegraph explore error: {res.error})"
        if res.exit_code != 0:
            return f"(codegraph explore failed: {res.stderr.strip() or res.stdout.strip()})"
        return res.stdout.strip()

    codegraph_bin = shutil.which("codegraph")
    if not codegraph_bin:
        return f"(codegraph index unavailable for query: {query})"

    cmd = [codegraph_bin, "explore", "-p", repo_path, "--max-files", str(max_files), query]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_clean_env(),
        )
        if proc.returncode != 0:
            return f"(codegraph explore failed: {proc.stderr.strip() or proc.stdout.strip()})"
        return proc.stdout.strip()
    except Exception as exc:
        return f"(codegraph explore error: {exc})"


def find_path(from_symbol: str, to_symbol: str, repo: str | None = None) -> list[dict] | dict | None:
    """Graph shortest-path search tracing calls across interprocedural and dynamic-dispatch hops."""
    res = _run_node_runner("findPath", _resolve_repo(repo), from_symbol, to_symbol)
    if "error" in res:
        return {"path": None, "error": res["error"]}
    return res.get("path")


def impact(symbol: str, depth: int = 3, repo: str | None = None, file: str | None = None) -> dict:
    """Multi-hop blast-radius analysis (calculates downstream transitive dependencies)."""
    args = [symbol, str(depth)]
    if file:
        args.append(str(file))
    res = _run_node_runner("impact", _resolve_repo(repo), *args)
    if "error" in res:
        return {"symbol": symbol, "roots": [], "results": [], "nodes": [], "edges": [], "error": res["error"]}
    results = res.get("results", [])
    roots = res.get("roots", [])
    nodes = res.get("nodes", [r["node"] for r in results if "node" in r])
    edges = res.get("edges", [])
    return {
        "symbol": symbol,
        "depth": depth,
        "affected_count": len(results) or len(nodes),
        "roots": roots,
        "results": results,
        "nodes": nodes,
        "edges": edges,
    }


def routing_manifest(repo: str | None = None) -> dict:
    """Native framework detection and route table compilation."""
    res = _run_node_runner("routingManifest", _resolve_repo(repo))
    if "error" in res:
        return {"frameworks": [], "manifest": None, "error": res["error"]}
    return {
        "frameworks": res.get("frameworks", []),
        "manifest": res.get("manifest"),
    }


def circular_and_dead_code(repo: str | None = None) -> dict:
    """Graph topological analysis to locate orphaned components or circular imports."""
    res = _run_node_runner("circularAndDead", _resolve_repo(repo))
    if "error" in res:
        return {"circular_dependencies": [], "dead_code": [], "error": res["error"]}
    return {
        "circular_dependencies": res.get("circular", []),
        "dead_code": res.get("dead", []),
    }


def build_context(task: str, repo: str | None = None, max_nodes: int = 20, timeout: int = 30) -> dict:
    """Task-focused context assembly that pulls relevant definitions, relationships, and entry points."""
    res = _run_node_runner("context", _resolve_repo(repo), task, str(max_nodes), timeout=timeout)
    if "error" in res:
        return {"error": res["error"], "query": task}
    return res


def callers_json(func_name: str, repo: str | None = None, file: str | None = None, limit: int = 100, timeout: int = 30) -> dict:
    """Retrieve callers as structured JSON.

    Definitions carry ``id, name, kind, filePath, startLine, signature``; call
    sites carry ``id, name, kind, filePath, line, edgeKind, confidence``. There
    is no ``column`` or target-ID field.
    """
    args = [func_name, str(limit)]
    if file:
        args.append(str(file))
    res = _run_node_runner("callers", _resolve_repo(repo), *args, timeout=timeout)
    if "error" in res:
        return {"error": res["error"], "symbol": func_name, "definitions": [], "callers": []}
    return res


def callees_json(func_name: str, repo: str | None = None, file: str | None = None, limit: int = 100, timeout: int = 30) -> dict:
    """Retrieve callees as structured JSON.

    Each row carries ``id, name, kind, filePath, startLine, label``; there is no
    ``confidence``, ``column``, or target-ID field.
    """
    args = [func_name, str(limit)]
    if file:
        args.append(str(file))
    res = _run_node_runner("callees", _resolve_repo(repo), *args, timeout=timeout)
    if "error" in res:
        return {"error": res["error"], "symbol": func_name, "callees": []}
    return res


def type_hierarchy(symbol: str, repo: str | None = None) -> dict:
    """Retrieve type hierarchy (ancestors + descendants, extends + implements) for a class/interface."""
    res = _run_node_runner("typeHierarchy", _resolve_repo(repo), symbol)
    if "error" in res:
        return {"symbol": symbol, "nodes": [], "edges": [], "error": res["error"]}
    return {
        "symbol": symbol,
        "nodes": res.get("nodes", []),
        "edges": res.get("edges", []),
    }


def file_dependency_pairs(repo: str | None = None, timeout: int = 30) -> list[dict]:
    """Retrieve native cross-file dependency pairs from the CodeGraph SDK."""
    res = _run_node_runner("fileDependencies", _resolve_repo(repo), timeout=timeout)
    if isinstance(res, dict) and "pairs" in res and isinstance(res["pairs"], list):
        return res["pairs"]
    return []


__all__ = [
    "build_context",
    "callees_json",
    "callers_json",
    "circular_and_dead_code",
    "explore",
    "file_dependency_pairs",
    "find_path",
    "impact",
    "routing_manifest",
    "type_hierarchy",
]
