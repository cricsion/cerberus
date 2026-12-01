from __future__ import annotations

import json
import re
from collections.abc import Callable

from cerberus.config import get_config
from cerberus.sandbox.system_exec import system_shell

from ._compat import run_cli, tool


def _resolve_targets(target: str) -> list[str]:
    from cerberus.tools.code import _safe_path
    out: list[str] = []
    for t in re.split(r"[\s,]+", (target or "").strip()):
        if not t:
            continue
        out.append(str(_safe_path(t)))
    if not out:
        raise ValueError(f"no scannable targets in {target!r}")
    return out


def _paginate(s: str, max_chars: int | None, *, total: bool = False) -> str:
    lim = int(get_config()["sandbox"]["max_output_bytes"]) \
        if max_chars is None else int(max_chars or 0)
    if lim <= 0 or len(s) <= lim:
        return s
    suffix = f" (total {len(s)})" if total else ""
    return s[:lim] + f"\n… +{len(s) - lim} more chars{suffix}"


def _scan_json(build_cmd: Callable[[list[str]], list[str]], target: str,
               max_chars: int | None) -> str:
    try:
        resolved = _resolve_targets(target)
    except ValueError as e:
        return f"ERROR: {e}"
    return _paginate(json.dumps(_run(build_cmd(resolved))), max_chars)


def _run(cmd: list[str], timeout: int = 300, max_bytes: int | None = None) -> dict:
    """The scanner seam (module monkeypatch target): run one scanner argv.

    Same dict contract as ``run_cli`` on both lanes. The LOCAL lane is the old
    host path (``_compat.run_cli``), byte-identical. The DOCKER lane runs the
    identical argv INSIDE the per-repo run container via
    ``sandbox/system_exec``: the system SAST stage becomes a deterministic
    recall floor executed in-sandbox (target-derived compute off the host),
    and its JSON stdout stays parseable by construction — the demuxed exec
    captures stderr separately, no composition needed.
    """
    if str(config_lane()) != "docker":
        return run_cli(cmd, timeout=timeout, max_bytes=max_bytes)
    res = system_shell(cmd, timeout=timeout, max_bytes=max_bytes)
    if res.error == "timeout":
        return {"tool": cmd[0], "skipped": True, "reason": "timeout"}
    if res.error:
        return {"tool": cmd[0], "skipped": True, "reason": res.error}
    cap = int(get_config()["sandbox"]["max_output_bytes"]) \
        if max_bytes is None else int(max_bytes or 0)
    stdout = res.stdout
    truncated = bool(cap > 0 and len(stdout) > cap)
    if truncated:
        stdout = stdout[:cap]
    return {"tool": cmd[0], "returncode": res.exit_code,
            "stdout": stdout, "stderr": res.stderr[:20000],
            "truncated": truncated}


def config_lane() -> str:
    """The scanner execution lane (thin alias for the system sandbox lane)."""
    from cerberus.sandbox.system_exec import sandbox_lane

    return sandbox_lane()


@tool(parse_docstring=True)
def secrets_scan(target: str = ".", max_chars: int | None = None) -> str:
    """Run Gitleaks (if installed).

    Args:
        target: Path to scan.
        max_chars: Max output chars. 0 = unlimited.
    """
    return _scan_json(
        lambda resolved: ["gitleaks", "detect", "--source", resolved[0], "--no-git",
                          "-v", "--redact"],
        target, max_chars)


@tool(parse_docstring=True)
def sca_scan(target: str = ".", max_chars: int | None = None) -> str:
    """Run osv-scanner (if installed).

    Args:
        target: Path to scan.
        max_chars: Max output chars. 0 = unlimited.
    """
    return _scan_json(
        lambda resolved: ["osv-scanner", "--format", "json", resolved[0]],
        target, max_chars)


@tool(parse_docstring=True)
def iac_check(target: str = ".", max_chars: int | None = None) -> str:
    """Run Checkov IaC scan (if installed).

    Args:
        target: IaC target (dir/file) to scan.
        max_chars: Max output chars. 0 = unlimited.
    """
    return _scan_json(
        lambda resolved: ["checkov", "-d", resolved[0], "-o", "json", "--quiet"],
        target, max_chars)


_PREFILTER_SPECS: list[tuple[str, list[str], str]] = [
    ("hardcoded-secret", ["*"],
     r"(?i)(password|passwd|secret|api[_-]?key|aws_.{0,20}key|token)\s*[:=]\s*['\"][^'\"]+['\"]"),
    ("sqli-cursor", ["*.py"],
     r"(cursor\.execute|conn\.execute|\.execute\s*\(|executemany\s*\(|\.raw\s*\(|SELECT\s+.*FROM)"),
    ("shell-true", ["*.py"],
     r"(os\.system|os\.popen|subprocess\.(Popen|call|run|check_output)|shell\s*=\s*True|popen\s*\()"),
    ("eval-exec", ["*.py"],
     r"(\beval\s*\(|\bexec\s*\(|__import__\s*\(|\bcompile\s*\(|runpy|InteractiveConsole)"),
    ("jinja-render", ["*.py"],
     r"(render_template_string|render_template\s*\(|Markup\s*\(|jinja2|Template\s*\(.*render)"),
    ("pickle-loads", ["*.py"],
     r"(pickle\.(loads?|Unpickler)|cPickle|marshal\.(loads?|load)|shelve\.open|jsonpickle|dill\.(loads?|load)|torch\.load\s*\()"),
    ("yaml-load", ["*.py", "*.yml", "*.yaml"],
     r"(yaml\.(load|unsafe_load|full_load)\s*\(|yaml\.load\s*\(|Loader\s*=\s*yaml\.Loader)"),
    ("ssrf-requests", ["*.py"],
     r"(requests\.(get|post|put|delete|patch|request)\s*\(|urllib.*urlopen\s*\(|http\.client|urlopen\s*\(|httpx\.(get|post|request|Client)|aiohttp\.ClientSession|urllib3\.PoolManager)"),
    ("redos-regex", ["*.py"],
     r"(re\.(compile|search|match|finditer|sub|split)\s*\(|regex\.(compile|search|match)\s*\()"),
    ("xpath-xml", ["*.py"],
     r"(\.xpath\s*\(|\.evaluate\s*\(|selectNodes|xml\.etree|xml\.dom|xml\.sax|lxml\.etree|xmlrpc\.client)"),
    ("jwt-decode-verify-false", ["*.py"],
     r"(jwt\.decode\s*\(|verify\s*=\s*False|verify_signature\s*=\s*False|algorithms\s*=)"),
    ("md5-sha1", ["*.py"],
     r"(hashlib\.(md5|sha1)\s*\(|\bmd5\s*\(|\bsha1\s*\(|Crypto\.Cipher\.(DES|ARC4)|random\.random\s*\()"),
    ("path-open-join", ["*.py"],
     r"(\bopen\s*\(|os\.path\.join\s*\(|send_file\s*\(|send_from_directory\s*\(|\.\./)"),
    ("csrf-exempt", ["*.py"],
     r"(csrf_exempt|csrf\.disable|CSRF_TRUSTED|_csrf\b|@login_not_required|@allow_anonymous)"),
    ("cookie-flags", ["*.py"],
     r"(set_cookie\s*\(|response\.set_cookie)"),
    ("cors-wildcard", ["*.py"],
     r"(Access-Control-Allow-Origin.*\*|CORS.*\*)"),
    ("js-exec", ["*.js", "*.jsx", "*.ts", "*.tsx"],
     r"(\beval\s*\(|new\s+Function\s*\(|child_process|execSync|spawnSync|\.exec\s*\(|vm\.(runIn|compileFunction))"),
    ("js-xss", ["*.js", "*.jsx", "*.ts", "*.tsx"],
     r"(innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)"),
    ("js-ssrf", ["*.js", "*.jsx", "*.ts", "*.tsx"],
     r"(fetch\s*\(\s*req|axios\.(get|post)\s*\(\s*req|http\.(get|request)\s*\()"),
    ("java-exec", ["*.java"],
     r"(Runtime\.getRuntime\s*\(\s*\)\.exec|ProcessBuilder\s*\(|ScriptEngine.*\.eval\s*\()"),
    ("java-sqli", ["*.java"],
     r"(\.executeQuery\s*\(.*\+|\.execute\s*\(.*\+|createStatement\s*\(\))"),
    ("java-deser", ["*.java"],
     r"(readObject\s*\(|XMLDecoder|new\s+ObjectInputStream)"),
    ("java-crypto", ["*.java"],
     r"(MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-1)\"|Cipher\.getInstance\s*\(\s*\"DES)"),
    ("java-src", ["*.java"],
     r"(getParameter\s*\(|getHeader\s*\(|getCookies\s*\()"),
    ("go-exec", ["*.go"],
     r"(exec\.Command|syscall\.(Exec|ForkExec))"),
    ("go-template", ["*.go"],
     r"(text/template|template\.HTML)"),
    ("go-sqli", ["*.go"],
     r"(db\.(Query|Exec)\s*\(.*(fmt\.Sprintf|\+))"),
    ("rb-exec", ["*.rb"],
     r"(\beval\s*\(|\bexec\s*\(|\bsystem\s*\(|%x\{|`[^`]*#\{)"),
    ("rb-rails-sqli", ["*.rb"],
     r"(\.where\s*\(\s*[\"'].*#\{|\.find_by_sql\s*\()"),
    ("rb-deser", ["*.rb"],
     r"(YAML\.load\s*\(|Marshal\.(load|restore)|\.constantize)"),
    ("php-exec", ["*.php"],
     r"(\beval\s*\(|\bexec\s*\(|\bsystem\s*\(|passthru|shell_exec\s*\(|popen\s*\()"),
    ("php-sqli", ["*.php"],
     r"(mysql_query\s*\(|mysqli_query\s*\(.*\$_(GET|POST)|mysqli_query\s*\(.*\+)"),
    ("php-deser", ["*.php"],
     r"(unserialize\s*\(\s*\$|extract\s*\(\s*\$_(GET|POST|REQUEST))"),
    ("c-banned", ["*.c", "*.h", "*.cpp", "*.hpp", "*.cc"],
     r"(\bstrcpy\s*\(|\bstrcat\s*\(|\bsprintf\s*\(|\bgets\s*\()"),
    ("c-exec", ["*.c", "*.h", "*.cpp", "*.hpp", "*.cc"],
     r"(\bsystem\s*\(|\bpopen\s*\(|\bexeclp?\s*\()"),
    ("rs-unsafe", ["*.rs"],
     r"(\bunsafe\s*\{|\btransmute\s*\(|from_raw|Command::new\s*\()"),
    ("cs-exec", ["*.cs"],
     r"(Process\.Start\s*\(|SqlCommand\s*\(.*\+|BinaryFormatter|LosFormatter|SoapFormatter)"),
    ("tpl-xss", ["*.html", "*.htm", "*.j2", "*.jinja", "*.jinja2", "*.ejs", "*.erb", "*.twig", "*.vue"],
     r"(\{\{.*\|\s*safe\s*\}\}|\{%\s*autoescape\s+off\s*%\}|mark_safe|<%=\s*raw|v-html\s*=|\{\{\{\s*)"),
    ("tf-open", ["*.tf"],
     r"(cidr_blocks\s*=\s*\[.*0\.0\.0\.0|privileged\s*=\s*true|skip_final_snapshot\s*=\s*true)"),
    ("debug-exposure", ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.java", "*.go"],
     r"(DEBUG\s*=\s*True|app\.run\s*\(.*debug\s*=\s*True|traceback\.print_exc\s*\(|printStackTrace\s*\(|console\.error\s*\(.*err)"),
    ("log-inject", ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.java", "*.go", "*.rb", "*.php"],
     r"(logging\.(info|error|warning|exception)\s*\(.*(%|\+)|logger\.(info|error|warn)\s*\(.*(\+|%s)|console\.(log|error)\s*\(.*\+|log\.(info|error)\s*\(.*\+)"),
    ("open-redirect", ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.java", "*.php", "*.go", "*.rb"],
     r"(redirect\s*\(\s*req|HttpResponseRedirect\s*\(\s*req|res\.redirect\s*\(\s*req|header\s*\(\s*[\"']Location[\"']\s*,\s*\$)"),
    ("upload", ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.java", "*.php", "*.rb", "*.go"],
     r"(request\.FILES|multer\s*\(|move_uploaded_file\s*\(|DiskFileItemFactory|MultipartFile|req\.file\b|\.SaveAs\s*\()"),
    ("weak-random", ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.java", "*.go", "*.rb", "*.php", "*.c"],
     r"(random\.random\s*\(|Math\.random\s*\(|rand\s*\(\s*\)|new\s+Random\s*\(\s*\))"),
    ("plaintext-creds", ["*"],
     r"(?i)(session\s*\[.{0,30}password|localStorage\.setItem.{0,30}pass|password.{0,20}(plain|cleartext)|(plain|cleartext).{0,20}password)"),
    ("ldap-xpath", ["*.py", "*.java", "*.php", "*.js", "*.rb"],
     r"(ldap\.(search|search_s|search_st|search_ext)\s*\(|XPath|selectNodes|evaluate\s*\(.*[Xx]path)"),
    ("crlf", ["*.py", "*.java", "*.php", "*.js", "*.jsx", "*.ts", "*.go", "*.rb"],
     r"(setHeader\s*\(.*(req\.|params|input)|header\s*\(\s*[\"'][^\"']*[\"']\s*,\s*\$_(GET|POST)|Location.*\+)"),
    ("chmod-perms", ["*.py", "*.js", "*.php", "*.rb", "*.sh"],
     r"(chmod\s+777|os\.chmod\s*\(.*0o?777|umask\s*\(\s*0\s*\)|fs\.chmod.*0o777)"),
    ("range-dos", ["*.py", "*.js", "*.jsx", "*.ts", "*.go", "*.java", "*.c", "*.cpp"],
     r"(range\s*\(\s*int\s*\(\s*req|new\s+byte\s*\[.*req|malloc\s*\(.*req|len\s*\(.*req.*\)\s*\*\s*)"),
    ("toctou-hint", ["*.py", "*.c", "*.cpp", "*.go", "*.rb"],
     r"(os\.path\.exists\s*\(|access\s*\([^)]*W_OK)"),
    ("docker-add", ["Dockerfile*"],
     r"(^ADD\s+|\bprivileged\b|ENV\s+\w*(PASS|SECRET|KEY)\w*\s*=\s*\S+)"),
]
_COMPILED_PREFILTER: list[tuple[str, tuple[str, ...], re.Pattern[str]]] = [
    (name, tuple(includes), re.compile(rx))
    for name, includes, rx in _PREFILTER_SPECS
]


@tool(parse_docstring=True)
def regex_prefilter(target: str = ".") -> str:
    """Stack-aware regex prefilter (always available, no binary).

    Args:
        target: Directory or file to scan.
    """
    import fnmatch

    from cerberus.tools.code import _iter_repo_files, _safe_path

    try:
        base = _safe_path(target)
    except ValueError as e:
        return f"ERROR: {e}"
    if not base.exists():
        return "(no prefilter hits)"

    file_list = [(base, base.name)] if base.is_file() else list(_iter_repo_files(base))

    per_bucket: dict[tuple[int, int], list[str]] = {}
    overflow: dict[tuple[int, int], int] = {}
    skipped_large: dict[tuple[int, int], int] = {}
    bucket_limit = 500
    for f, rel_str in file_list:
        fname = f.name
        active: list[tuple[int, int, re.Pattern[str]]] = []
        for p_idx, (_name, includes, pat) in enumerate(_COMPILED_PREFILTER):
            for i_idx, inc in enumerate(includes):
                if inc == "*" or fnmatch.fnmatch(fname, inc) or fnmatch.fnmatch(rel_str, inc):
                    active.append(((p_idx, i_idx), pat))
        if not active:
            continue
        try:
            if f.stat().st_size > 10_000_000:
                for key, _pat in active:
                    skipped_large[key] = skipped_large.get(key, 0) + 1
                continue
            raw = f.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines()
        for lineno, line in enumerate(lines, start=1):
            for key, pat in active:
                if not pat.search(line):
                    continue
                bucket = per_bucket.setdefault(key, [])
                if len(bucket) >= bucket_limit:
                    overflow[key] = overflow.get(key, 0) + 1
                    continue
                truncated = len(line) > 1000
                entry = (
                    f"{rel_str}:{lineno}: {line[:1000]}"
                    + (" …[truncated]" if truncated else "")
                )
                bucket.append(entry)

    hits: list[str] = []
    for p_idx, (name, includes, _pat) in enumerate(_COMPILED_PREFILTER):
        for i_idx in range(len(includes)):
            key = (p_idx, i_idx)
            bucket = per_bucket.get(key) or []
            notes: list[str] = []
            if skipped_large.get(key):
                notes.append(f"[{skipped_large[key]} files >10MB skipped]")
            if overflow.get(key):
                notes.append(f"… [{bucket_limit}-hit bucket cap reached; "
                             f"{overflow[key]} further hits omitted]")
            if not bucket and not notes:
                continue
            full = "\n".join(bucket)
            body = full[:20000]
            if len(full) > 20000:
                body += f"\n… [{len(full) - 20000} chars omitted by 20000-char body cap]"
            for note in notes:
                body += ("\n" if body else "") + note
            hits.append(f"## {name}\n{body}")
    return "\n".join(hits) or "(no prefilter hits)"
