"""Dependências maliciosas ou vulneráveis num repositório público do GitHub.

Grupos como a LofyGang publicam pacotes maliciosos no npm/PyPI com nomes
parecidos com os de bibliotecas legítimas; um sistema que instala um desses
entrega senhas, tokens e cookies para o atacante. Este check lê os arquivos de
dependências da raiz de um repositório público e consulta a base aberta
OSV.dev (Google/OpenSSF, gratuita e sem chave), que reúne avisos do GitHub,
PyPI e a base de pacotes maliciosos da OpenSSF.

Só acessamos raw.githubusercontent.com com dono/repositório validados por
regex, então o campo do formulário não pode ser usado para fazer o servidor
acessar endereços arbitrários.
"""
import json
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor

import requests

from .base import CheckResult, Status

RAW_URL = "https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
TIMEOUT = 15
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_PACKAGES = 1000          # limite de consultas por chamada do querybatch
MAX_VULN_DETAILS = 60        # quantos avisos detalhamos (gravidade/malware)
MAX_DETAIL_LINES = 10

MANIFESTS = ["package-lock.json", "package.json", "requirements.txt", "pyproject.toml"]

GITHUB_REPO_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:/.*)?$"
)
SHORT_REPO_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?$")
EXACT_NPM_VERSION_RE = re.compile(r"^[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$")
APPROX_NPM_VERSION_RE = re.compile(r"^[~^]\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$")
REQUIREMENT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:==\s*([^\s,;]+))?")

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
SEVERITY_PT = {4: "crítica", 3: "alta", 2: "média", 1: "baixa", 0: "não informada"}

TITLE_MALICIOUS = "Pacotes maliciosos conhecidos no seu sistema"
TITLE_VULNERABLE = "Bibliotecas com falhas de segurança conhecidas"


def parse_repo(raw: str) -> tuple[str, str] | None:
    value = raw.strip().rstrip("/")
    match = GITHUB_REPO_RE.match(value) or SHORT_REPO_RE.match(value)
    if not match:
        return None
    owner, repo = match.group(1), match.group(2)
    if repo in (".", ".."):
        return None
    return owner, repo


def _fetch_raw(owner: str, repo: str, path: str) -> str | None:
    resp = requests.get(RAW_URL.format(owner=owner, repo=repo, path=path), timeout=TIMEOUT, stream=True)
    try:
        if resp.status_code != 200:
            return None
        chunks, size = [], 0
        for chunk in resp.iter_content(64 * 1024):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        resp.close()


# --- leitura dos arquivos de dependências -----------------------------------

def parse_package_lock(text: str) -> list[tuple[str, str, str | None]]:
    data = json.loads(text)
    found: list[tuple[str, str, str | None]] = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 e 3
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or path.rpartition("node_modules/")[2]
            version = info.get("version")
            if name and isinstance(version, str) and EXACT_NPM_VERSION_RE.match(version):
                found.append(("npm", name, version))
        return found

    def walk(deps: dict) -> None:  # lockfileVersion 1
        for name, info in (deps or {}).items():
            if not isinstance(info, dict):
                continue
            version = info.get("version")
            if isinstance(version, str) and EXACT_NPM_VERSION_RE.match(version):
                found.append(("npm", name, version))
            walk(info.get("dependencies"))

    walk(data.get("dependencies"))
    return found


def parse_package_json(text: str) -> list[tuple[str, str, str | None]]:
    """Sem lockfile só temos faixas (^1.2.3); usamos a versão mínima da faixa
    como aproximação. Sem versão utilizável, consultamos só pelo nome (e aí
    só contam avisos de pacote malicioso)."""
    data = json.loads(text)
    found: list[tuple[str, str, str | None]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            match = EXACT_NPM_VERSION_RE.match(spec) or APPROX_NPM_VERSION_RE.match(spec)
            found.append(("npm", name, match.group(1) if match else None))
    return found


def parse_requirements(text: str) -> list[tuple[str, str, str | None]]:
    found: list[tuple[str, str, str | None]] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line or line.startswith("git+"):
            continue
        line = line.split(";", 1)[0].strip()
        match = REQUIREMENT_RE.match(line)
        if not match:
            continue
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        version = match.group(2)
        if version and ("*" in version or version.startswith("=")):
            version = None  # curinga (==1.*) ou "===": não é versão exata utilizável
        found.append(("PyPI", name, version))
    return found


def parse_pyproject(text: str) -> list[tuple[str, str, str | None]]:
    """Dependências do padrão PEP 621 ([project] dependencies e
    optional-dependencies), no mesmo formato de linha do requirements.txt."""
    project = tomllib.loads(text).get("project") or {}
    lines = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        lines.extend(group or [])
    return parse_requirements("\n".join(str(line) for line in lines))


PARSERS = {
    "package-lock.json": parse_package_lock,
    "package.json": parse_package_json,
    "requirements.txt": parse_requirements,
    "pyproject.toml": parse_pyproject,
}


def collect_packages(files: dict[str, str]) -> tuple[list[tuple[str, str, str | None]], list[str]]:
    """Recebe {nome_do_arquivo: conteúdo} e devolve (pacotes, arquivos usados)."""
    packages: list[tuple[str, str, str | None]] = []
    used: list[str] = []
    for filename in MANIFESTS:
        if filename not in files:
            continue
        # o lockfile tem as versões exatas e já inclui o que está no package.json
        if filename == "package.json" and "package-lock.json" in used:
            continue
        try:
            parsed = PARSERS[filename](files[filename])
        except (ValueError, AttributeError, TypeError, tomllib.TOMLDecodeError):
            continue
        packages.extend(parsed)
        used.append(filename)
    unique = list(dict.fromkeys(packages))
    return unique[:MAX_PACKAGES], used


# --- consulta na OSV ---------------------------------------------------------

def query_osv(packages: list[tuple[str, str, str | None]]) -> list[list[str]]:
    queries = []
    for ecosystem, name, version in packages:
        query: dict = {"package": {"name": name, "ecosystem": ecosystem}}
        if version:
            query["version"] = version
        queries.append(query)
    resp = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=30)
    resp.raise_for_status()
    results = resp.json().get("results", [])
    return [[v["id"] for v in (r or {}).get("vulns", []) if "id" in v] for r in results]


def _vuln_info(vuln_id: str) -> dict:
    """Detalhes de um aviso: se é malware e qual a gravidade."""
    if vuln_id.startswith("MAL-"):
        return {"malicious": True, "severity": 4}
    try:
        resp = requests.get(OSV_VULN_URL.format(id=vuln_id), timeout=TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return {"malicious": False, "severity": 0}
    specific = data.get("database_specific") or {}
    cwes = specific.get("cwe_ids") or []
    # Frases específicas: "malicious" sozinho aparece em avisos comuns
    # ("malicious input can cause...") e geraria falso alarme crítico.
    summary = str(data.get("summary", "")).lower()
    malicious = (
        "CWE-506" in cwes
        or any(str(a).startswith("MAL-") for a in data.get("aliases") or [])
        or any(p in summary for p in ("malicious code", "malicious package", "contains malware", "embedded malicious"))
    )
    severity = SEVERITY_RANK.get(str(specific.get("severity", "")).upper(), 0)
    return {"malicious": malicious, "severity": severity}


def analyze(packages: list[tuple[str, str, str | None]], vuln_ids: list[list[str]]) -> tuple[list[str], list[tuple[int, str]]]:
    """Devolve (linhas de pacotes maliciosos, [(gravidade, linha)] de vulneráveis)."""
    all_ids = list(dict.fromkeys(i for ids in vuln_ids for i in ids))
    # MAL- não precisa de consulta; detalhamos primeiro os demais até o limite
    to_fetch = [i for i in all_ids if not i.startswith("MAL-")][:MAX_VULN_DETAILS]
    info: dict[str, dict] = {i: _vuln_info(i) for i in all_ids if i.startswith("MAL-")}
    with ThreadPoolExecutor(max_workers=8) as executor:
        for vuln_id, details in zip(to_fetch, executor.map(_vuln_info, to_fetch)):
            info[vuln_id] = details

    malicious_lines: list[str] = []
    vulnerable: list[tuple[int, str]] = []
    for (ecosystem, name, version), ids in zip(packages, vuln_ids):
        if not ids:
            continue
        label = f"{name}@{version}" if version else name
        bad = [i for i in ids if info.get(i, {}).get("malicious")]
        if bad:
            malicious_lines.append(f"{label} ({ecosystem}) — {', '.join(bad[:3])}")
            continue
        if not version:
            # consulta só pelo nome traz o histórico inteiro do pacote; sem
            # versão, só nos importa se o pacote é malicioso
            continue
        worst = max((info.get(i, {}).get("severity", 0) for i in ids), default=0)
        vulnerable.append((worst, f"{label} ({ecosystem}) — {len(ids)} falha(s), gravidade máxima {SEVERITY_PT[worst]}: {', '.join(ids[:3])}"))
    vulnerable.sort(key=lambda item: -item[0])
    return malicious_lines, vulnerable


def run(repo_url: str | None) -> list[CheckResult]:
    if not repo_url:
        return []

    parsed = parse_repo(repo_url)
    if not parsed:
        return [CheckResult(
            check_id="dependency_audit",
            title=TITLE_VULNERABLE,
            status=Status.UNKNOWN,
            message="O endereço do repositório não parece válido. Use o formato github.com/empresa/sistema.",
        )]
    owner, repo = parsed

    try:
        files = {}
        for path in MANIFESTS:
            content = _fetch_raw(owner, repo, path)
            if content is not None:
                files[path] = content
    except Exception:
        return [CheckResult(
            check_id="dependency_audit", title=TITLE_VULNERABLE, status=Status.UNKNOWN,
            message="Não foi possível acessar o repositório agora. Tente novamente mais tarde.",
        )]

    packages, used = collect_packages(files)
    if not packages:
        return [CheckResult(
            check_id="dependency_audit", title=TITLE_VULNERABLE, status=Status.UNKNOWN,
            message=(
                "Não encontramos arquivos de dependências suportados na raiz do repositório "
                "(package-lock.json, package.json, requirements.txt ou pyproject.toml). Repositórios privados não podem ser verificados."
            ),
        )]

    try:
        vuln_ids = query_osv(packages)
        malicious, vulnerable = analyze(packages, vuln_ids)
    except Exception:
        return [CheckResult(
            check_id="dependency_audit", title=TITLE_VULNERABLE, status=Status.UNKNOWN,
            message="Não foi possível consultar a base de falhas conhecidas (OSV) agora. Tente novamente mais tarde.",
        )]

    source = f"{owner}/{repo} ({', '.join(used)}, {len(packages)} pacote(s) verificados)"
    approx = "package.json" in used and "package-lock.json" not in used
    results: list[CheckResult] = []

    if malicious:
        results.append(CheckResult(
            check_id="dependency_malicious",
            title=TITLE_MALICIOUS,
            status=Status.CRITICAL,
            message=(
                f"Seu sistema usa {len(malicious)} pacote(s) registrado(s) como MALICIOSO(S) — código feito para roubar "
                "senhas, tokens ou dados de quem instala ou usa o sistema."
            ),
            recommendation=(
                "Remova esses pacotes imediatamente e considere comprometidos os computadores e servidores onde o sistema foi instalado: "
                "troque senhas e chaves usadas neles e revogue tokens. Peça ajuda a um profissional de segurança."
            ),
            details=malicious[:MAX_DETAIL_LINES] + [f"Fonte: {source}"],
        ))

    if vulnerable:
        serious = sum(1 for sev, _ in vulnerable if sev >= 3)
        results.append(CheckResult(
            check_id="dependency_audit",
            title=TITLE_VULNERABLE,
            status=Status.WARNING,
            message=(
                f"{len(vulnerable)} biblioteca(s) usada(s) pelo seu sistema têm falhas de segurança conhecidas"
                + (f", {serious} delas de gravidade alta ou crítica." if serious else ".")
                + (" As versões foram estimadas a partir do package.json (sem package-lock.json), então pode haver diferença." if approx else "")
            ),
            recommendation=(
                "Peça a quem desenvolve o sistema para atualizar essas bibliotecas para versões corrigidas "
                "(ex.: `npm audit fix` ou atualizar o requirements.txt) e manter essa revisão como rotina."
            ),
            details=[line for _, line in vulnerable[:MAX_DETAIL_LINES]] + [f"Fonte: {source}"],
        ))

    if not results:
        results.append(CheckResult(
            check_id="dependency_audit",
            title=TITLE_VULNERABLE,
            status=Status.OK,
            message="Não encontramos pacotes maliciosos nem bibliotecas com falhas conhecidas nas dependências do seu sistema.",
            details=[f"Fonte: {source}"],
        ))
    return results
