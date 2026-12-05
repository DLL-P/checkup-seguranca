"""Exposição de dados no registro público do domínio (WHOIS/RDAP) e vencimento.

O WHOIS é o primeiro lugar onde golpistas (e investigadores) olham: nome,
e-mail e telefone de quem registrou o domínio viram matéria-prima para
phishing direcionado, e o e-mail de contato costuma ser a chave para recuperar
o domínio no registrador. Usamos RDAP (o sucessor padronizado do WHOIS, em
JSON) com o arquivo oficial da IANA para achar o servidor de cada TLD.

Os dados pessoais encontrados NUNCA são repetidos por inteiro no relatório:
mostramos só o tipo de dado exposto e um e-mail mascarado, para a ferramenta
não virar um atalho de consulta de dados de terceiros.
"""
import ipaddress
import threading
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from .base import CheckResult, Status

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_HEADERS = {"Accept": "application/rdap+json, application/json"}
TIMEOUT = 10

CONTACT_ROLES = {"registrant", "administrative", "technical", "billing"}
ROLE_LABEL = {
    "registrant": "Titular",
    "administrative": "Contato administrativo",
    "technical": "Contato técnico",
    "billing": "Contato de cobrança",
}

PRIVACY_KEYWORDS = (
    "redacted", "privacy", "private", "proxy", "withheld", "protected",
    "not disclosed", "whoisguard", "data protected", "gdpr", "masked",
    "statutory masking", "please query the rdds", "non-public",
)

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.com.br", "outlook.com",
    "outlook.com.br", "live.com", "msn.com", "yahoo.com", "yahoo.com.br", "ymail.com",
    "icloud.com", "me.com", "mac.com", "bol.com.br", "uol.com.br", "terra.com.br",
    "ig.com.br", "globo.com", "globomail.com", "r7.com", "zipmail.com.br",
    "proton.me", "protonmail.com", "pm.me", "gmx.com", "aol.com", "yandex.com",
    "mail.com", "tutanota.com", "tuta.io",
}

EXPIRY_CRITICAL_DAYS = 15
EXPIRY_WARNING_DAYS = 45

_bootstrap_lock = threading.Lock()
_bootstrap_cache: dict[str, str] | None = None


def _load_bootstrap() -> dict[str, str]:
    """Mapa TLD -> URL base do servidor RDAP, carregado uma vez por processo."""
    global _bootstrap_cache
    with _bootstrap_lock:
        if _bootstrap_cache is None:
            resp = requests.get(IANA_BOOTSTRAP_URL, timeout=TIMEOUT)
            resp.raise_for_status()
            mapping = {}
            for tlds, urls in resp.json().get("services", []):
                https_urls = [u for u in urls if u.startswith("https://")]
                if not https_urls:
                    continue
                base = https_urls[0] if https_urls[0].endswith("/") else https_urls[0] + "/"
                for tld in tlds:
                    mapping[tld.lower()] = base
            _bootstrap_cache = mapping
        return _bootstrap_cache


def _is_safe_public_https(url: str) -> bool:
    """Só segue links RDAP de registradores se forem https para um nome de host
    (nunca IP literal), evitando que uma resposta manipulada nos faça acessar
    endereços internos."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    try:
        ipaddress.ip_address(parsed.hostname)
        return False
    except ValueError:
        return True


def _fetch_domain(domain: str) -> tuple[str, dict] | None:
    """Busca o domínio no RDAP. Se o usuário digitou um subdomínio
    (www.empresa.com.br), vai removendo rótulos até achar o domínio registrado."""
    bootstrap = _load_bootstrap()
    tld = domain.rsplit(".", 1)[-1]
    base = bootstrap.get(tld)
    if not base:
        return None

    labels = domain.split(".")
    # Sem a Public Suffix List, evitamos descer até um sufixo público
    # (ex.: "com.br", "co.uk"): em TLDs de país, o domínio registrado tem pelo
    # menos 3 rótulos quando chegamos a ele removendo subdomínios.
    min_labels = 3 if len(tld) == 2 else 2
    first = True
    while len(labels) >= 2 and (first or len(labels) >= min_labels):
        first = False
        candidate = ".".join(labels)
        resp = requests.get(f"{base}domain/{candidate}", headers=RDAP_HEADERS, timeout=TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            # alguns servidores (ex.: Registro.br) respondem com o domínio pai
            # quando consultados por um subdomínio
            return str(data.get("ldhName") or candidate).lower().rstrip("."), data
        # 403/429: limite de consultas do servidor (o Registro.br usa 403)
        if resp.status_code in (403, 429) or resp.status_code >= 500:
            resp.raise_for_status()
        labels = labels[1:]
    return None


def _fetch_registrar_record(data: dict) -> dict | None:
    """Registros "thin" (.com, .net) não trazem contatos: eles ficam no RDAP do
    registrador, indicado num link rel=related."""
    for link in data.get("links", []):
        href = link.get("href", "")
        if link.get("rel") == "related" and "rdap" in (link.get("type", "") + href) and _is_safe_public_https(href):
            try:
                resp = requests.get(href, headers=RDAP_HEADERS, timeout=TIMEOUT, allow_redirects=False)
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                return None
    return None


def _vcard(entity: dict) -> dict:
    props: dict[str, list] = {}
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4:
                props.setdefault(str(prop[0]).lower(), []).append(prop[3])
    return props


def _collect_contacts(entities: list, out: list) -> None:
    for entity in entities or []:
        roles = {r.lower() for r in entity.get("roles", [])}
        if roles & CONTACT_ROLES:
            out.append(entity)
        _collect_contacts(entity.get("entities", []), out)


def _text(value) -> str:
    if isinstance(value, list):
        return " ".join(_text(v) for v in value)
    return str(value or "").strip()


def _looks_redacted(*values: str) -> bool:
    joined = " ".join(values).lower()
    return any(k in joined for k in PRIVACY_KEYWORDS)


def _mask_email(email: str) -> str:
    local, _, host = email.partition("@")
    return f"{local[:2]}***@{host}" if host else "***"


def _email_kind(email: str, registered_domain: str) -> str:
    host = email.rpartition("@")[2].lower()
    if host == registered_domain or host.endswith("." + registered_domain):
        return "own"
    if host in FREE_MAIL_DOMAINS:
        return "personal"
    return "other"


def _analyze_contacts(contacts: list, registered_domain: str) -> tuple[list[str], list[str], bool]:
    """Retorna (problemas, observações, havia_algum_contato_visível)."""
    problems: list[str] = []
    notes: list[str] = []
    seen: set[tuple] = set()
    any_visible = False

    for entity in contacts:
        props = _vcard(entity)
        name = _text(props.get("fn"))
        org = _text(props.get("org"))
        emails = [_text(e) for e in props.get("email", []) if _text(e)]
        tels = [_text(t) for t in props.get("tel", []) if _text(t)]
        # adr é uma lista de 7 componentes; o último é o país. Só conta como
        # exposto se houver algo além do país.
        addr_parts = [p for adr in props.get("adr", []) if isinstance(adr, list) for p in adr[:-1] if _text(p)]
        kind = _text(props.get("kind")).lower()

        if _looks_redacted(name, org, *emails):
            continue

        roles = sorted(r.lower() for r in entity.get("roles", []) if r.lower() in CONTACT_ROLES)
        label = " / ".join(ROLE_LABEL[r] for r in roles)
        key = (entity.get("handle") or name, tuple(emails), tuple(tels))
        if key in seen:
            continue
        seen.add(key)

        if name or emails or tels or addr_parts:
            any_visible = True

        for public_id in entity.get("publicIds", []) or []:
            if str(public_id.get("type", "")).lower() == "cpf":
                problems.append(f"{label}: domínio registrado no CPF de uma pessoa física, e o nome dela aparece publicamente")
        if kind == "individual" and name and "registrant" not in roles:
            # No .br o nome do contato é sempre público por regra do Registro.br;
            # sozinho não é motivo de alerta, só de observação.
            notes.append(f"{label}: nome de uma pessoa visível (no .br isso é sempre público)")
        for email in emails:
            email_kind = _email_kind(email, registered_domain)
            if email_kind == "personal":
                problems.append(f"{label}: e-mail pessoal visível ({_mask_email(email)})")
            elif email_kind == "other":
                notes.append(f"{label}: e-mail de outro domínio ({_mask_email(email)}) — confirme que pertence à empresa e não a um prestador")
        if tels:
            problems.append(f"{label}: telefone visível")
        if addr_parts:
            problems.append(f"{label}: endereço visível")

    # remove duplicados preservando a ordem (titular e contato podem ser a mesma pessoa)
    return list(dict.fromkeys(problems)), list(dict.fromkeys(notes)), any_visible


def _expiration(data: dict) -> datetime | None:
    for event in data.get("events", []):
        if str(event.get("eventAction", "")).lower() == "expiration":
            try:
                return datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                return None
    return None


def _exposure_result(problems: list[str], notes: list[str], any_visible: bool, checked_registrar: bool) -> CheckResult:
    title = "Dados pessoais no registro público do domínio (WHOIS)"
    if problems:
        return CheckResult(
            check_id="whois_exposure",
            title=title,
            status=Status.WARNING,
            message=(
                "Qualquer pessoa consegue ver, no registro público do seu domínio, dados pessoais de quem o registrou. "
                "Golpistas usam esses dados para montar golpes direcionados (se passar pelo dono, pelo registrador ou "
                "pela empresa de hospedagem), e o e-mail de contato costuma ser a chave para recuperar o domínio."
            ),
            recommendation=(
                "Use um e-mail da própria empresa (ex.: dominio@suaempresa.com.br) com verificação em duas etapas como contato do domínio, "
                "em vez de um e-mail pessoal. Se o domínio estiver no CPF de alguém, considere transferi-lo para o CNPJ da empresa — "
                "assim ele não fica preso a uma pessoa. Fora do .br, ative a proteção de privacidade do WHOIS no seu registrador."
            ),
            details=problems + notes,
        )
    if not checked_registrar:
        return CheckResult(
            check_id="whois_exposure",
            title=title,
            status=Status.UNKNOWN,
            message=(
                "O registro principal do seu domínio não mostra dados de contato, mas não conseguimos consultar "
                "os dados detalhados que ficam no seu registrador."
            ),
            recommendation="Confira no painel do seu registrador se a proteção de privacidade do WHOIS está ativa.",
            details=notes,
        )
    if any_visible:
        message = "Não encontramos dados pessoais expostos no registro público do seu domínio."
    else:
        message = "Os dados de contato do seu domínio estão protegidos (ocultos) no registro público."
    return CheckResult(
        check_id="whois_exposure",
        title=title,
        status=Status.OK,
        message=message,
        details=notes,
    )


def _expiry_result(expires: datetime | None) -> CheckResult | None:
    if not expires:
        return None
    days = (expires - datetime.now(timezone.utc)).days
    date_str = expires.strftime("%d/%m/%Y")
    title = "Vencimento do registro do domínio"
    if days < 0:
        return CheckResult(
            check_id="domain_expiry", title=title, status=Status.CRITICAL,
            message=f"O registro do seu domínio venceu em {date_str}.",
            recommendation="Renove imediatamente no seu registrador. Domínio vencido derruba site e e-mail e pode ser registrado por outra pessoa.",
        )
    if days <= EXPIRY_CRITICAL_DAYS:
        status = Status.CRITICAL
    elif days <= EXPIRY_WARNING_DAYS:
        status = Status.WARNING
    else:
        return CheckResult(
            check_id="domain_expiry", title=title, status=Status.OK,
            message=f"O registro do seu domínio está em dia (vence em {date_str}).",
        )
    return CheckResult(
        check_id="domain_expiry", title=title, status=status,
        message=f"O registro do seu domínio vence em {days} dia(s), em {date_str}.",
        recommendation="Renove agora e ative a renovação automática. Se o domínio vencer, site e e-mail param e golpistas podem registrá-lo.",
    )


def run(domain: str) -> list[CheckResult]:
    try:
        found = _fetch_domain(domain)
    except Exception:
        found = None
        failed = True
    else:
        failed = False

    if not found:
        return [CheckResult(
            check_id="whois_exposure",
            title="Dados pessoais no registro público do domínio (WHOIS)",
            status=Status.UNKNOWN,
            message=(
                "Não foi possível consultar o registro público do seu domínio agora. Tente novamente mais tarde."
                if failed else
                "Não encontramos este domínio no registro público. Confira se foi digitado certo (algumas extensões também não oferecem consulta padronizada)."
            ),
        )]

    registered_domain, data = found
    contacts: list = []
    _collect_contacts(data.get("entities", []), contacts)

    checked_registrar = True
    if not contacts:
        registrar_data = _fetch_registrar_record(data)
        if registrar_data:
            _collect_contacts(registrar_data.get("entities", []), contacts)
        else:
            checked_registrar = False

    problems, notes, any_visible = _analyze_contacts(contacts, registered_domain)
    results = [_exposure_result(problems, notes, any_visible, checked_registrar)]
    expiry = _expiry_result(_expiration(data))
    if expiry:
        results.append(expiry)
    return results
