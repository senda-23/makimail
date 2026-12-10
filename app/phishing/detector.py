"""Rule-based phishing detector.

Pure functions (no database, no Flask) so every rule can be unit-tested and explained.
Each rule counts once; the score is the sum of the weights, capped at 100.
"""
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

QUARANTINE_THRESHOLD = 70
WARNING_THRESHOLD = 40

# rule id -> (weight, explanation shown to the user)
RULES = {
    "link_mismatch": (40, "A link displays one address but leads to another"),
    "lookalike_domain": (40, "A link imitates the makiMail domain"),
    "ip_host": (35, "A link points to a raw IP address"),
    "punycode_host": (35, "A link uses look-alike international characters"),
    "userinfo_url": (35, "A link hides its real destination behind an '@'"),
    "shortener": (25, "A link goes through a URL shortener"),
    "insecure_http": (10, "A link is not encrypted (http)"),
    "credential_request": (30, "The message asks you to confirm or reset credentials"),
    "urgency": (20, "The message pressures you to act urgently"),
    "lure": (20, "The message promises money, a prize or a gift"),
    "risky_attachment": (45, "An attachment can execute code"),
    "sender_impersonation": (30, "The sender's name imitates IT or the administration"),
}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"}
RISKY_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".com", ".js", ".vbs", ".ps1", ".msi", ".jar", ".hta",
                    ".iso", ".lnk", ".html", ".htm", ".svg", ".docm", ".xlsm")

# Matched against lower-case text without accents (English + French)
KEYWORDS = {
    "credential_request": (
        r"(verify|confirm|update|validate|unlock) your (account|password|identity|credentials)",
        r"reset your password", r"(sign|log) ?in (to|now|here)",
        r"(verifiez|confirmez|validez|reinitialisez|actualisez) (votre|vos) (compte|mot de passe|identite|identifiants)",
    ),
    "urgency": (
        r"\burgent(ly|e)?\b", r"immediately", r"within (24|48) hours", r"(will be|has been) (suspended|locked|disabled|deleted)",
        r"last (warning|chance)", r"immediatement", r"sous (24|48) ?h", r"(sera|a ete) (suspendu|bloque|desactive|supprime)",
        r"dernier (avertissement|rappel)",
    ),
    "lure": (
        r"you (have )?won", r"(claim|collect) your (prize|reward|gift|refund)", r"gift ?card", r"lottery",
        r"vous avez gagne", r"carte cadeau", r"(recevez|reclamez) votre (prix|cadeau|remboursement)",
    ),
}

MARKDOWN_LINK_RE = re.compile(r"\[([^\]\n]{1,200})\]\((https?://[^\s)]{1,2000})\)", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"'\])]{1,2000}", re.I)
DOMAIN_IN_LABEL_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,24})(?![\w-])", re.I)
IMPERSONATION_RE = re.compile(r"\b(admin|administrator|support|helpdesk|it|security|securite|makimail|rh|hr)\b")


@dataclass(frozen=True)
class Verdict:
    score: int
    rules: tuple[str, ...]

    @property
    def reasons(self) -> list[str]:
        return [RULES[r][1] for r in self.rules]

    @property
    def level(self) -> str:
        if self.score >= QUARANTINE_THRESHOLD:
            return "high"
        return "medium" if self.score >= WARNING_THRESHOLD else "low"


def _normalize(text: str) -> str:
    """Lower-case, strip accents and invisible characters (cheap anti-evasion)."""
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c) and unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", text.lower())


def _skeleton(host: str) -> str:
    """Collapse common look-alike tricks: maki-mai1 -> makimail."""
    return host.replace("-", "").replace("rn", "m").replace("vv", "w").translate(str.maketrans("013|5", "olels"))


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host.isdigit()  # http://2130706433/


def _within(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _check_url(url: str, mail_domain: str) -> set[str]:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:  # malformed URL: never let it crash message delivery
        return set()
    hits = set()
    if parts.scheme.lower() == "http":
        hits.add("insecure_http")
    if "@" in parts.netloc:
        hits.add("userinfo_url")
    if _is_ip(host):
        hits.add("ip_host")
    if not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
        hits.add("punycode_host")
    if host in SHORTENERS:
        hits.add("shortener")
    brand = _skeleton(mail_domain.split(".")[0])
    if brand in _skeleton(host) and not _within(host, mail_domain):
        hits.add("lookalike_domain")
    return hits


def _label_mismatch(label: str, url: str) -> bool:
    shown = DOMAIN_IN_LABEL_RE.search(label)
    if not shown:
        return False
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    return not _within(host, shown.group(1).lower().removeprefix("www."))


def analyze(subject: str, body: str, *, sender_name: str = "", sender_is_admin: bool = False,
            attachments: tuple[str, ...] | list[str] = (), mail_domain: str = "makimail.local") -> Verdict:
    hits: set[str] = set()
    for label, url in MARKDOWN_LINK_RE.findall(body or ""):
        if _label_mismatch(label, url):
            hits.add("link_mismatch")
    for url in URL_RE.findall(f"{subject}\n{body}"):
        hits |= _check_url(url, mail_domain)
    text = _normalize(f"{subject} {body}")
    for rule, patterns in KEYWORDS.items():
        if any(re.search(p, text) for p in patterns):
            hits.add(rule)
    if any(name.lower().rstrip(" .").endswith(RISKY_EXTENSIONS) for name in attachments):
        hits.add("risky_attachment")
    if not sender_is_admin and IMPERSONATION_RE.search(_normalize(sender_name)):
        hits.add("sender_impersonation")
    rules = tuple(r for r in RULES if r in hits)  # stable order
    return Verdict(min(100, sum(RULES[r][0] for r in rules)), rules)
