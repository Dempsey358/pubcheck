"""Content detectors: secrets and personal information found in text."""
from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from .jp_data import COMMON_SURNAMES, HONORIFICS, NAME_LABELS, PREFECTURES

IGNORE_MARKER = "pubcheck:ignore"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    en: str
    ja: str
    pattern: Optional[re.Pattern] = None
    group: int = 0
    validator: Optional[Callable[[str, str], bool]] = None  # (value, line) -> keep?


# ---------------------------------------------------------------- validators

_PLACEHOLDER_RE = re.compile(
    r"""(?ix)
    ^(?:
        x{3,}|\*{3,}|\.{3,}|_+|-+|
        <[^>]*>?|\$\{?[A-Za-z_][\w.]*\}?|%\(?\w*\)?s?|\{\{.*|\{[^}]*\}|
        (?:your|my|some|the|example|sample|dummy|fake|test|changeme|change_me|
           placeholder|redacted|replace|secret|password|passwd|token|apikey|
           api_key|none|null|nil|true|false|undefined|empty|string|required|
           optional|todo|tbd)\b.*|
        .*(?:example|placeholder|dummy|xxxx|\*\*\*\*).*|
        (?:os\.)?(?:getenv|environ|process\.env|env\(|input\(|getpass).*|
        [A-Za-z_][\w.]*\(.*  # function calls
    )$
    """
)


def _not_placeholder(value: str, line: str) -> bool:
    v = value.strip().strip("'\"`,;)")
    if len(v) < 6:
        return False
    if _PLACEHOLDER_RE.match(v):
        return False
    if len(set(v)) <= 2:  # "aaaaaa", "111111"
        return False
    # Attribute/variable names such as `password = user_password` are not values.
    if re.fullmatch(r"[a-z_][a-z0-9_]*\.?[a-z0-9_]*", v) and "_" in v:
        return False
    return True


def _url_cred_ok(value: str, line: str) -> bool:
    return _not_placeholder(value, line) or (len(value) >= 4 and not _PLACEHOLDER_RE.match(value))


def _auth_header_ok(value: str, line: str) -> bool:
    if re.search(r"(?i)\bbasic\s+" + re.escape(value), line):
        try:
            decoded = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
        except ValueError:  # not base64, or not text
            return False
        user, sep, password = decoded.partition(":")
        secret = password or user  # some APIs send the key as the user name with an empty password
        return bool(sep) and len(secret) >= 4 and secret.lower() != "pass" and not _PLACEHOLDER_RE.match(secret)
    # Real tokens are long and contain digits; YOUR_ACCESS_TOKEN and the like do not.
    return len(value) >= 16 and any(c.isdigit() for c in value) and _not_placeholder(value, line)


_EMAIL_IGNORE_DOMAINS = re.compile(
    r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|org|net|jp|co\.jp)|example|test|invalid|localhost|"
    r"users\.noreply\.github\.com|noreply\.github\.com|sentry\.io)$"
)
_EMAIL_IGNORE_LOCAL = re.compile(r"(?i)^(?:git|noreply|no-reply|donotreply|do-not-reply)@")


def _email_ok(value: str, line: str) -> bool:
    if _EMAIL_IGNORE_DOMAINS.search(value) or _EMAIL_IGNORE_LOCAL.match(value):
        return False
    tld = value.rsplit(".", 1)[-1].lower()
    # file names like "logo@2x.png" are not addresses
    return tld not in {"png", "jpg", "jpeg", "gif", "svg", "webp", "js", "css", "map", "ts"}


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _card_ok(value: str, line: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    if not re.match(r"4|5[1-5]|2[2-7]|3[47]|35|6(?:011|5)|30[0-5]|36|38", digits):
        return False
    return _luhn(digits)


def _mynumber_ok(value: str, line: str) -> bool:
    d = re.sub(r"\D", "", value)
    if len(d) != 12 or len(set(d)) == 1:
        return False
    nums = [int(c) for c in d]
    s = 0
    for n in range(1, 12):
        p = nums[11 - n]
        q = n + 1 if n <= 6 else n - 5
        s += p * q
    r = s % 11
    check = 0 if r <= 1 else 11 - r
    return check == nums[11]


def _phone_ok(value: str, line: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if value.startswith("+81"):
        return 11 <= len(digits) <= 12
    if not digits.startswith("0") or len(set(digits[1:])) == 1:
        return False
    return len(digits) in (10, 11)


# Account names that say nothing about a real person.
_GENERIC_HOME_NAMES = {
    "public", "default", "defaultuser0", "default user", "all users", "user", "users", "username",
    "user_name", "yourname", "your_name", "your-name", "name", "me", "you", "admin", "administrator",
    "guest", "runner", "runneradmin", "ubuntu", "root", "vagrant", "ec2-user", "node", "app", "docker",
    "travis", "circleci", "jenkins", "builder", "build", "ci", "shared", "home", "someone", "foo", "bar",
}


def _home_name_ok(value: str, line: str) -> bool:
    v = value.strip().rstrip(".,;)]}")
    if not v or v.lower() in _GENERIC_HOME_NAMES or v.isdigit():
        return False
    if v[0] in "$%<{[~*." or v.startswith("..."):
        return False
    return not _PLACEHOLDER_RE.match(v)


# ------------------------------------------------------------------ rules

_PREF = "|".join(PREFECTURES)
_SURNAME = "|".join(sorted(COMMON_SURNAMES, key=len, reverse=True))
_HONOR = "|".join(HONORIFICS)
_LABEL = "|".join(sorted(NAME_LABELS, key=len, reverse=True))
_KANJI = r"[\u4E00-\u9FFF\u3005]"
_NUM = r"[0-9一二三四五六七八九十〇]"
_DASH = r"[-‐－−ー―]"

_SECRET_WORDS = (
    r"password|passwd|passphrase|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|access[_-]?token|auth[_-]?token|"
    r"refresh[_-]?token|bearer|token"
)

RULES: list[Rule] = [
    # ---- secrets ----
    Rule("private-key", "secret", "high", "Private key block", "秘密鍵",
         re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    Rule("aws-access-key-id", "secret", "high", "AWS access key ID", "AWS アクセスキーID",
         re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})(?![A-Z0-9])"), 1),
    Rule("aws-secret-access-key", "secret", "high", "AWS secret access key", "AWS シークレットアクセスキー",
         re.compile(r"(?i)aws.{0,24}?(?:secret|sk)[\w\-]{0,20}[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), 1),
    Rule("github-token", "secret", "high", "GitHub token", "GitHub トークン",
         re.compile(r"(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})")),
    Rule("gitlab-token", "secret", "high", "GitLab token", "GitLab トークン",
         re.compile(r"(?<![A-Za-z0-9_])(gl(?:pat|dt|ptt|rt|cbt|oas)-[A-Za-z0-9_\-]{20,})")),
    Rule("slack-token", "secret", "high", "Slack token", "Slack トークン",
         re.compile(r"(?<![A-Za-z0-9])(xox[abposr]-[A-Za-z0-9-]{10,})")),
    Rule("slack-webhook", "secret", "high", "Slack incoming webhook URL", "Slack Webhook URL",
         re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{20,}")),
    Rule("discord-webhook", "secret", "high", "Discord webhook URL", "Discord Webhook URL",
         re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}")),
    Rule("stripe-key", "secret", "high", "Stripe secret/restricted key", "Stripe シークレットキー",
         re.compile(r"(?<![A-Za-z0-9])([sr]k_(?:live|test)_[A-Za-z0-9]{16,})")),
    Rule("google-api-key", "secret", "high", "Google API key", "Google API キー",
         re.compile(r"(?<![A-Za-z0-9_\-])(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_\-])")),
    Rule("google-oauth-secret", "secret", "high", "Google OAuth client secret", "Google OAuth クライアントシークレット",
         re.compile(r"(?<![A-Za-z0-9])(GOCSPX-[A-Za-z0-9_\-]{28})")),
    Rule("openai-key", "secret", "high", "OpenAI API key", "OpenAI API キー",
         re.compile(r"(?<![A-Za-z0-9])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})")),
    Rule("anthropic-key", "secret", "high", "Anthropic API key", "Anthropic API キー",
         re.compile(r"(?<![A-Za-z0-9])(sk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_\-]{80,})")),
    Rule("huggingface-token", "secret", "high", "Hugging Face token", "Hugging Face トークン",
         re.compile(r"(?<![A-Za-z0-9])(hf_[A-Za-z0-9]{34,40})(?![A-Za-z0-9])")),
    Rule("telegram-bot-token", "secret", "high", "Telegram bot token", "Telegram Bot トークン",
         re.compile(r"(?<![0-9])([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])")),
    Rule("line-channel-token", "secret", "high", "LINE channel access token (labelled)", "LINE チャネルアクセストークン",
         re.compile(r"(?i)(?:line|channel)[\w\-]{0,30}(?:token|secret)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=]{40,})"), 1),
    Rule("sendgrid-key", "secret", "high", "SendGrid API key", "SendGrid API キー",
         re.compile(r"(?<![A-Za-z0-9])(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})")),
    Rule("npm-token", "secret", "high", "npm access token", "npm トークン",
         re.compile(r"(?<![A-Za-z0-9])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])")),
    Rule("pypi-token", "secret", "high", "PyPI API token", "PyPI トークン",
         re.compile(r"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})")),
    Rule("azure-storage-key", "secret", "high", "Azure storage / Service Bus account key in a connection string",
         "Azure ストレージ / Service Bus の接続文字列のアカウントキー",
         re.compile(r"(?i)(?:AccountKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/]{40,86}={0,2})(?![A-Za-z0-9+/=])"), 1,
         _not_placeholder),
    Rule("jwt", "secret", "medium", "JSON Web Token", "JWT（認証トークン）",
         re.compile(r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")),
    Rule("http-auth-header", "secret", "high", "Credentials in an HTTP Authorization header",
         "HTTP の Authorization ヘッダーに含まれる認証情報",
         re.compile(r"(?i)\bAuthorization[\"']?\s*[:=,]\s*(?:[\"']value[\"']\s*:\s*)?[\"']?"
                    r"(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/\-]{8,2000}={0,2})"), 1, _auth_header_ok),
    Rule("url-credentials", "secret", "high", "Password embedded in URL", "URL に埋め込まれたパスワード",
         re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"<>]{1,64}:([^\s@/'\"<>]{3,128})@[\w.\-]+"), 1,
         _url_cred_ok),
    Rule("password-assignment", "secret", "high", "Hard-coded password / secret value", "パスワード・秘密値の直書き",
         re.compile(r"(?i)(?<![A-Za-z0-9])(?:[\w\-]*(?:" + _SECRET_WORDS + r"))[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?([^\s\"'`,;]{6,200})"),
         1, _not_placeholder),
    Rule("password-jp", "secret", "high", "Password written in Japanese text", "日本語で書かれたパスワード",
         re.compile(r"(?:パスワード|パスワ－ド|暗証番号|PW|ＰＷ|pass)\s*(?:は|[:：=＝])\s*[「『\"']?([!-~]{4,64})"),
         1, lambda v, l: len(v) >= 4 and not _PLACEHOLDER_RE.match(v.strip("」』\"'"))),

    # ---- personal information ----
    Rule("email-address", "pii", "medium", "Email address", "メールアドレス",
         re.compile(r"(?<![\w.%+\-])([A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24})(?![\w\-])"), 1, _email_ok),
    Rule("jp-phone", "pii", "medium", "Japanese phone number", "電話番号",
         re.compile(
             r"(?<![\d\-])("
             r"\+81[\s\-]?\(?0?\)?\d{1,4}[\s\-]?\d{1,4}[\s\-]?\d{4}"
             r"|0[789]0" + _DASH + r"?\d{4}" + _DASH + r"?\d{4}"
             r"|0\d{1,4}(?:" + _DASH + r"|\)|[(（)）])\d{1,4}(?:" + _DASH + r"|\)|）)\d{3,4}"
             r")(?![\d\-])"), 1, _phone_ok),
    Rule("jp-postal-code", "pii", "medium", "Japanese postal code", "郵便番号",
         re.compile(r"(?:〒|郵便番号\s*[:：]?|\bZIP\s*[:：]?)\s*(\d{3}" + _DASH + r"?\d{4})(?!\d)"), 1),
    Rule("jp-address", "pii", "medium", "Japanese street address", "住所",
         re.compile(
             r"((?:" + _PREF + r")\s?[^\s、。,，「」()（）]{1,20}?[市区町村郡][^\s、。,，「」()（）]{0,30}?"
             + _NUM + r"+\s?(?:丁目|番地|番|号|" + _DASH + r"\s?\d))")),
    Rule("jp-address-city", "pii", "medium", "Japanese street address (no prefecture)", "住所（都道府県なし）",
         re.compile(
             r"(?<!" + _KANJI + r")(" + _KANJI + r"{1,5}[市区町村]" + r"[\u4E00-\u9FFF\u3005\u3041-\u3096\u30A1-\u30F6ヶ]{1,12}"
             + r"\d{1,4}\s?(?:丁目|" + _DASH + r")\s?\d{1,4}(?:\s?(?:番地?|" + _DASH + r")\s?\d{1,4})?)")),
    Rule("jp-my-number", "pii", "high", "Japanese My Number (Individual Number)", "マイナンバー（個人番号）",
         re.compile(r"(?:マイナンバー|個人番号|My\s?Number)[^0-9]{0,15}(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})(?!\d)"), 1, _mynumber_ok),
    Rule("credit-card", "pii", "high", "Credit card number", "クレジットカード番号",
         re.compile(r"(?<![\d\-])(\d{4}[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{1,7})(?![\d\-])"), 1, _card_ok),
    Rule("jp-name-labeled", "pii", "medium", "Personal name after a label (氏名: …)", "ラベル付きの氏名（氏名：〜）",
         re.compile(r"(?:" + _LABEL + r")\s*[:：]\s*(" + _KANJI + r"{1,4}[\s　]?[\u4E00-\u9FFF\u3005\u3041-\u3096\u30A1-\u30F6]{1,5}"
                    r"|[\u30A1-\u30F6ー]{2,8}[\s　][\u30A1-\u30F6ー]{2,8})")),
    Rule("jp-name-honorific", "pii", "medium", "Personal name with honorific (〜さん/様)", "敬称付きの氏名（〜さん・様）",
         re.compile(r"((?:" + _SURNAME + r")[\s　]?(?:" + _KANJI + r"{1,3}|[\u3041-\u3096]{2,4}|[\u30A1-\u30F6]{2,5})?)(?:" + _HONOR + r")")),
    Rule("user-home-path", "pii", "low", r"User name in a home folder path (C:\Users\..., /home/...)",
         r"ホームフォルダのパスに含まれるユーザー名（C:\Users\…、/home/…）",
         re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[\\/]+(?i:Users|Documents and Settings)[\\/]+"
                    r"|(?<![\w.\-])/(?:home|Users)/)([^\\/\s\"'`<>:|*?]{1,64})"), 1, _home_name_ok),
]

RULES_BY_ID = {r.id: r for r in RULES}

# Rules that only operate through custom configuration.
CUSTOM_RULE = Rule("custom-deny", "pii", "high", "Term from your deny list", "禁止リストの語句")


def normalize(line: str) -> str:
    """NFKC turns full-width digits/letters (０９０, ＡＢＣ) into ASCII."""
    return unicodedata.normalize("NFKC", line)


class TextScanner:
    def __init__(self, disabled=(), deny_terms=(), allow_patterns=()):
        self.disabled = set(disabled)
        self.rules = [r for r in RULES if r.id not in self.disabled]
        self.deny = [t for t in (normalize(x).strip() for x in deny_terms) if t]
        self.deny_re = (
            re.compile("|".join(re.escape(t) for t in sorted(self.deny, key=len, reverse=True)), re.I)
            if self.deny else None
        )
        self.allow = [re.compile(p) for p in allow_patterns]

    def _allowed(self, value: str) -> bool:
        return any(p.search(value) for p in self.allow)

    def scan_line(self, line: str) -> Iterator[tuple[Rule, str]]:
        if IGNORE_MARKER in line:
            return
        norm = normalize(line)
        seen: set[str] = set()
        for rule in self.rules:
            for m in rule.pattern.finditer(norm):
                value = m.group(rule.group) if rule.group else m.group(0)
                if not value or value in seen:
                    continue
                if rule.validator and not rule.validator(value, norm):
                    continue
                if self._allowed(value):
                    continue
                seen.add(value)
                yield rule, value
        if self.deny_re:
            for m in self.deny_re.finditer(norm):
                if not self._allowed(m.group(0)):
                    yield CUSTOM_RULE, m.group(0)

    def scan_text(self, text: str) -> Iterator[tuple[int, Rule, str]]:
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 20000:  # minified blobs: scan in windows to bound regex cost
                for start in range(0, len(line), 10000):
                    for rule, value in self.scan_line(line[start:start + 10200]):
                        yield i, rule, value
                continue
            for rule, value in self.scan_line(line):
                yield i, rule, value
