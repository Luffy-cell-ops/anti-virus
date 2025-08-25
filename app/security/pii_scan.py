import re
from typing import Dict, List


EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4})\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _luhn_check(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    double = False
    for d in reversed(digits):
        if double:
            d = d * 2
            if d > 9:
                d -= 9
        checksum += d
        double = not double
    return checksum % 10 == 0


def scan_text_for_pii(text: str) -> Dict[str, List[str]]:
    findings: Dict[str, List[str]] = {
        "emails": EMAIL_RE.findall(text),
        "phones": PHONE_RE.findall(text),
        "ssn": SSN_RE.findall(text),
        "ip": IP_RE.findall(text),
        "credit_cards": [m for m in CARD_RE.findall(text) if _luhn_check(m)],
    }
    return findings

