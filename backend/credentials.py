"""Module 3 — bounded credential-form evidence, local intelligence and risk interpretation."""
import json
import gzip
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ROOT = Path(__file__).resolve().parents[1] / "extension/modules/credentials"
INTELLIGENCE = json.loads((ROOT / "intelligence.json").read_text(encoding="utf-8"))
KNOWN_ROOT = ROOT / 'known_hosts'
KNOWN_MANIFEST = json.loads((KNOWN_ROOT / 'manifest.json').read_text(encoding='utf-8'))


def normalized_rule(line: str) -> str:
    prefix = '!' if line.startswith('!') else '*.' if line.startswith('*.') else ''
    return prefix + line[len(prefix):].encode('idna').decode('ascii').lower()


SUFFIXES = frozenset(normalized_rule(line.strip()) for line in
                     (ROOT / "public_suffix_list.dat").read_text(encoding="utf-8").splitlines()
                     if line.strip() and not line.startswith("//"))
HOST = re.compile(r"(?:[a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}\Z")


def known_shard(host: str) -> int:
    value = 0x811C9DC5
    for byte in host.encode('ascii'):
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value & 63


@lru_cache(maxsize=64)
def load_known_shard(index: int) -> frozenset[str]:
    with gzip.open(KNOWN_ROOT / f'{index:02x}.txt.gz', 'rt', encoding='ascii') as stream:
        return frozenset(line.strip() for line in stream if line.strip())


def is_known_phishing(host: str) -> bool:
    return bool(host and HOST.fullmatch(host) and host in load_known_shard(known_shard(host)))


@lru_cache(maxsize=4096)
def registrable(name: str) -> str | None:
    if ':' in name or re.fullmatch(r"\d+(?:\.\d+){3}", name):
        return None
    labels = name.split('.')
    size = except_size = 0
    for i in range(len(labels)):
        tail = '.'.join(labels[i:])
        if '!' + tail in SUFFIXES:
            except_size = max(except_size, len(labels) - i - 1)
        if tail in SUFFIXES:
            size = max(size, len(labels) - i)
        if i and '*.' + tail in SUFFIXES:
            size = max(size, len(labels) - i + 1)
    size = except_size or size
    return '.'.join(labels[-(size + 1):]) if size and len(labels) > size else None


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    pageHost: str = Field(max_length=253)
    destinationHost: str = Field(max_length=253)
    relationship: Literal['Same site', 'Cross site', 'Unknown']
    brand: Literal['Google', 'Microsoft', 'GitHub', 'PayPal'] | None
    method: Literal['get', 'post', 'dialog']
    brandMismatch: bool
    knownPhishing: bool
    password: bool
    otpField: bool
    username: bool
    loginButton: bool
    modal: bool
    popup: bool
    actionChanged: bool
    insecure: bool
    badTarget: bool
    getPassword: bool

    @field_validator('pageHost', 'destinationHost')
    @classmethod
    def hostname(cls, value: str) -> str:
        if value and (not HOST.fullmatch(value) or any(part.startswith('-') or part.endswith('-') for part in value.split('.'))):
            raise ValueError('Expected a normalized hostname')
        return value


def assess(evidence: Evidence) -> dict:
    page, target = evidence.pageHost, evidence.destinationHost
    p_domain, t_domain = registrable(page), registrable(target)
    relationship = ('Same site' if page and target and (page == target or p_domain and p_domain == t_domain)
                    else 'Cross site' if page and target else 'Unknown')
    brand = next((item for item in INTELLIGENCE['brands'] if item['id'] == evidence.brand), None)
    brand_mismatch = bool(brand and not any(page == domain or page.endswith('.' + domain)
                                             for domain in brand['domains']))
    known = is_known_phishing(page) or is_known_phishing(target)
    factors = []
    if known:
        factors.append('Page or destination exactly matches the supplied phishing host snapshot')
    if brand_mismatch:
        factors.append('The recognized brand does not match the page domain')
    if relationship == 'Cross site':
        factors.append('The credential form targets another site')
    if evidence.getPassword:
        factors.append('The password form uses GET, which can put values in a URL')
    if evidence.otpField:
        factors.append('The form includes a one-time code field; its value was not inspected')
    if evidence.insecure or evidence.badTarget:
        factors.append('The destination is insecure or is not HTTP(S)')
    if evidence.actionChanged:
        factors.append('The form destination changed after observation')
    if evidence.modal or evidence.popup:
        factors.append('The login appeared in a dialog or a window with an opener')
    sensitive = evidence.password or evidence.otpField
    high = known or sensitive and (brand_mismatch or evidence.insecure or evidence.badTarget or
           evidence.getPassword or relationship == 'Cross site' and (evidence.username or evidence.modal or
           evidence.popup or evidence.actionChanged)) or brand_mismatch and evidence.username and evidence.loginButton
    suspicious = high or relationship == 'Cross site' and (sensitive or evidence.username) or \
        brand_mismatch and evidence.username or evidence.actionChanged and sensitive or \
        evidence.popup and sensitive
    return {'verdict': 'High Threat' if high else 'Suspicious' if suspicious else 'No finding',
            'relationship': relationship, 'brandMismatch': brand_mismatch,
            'reputation': 'Listed phishing host' if known else 'Unknown',
            'intelligenceVersion': INTELLIGENCE['version'] + ':' + KNOWN_MANIFEST['sourceSha256'][:12],
            'factors': factors}
