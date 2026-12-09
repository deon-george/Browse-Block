"""Module 3 — validate a user-supplied host snapshot and build 64 exact-match shards."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'extension/modules/credentials/known_hosts'
HOST = re.compile(r'(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63}\Z')
SHARDS = 64


def normalize(raw):
    candidate = raw.strip().rstrip('.').lower()
    if not candidate or candidate.startswith('#') or '://' in candidate:
        return None
    try:
        candidate = candidate.encode('idna').decode('ascii')
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    except UnicodeError:
        return None
    if len(candidate) > 253 or not HOST.fullmatch(candidate):
        return None
    if any(label.startswith('-') or label.endswith('-') for label in candidate.split('.')):
        return None
    return candidate


def shard(host):
    value = 0x811C9DC5
    for byte in host.encode('ascii'):
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value & (SHARDS - 1)


def build(source, destination=ROOT):
    digest = hashlib.sha256()
    hosts = set()
    lines = rejected = 0
    with source.open('rb') as stream:
        for raw in stream:
            digest.update(raw)
            lines += 1
            try:
                hostname = normalize(raw.decode('utf-8'))
            except UnicodeError:
                hostname = None
            if hostname is None:
                rejected += 1
            else:
                hosts.add(hostname)
    buckets = [[] for _ in range(SHARDS)]
    for host in sorted(hosts):
        buckets[shard(host)].append(host)
    destination.mkdir(parents=True, exist_ok=True)
    for index, entries in enumerate(buckets):
        path = destination / f'{index:02x}.txt.gz'
        with path.open('wb') as file:
            with gzip.GzipFile(filename='', mode='wb', fileobj=file, mtime=0, compresslevel=9) as archive:
                archive.write(('\n'.join(entries) + '\n').encode('ascii'))
    metadata = {
        'sourceName': source.name,
        'sourceSha256': digest.hexdigest(),
        'importedUtc': datetime.now(timezone.utc).date().isoformat(),
        'sourceLines': lines,
        'rejectedLines': rejected,
        'uniqueHosts': len(hosts),
        'shards': SHARDS,
        'match': 'exact hostname',
    }
    (destination / 'manifest.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    return metadata


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.source), indent=2))
