"""Read-only reputation at a pinned VT endpoint; never visit mail links.

Domain-only operation deliberately sends no URL path/query/credentials at all.
Cache stores facts, never a mailbox's trust decision. Quota is shared by all daemons.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone, timedelta
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
import threading
import queue
import subprocess
import sys
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import unquote, urlsplit, urlunsplit

from . import fp_domains
from .features import SHORTENERS, clean_extracted_url, extract_links, registrable_domain, safe_url_hostname

log = logging.getLogger('dokimasia.virustotal')
BASE = 'https://www.virustotal.com/api/v3/'
HOST_TTL = 7 * 86400
URL_TTL = 86400
MAX_HOSTS = 3
MAX_CANDIDATE_HOSTS = 12
MAX_LIVE_HOSTS = 3
MAX_MAIL_LIVE_HOSTS = 10
PRIORITY_MISMATCH = 0
PRIORITY_SHORTENER = 1
PRIORITY_QR_OCR_ATT = 2
PRIORITY_NOVEL = 3
PRIORITY_FAMILIAR = 4
PRIORITY_TRACKER = 5
TIMEOUT = 2.0
_POOL = ThreadPoolExecutor(max_workers=MAX_LIVE_HOSTS, thread_name_prefix='vt-get')
_SLOTS = threading.BoundedSemaphore(MAX_LIVE_HOSTS)
_LATE_QUOTA = queue.SimpleQueue()


def _late_result(future, stamp):
    # Never share a ledger connection with transport threads. Preserve late 429
    # before another mailbox can make its next request.
    if not future.cancelled():
        try:
            if future.result().get('status') == 'quota':
                _LATE_QUOTA.put(stamp)
        except Exception:
            pass


def _submit(host, key):
    # Caller has acquired a transport slot BEFORE reserving any quota.
    try:
        future = _POOL.submit(fetch, host, key)
    except BaseException:
        _SLOTS.release()
        raise
    future.add_done_callback(lambda _: _SLOTS.release())
    return future


def public_host(value):
    try:
        host = (urlsplit(value).hostname or '').rstrip('.').encode('idna').decode().lower()
        try:
            ipaddress.ip_address(host)
            return ''  # no IP/private-address disclosure, and /domains is not an IP API
        except ValueError:
            pass
        if len(host) > 253 or '.' not in host or host.endswith(('.local', '.internal', '.localhost', '.test', '.invalid')):
            return ''
        if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in host.split('.')):
            return ''
        return host
    except (ValueError, UnicodeError):
        return ''


def normalized_url(value):
    """Offline utility only: strip query, fragment, userinfo and nondefault port.

    Runtime prefers domains; it never transmits even the normalized path.
    """
    host = public_host(value)
    parts = urlsplit(value)
    if not host or parts.scheme.lower() not in ('http', 'https'):
        raise ValueError('not a public HTTP URL')
    return urlunsplit((parts.scheme.lower(), host, parts.path or '/', '', ''))


def request_url(value, *, kind='domain'):
    """Construct the ACTUAL outbound URL. No mail URL is a network destination."""
    if kind == 'url':
        token = hashlib.sha256(normalized_url(value).encode()).hexdigest()
        return BASE + 'urls/' + token
    if kind != 'domain':
        raise ValueError('unsupported reputation kind')
    host = public_host('https://' + value)
    if not host or host != value:
        raise ValueError('expected canonical public host')
    return BASE + 'domains/' + host


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # never forward the key or follow an attacker-controlled response


def fetch(host, api_key):
    """Hard wall-clock bound, including DNS/TLS/slow reads. Kill and reap child.

    Key travels via private stdin, never argv, logs or the child's environment.
    A thread-only socket timeout cannot terminate DNS or a trickling HTTP body.
    """
    code = ('import sys,json; sys.path.insert(0,sys.argv[1]); '
            'from dokimasia.virustotal import _fetch_http; '
            'v=json.load(sys.stdin); print(json.dumps(_fetch_http(v["host"],v["key"])))')
    # Give the isolated HTTPS client only its route and certificate trust.
    # Do not inherit provider, mailbox or database credentials.
    env = {'PATH': os.defpath, 'PYTHONDONTWRITEBYTECODE': '1'}
    for name in ('HTTPS_PROXY', 'https_proxy', 'SSL_CERT_FILE', 'SSL_CERT_DIR'):
        if name in os.environ:
            env[name] = os.environ[name]
    try:
        result = subprocess.run([sys.executable, '-I', '-c', code, str(Path(__file__).resolve().parent.parent)],
                                input=json.dumps({'host': host, 'key': api_key}), text=True,
                                capture_output=True, timeout=1.8,
                                env=env)
        if result.returncode:
            return {'host': host, 'status': 'api_error'}
        return json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        return {'host': host, 'status': 'timeout'}
    except (OSError, ValueError):
        return {'host': host, 'status': 'api_error'}


def _fetch_http(host, api_key):
    req = urllib.request.Request(request_url(host), headers={'x-apikey': api_key}, method='GET')
    try:
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(req, timeout=TIMEOUT) as response:
            raw = response.read(131073)
        if len(raw) > 131072:
            return {'host': host, 'status': 'invalid'}
        obj = json.loads(raw)
        stats = obj['data']['attributes']['last_analysis_stats']
        if not isinstance(stats, dict) or not stats or any(type(n) is not int or n < 0 for n in stats.values()):
            raise ValueError('invalid stats')
        if sum(stats.values()) == 0:
            return {'host': host, 'status': 'unknown'}
        return {'host': host, 'status': 'ok', 'malicious': stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0), 'total': sum(stats.values())}
    except urllib.error.HTTPError as exc:
        return {'host': host, 'status': 'quota' if exc.code == 429 else
                'unknown' if exc.code == 404 else 'api_error'}
    except (TimeoutError, OSError):
        return {'host': host, 'status': 'timeout'}
    except (ValueError, KeyError, TypeError):
        return {'host': host, 'status': 'invalid'}


def windows(now):
    dt = datetime.fromtimestamp(now, timezone.utc)
    tomorrow = dt.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    month = (dt.replace(day=28, hour=0, minute=0, second=0, microsecond=0) + timedelta(days=4)).replace(day=1)
    return [(f'minute:{int(now // 60)}', 4, (int(now // 60) + 1) * 60),
            (f'day:{dt:%Y-%m-%d}', 500, tomorrow.timestamp()),
            (f'month:{dt:%Y-%m}', 15500, month.timestamp())]


def _canonical_host(value: str) -> str:
    raw = str(value or '').strip()
    if not raw:
        return ''
    return public_host(raw if '://' in raw else 'https://' + raw)


def _is_own_domain(host: str, own_domain: str) -> bool:
    own = str(own_domain or '').strip('.').lower()
    return bool(own and (host == own or host.endswith('.' + own)))


def _normalize_hosts(values) -> tuple[set[str], set[str]]:
    """Return (exact_hosts, registrable_domains) from a collection of hosts/domains/URLs."""
    exact: set[str] = set()
    regs: set[str] = set()
    for raw in values or ():
        h = _canonical_host(raw)
        if not h:
            continue
        exact.add(h)
        reg = registrable_domain(h)
        if reg:
            regs.add(reg)
    return exact, regs


def _unwrapped_destinations(href: str, *, mixed_case: bool = False) -> list[str]:
    decoded = href
    for _ in range(2):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    own = safe_url_hostname(href)
    hosts: list[str] = []
    for m in re.finditer(r"https?://([^/\s?#'\"<>\\]+)", decoded, re.I if mixed_case else 0):
        auth_part = clean_extracted_url(m.group(1))
        host = safe_url_hostname('https://' + auth_part)
        if host and host != own and host not in hosts:
            hosts.append(host)
    return hosts


def extract_mismatch_hosts(
    links,
    *,
    sender_domain: str = '',
    approved_tracker_hosts=(),
) -> list[str]:
    """Deterministically identify link href hosts whose visible URL-shaped anchor mismatches the destination.

    Known or explicitly approved click-trackers wrapping the sender's own registrable domain without
    a conflicting unwrapped target stay classified as trackers (Priority 5), not mismatches (Priority 0).
    """
    sender_reg = registrable_domain(str(sender_domain or '').strip('.').lower()) if sender_domain else ''
    approved_exact, _ = _normalize_hosts(approved_tracker_hosts)
    known_tracker_exact = approved_exact | set(fp_domains.EXACT_HOST_CLICK_PATHS.keys())
    out: list[str] = []
    seen: set[str] = set()
    for link in links or ():
        href = str((link or {}).get('href') or '')
        anchor = str((link or {}).get('anchor') or '').strip()
        if not href or not anchor:
            continue
        if not anchor.lower().startswith(('http://', 'https://', 'www.')):
            continue
        href_host = _canonical_host(href)
        if not href_host:
            continue
        anchor_tok = anchor.split()[0]
        ahost = safe_url_hostname(anchor_tok if '//' in anchor_tok else 'http://' + anchor_tok)
        anchor_dom = registrable_domain(ahost) if ahost else ''
        href_dom = registrable_domain(href_host)
        if not anchor_dom or not href_dom:
            continue
        real_hosts = _unwrapped_destinations(href)
        extra_conflicts = [
            h for h in _unwrapped_destinations(href, mixed_case=True)
            if h not in real_hosts and registrable_domain(h) != anchor_dom
        ]
        if not real_hosts and not extra_conflicts and anchor_dom == href_dom:
            continue
        differing = extra_conflicts + [h for h in real_hosts if registrable_domain(h) != anchor_dom]
        if real_hosts and not differing:
            continue
        if not differing:
            is_known_tracker = (
                href_host in known_tracker_exact
                or href_dom in fp_domains.KNOWN_TRACKER_DOMAINS
            )
            if is_known_tracker and sender_reg and anchor_dom == sender_reg:
                continue
        if href_host not in seen:
            seen.add(href_host)
            out.append(href_host)
    return out


def _candidate_priority(
    host: str,
    *,
    mismatch_exact: set[str],
    qr_ocr_att_exact: set[str],
    sender_reg: str,
    familiar_exact: set[str],
    familiar_regs: set[str],
    tracker_exact: set[str],
    tracker_regs: set[str],
    from_extra_only: bool,
) -> int:
    reg = registrable_domain(host)
    # Apply specific risk tags 0-2 first.
    if host in mismatch_exact:
        return PRIORITY_MISMATCH
    if host in SHORTENERS or (reg and reg in SHORTENERS):
        return PRIORITY_SHORTENER
    if host in qr_ocr_att_exact:
        return PRIORITY_QR_OCR_ATT
    # Classify trackers before falling back to rank 3 (novel/SaaS default).
    if host in tracker_exact or (reg and reg in tracker_regs):
        return PRIORITY_TRACKER
    if (
        from_extra_only
        or (sender_reg and reg == sender_reg)
        or host in familiar_exact
        or (reg and reg in familiar_regs)
    ):
        return PRIORITY_FAMILIAR
    return PRIORITY_NOVEL


def select_candidates(
    msg,
    *,
    own_domain: str = '',
    links=None,
    extra_hosts=(),
    mismatch_hosts=(),
    qr_ocr_att_hosts=(),
    sender_domain: str = '',
    familiar_hosts=(),
    approved_tracker_hosts=(),
    max_candidate_hosts: int = MAX_CANDIDATE_HOSTS,
) -> tuple[list[dict], tuple[str, ...]]:
    """Collect, deduplicate, rank, and bound up to `max_candidate_hosts` unique public hosts.

    Returns ``(selected_candidates, first_three_body_hosts)`` where each candidate dict carries
    ``host``, ``priority``, ``order``, and ``from_extra_only``. Preserves the v23 first-three
    body-link hosts inside the pool and ensures higher-priority QR/OCR/attachment/mismatch hosts
    cannot be crowded out by trailing footer links, while brand-proposal `extra_hosts` never
    displace an existing link host.
    """
    cand_cap = max(0, min(int(max_candidate_hosts), MAX_CANDIDATE_HOSTS))
    if cand_cap == 0:
        return [], ()
    extracted_links = list(extract_links(msg, include_plain=True) if links is None else links)
    sender_reg = registrable_domain(str(sender_domain or '').strip('.').lower()) if sender_domain else ''
    approved_exact, _ = _normalize_hosts(approved_tracker_hosts)
    tracker_exact = approved_exact | set(fp_domains.EXACT_HOST_CLICK_PATHS.keys())
    tracker_regs = set(fp_domains.KNOWN_TRACKER_DOMAINS)
    familiar_exact, familiar_regs = _normalize_hosts(familiar_hosts)
    qr_exact, _ = _normalize_hosts(qr_ocr_att_hosts)
    auto_mismatch = extract_mismatch_hosts(
        extracted_links,
        sender_domain=sender_reg,
        approved_tracker_hosts=approved_exact,
    )
    caller_mismatch, _ = _normalize_hosts(mismatch_hosts)
    mismatch_exact = set(auto_mismatch) | caller_mismatch

    discovered: dict[str, dict] = {}
    first_three_body: list[str] = []
    order_seq = 0

    def _add(raw_val: str, *, source: str) -> None:
        nonlocal order_seq
        host = _canonical_host(raw_val)
        if not host or _is_own_domain(host, own_domain):
            return
        entry = discovered.get(host)
        if entry is None:
            entry = {
                'host': host,
                'order': order_seq,
                'sources': {source},
            }
            discovered[host] = entry
            order_seq += 1
        else:
            entry['sources'].add(source)
        if source == 'body' and host not in first_three_body and len(first_three_body) < MAX_HOSTS:
            first_three_body.append(host)

    for link in extracted_links:
        _add((link or {}).get('href') or '', source='body')
    for value in qr_ocr_att_hosts or ():
        _add(value, source='qr_ocr_att')
    for value in extra_hosts or ():
        _add(value, source='extra')

    all_cands: list[dict] = []
    for entry in discovered.values():
        sources = entry['sources']
        from_extra_only = sources == {'extra'}
        prio = _candidate_priority(
            entry['host'],
            mismatch_exact=mismatch_exact,
            qr_ocr_att_exact=qr_exact,
            sender_reg=sender_reg,
            familiar_exact=familiar_exact,
            familiar_regs=familiar_regs,
            tracker_exact=tracker_exact,
            tracker_regs=tracker_regs,
            from_extra_only=from_extra_only,
        )
        all_cands.append({
            'host': entry['host'],
            'priority': prio,
            'order': entry['order'],
            'from_extra_only': from_extra_only,
        })

    by_host = {c['host']: c for c in all_cands}
    chosen_hosts: list[str] = []
    chosen_set: set[str] = set()

    # 1. Always preserve the v23 first-three body-link hosts in the bounded pool.
    for h in first_three_body:
        if len(chosen_hosts) >= cand_cap:
            break
        if h not in chosen_set:
            chosen_set.add(h)
            chosen_hosts.append(h)

    # 2. Fill remaining pool capacity with highest-priority non-extra hosts (body + QR/OCR/att)
    #    so twelve footer links can never crowd out a QR/OCR/attachment/mismatch/shortener host.
    remaining_links = sorted(
        (c for c in all_cands if not c['from_extra_only'] and c['host'] not in chosen_set),
        key=lambda c: (c['priority'], c['order']),
    )
    for c in remaining_links:
        if len(chosen_hosts) >= cand_cap:
            break
        chosen_set.add(c['host'])
        chosen_hosts.append(c['host'])

    # 3. Brand-proposal extra_hosts enter only if pool room remains (never displace a link host).
    remaining_extra = sorted(
        (c for c in all_cands if c['from_extra_only'] and c['host'] not in chosen_set),
        key=lambda c: (c['priority'], c['order']),
    )
    for c in remaining_extra:
        if len(chosen_hosts) >= cand_cap:
            break
        chosen_set.add(c['host'])
        chosen_hosts.append(c['host'])

    selected = sorted((by_host[h] for h in chosen_hosts), key=lambda c: c['order'])
    return selected, tuple(first_three_body)


def lookup(
    msg,
    store,
    *,
    own_domain='',
    api_key=None,
    now=None,
    extra_hosts=(),
    links=None,
    mismatch_hosts=(),
    qr_ocr_att_hosts=(),
    sender_domain='',
    familiar_hosts=(),
    approved_tracker_hosts=(),
    max_candidate_hosts=MAX_CANDIDATE_HOSTS,
    max_live_hosts=MAX_LIVE_HOSTS,
    follow_up_enabled=False,
):
    """Cache-first priority lookup across up to 12 public hosts, with at most 3 live GETs.

    Warm cache hits return immediately at zero quota cost. Cold candidates are ranked by
    Priority 0..5 (never blindly exempting familiar first-party hosts). Any cold candidate
    beyond the immediate live ceiling is returned explicitly as ``status='unknown',
    reason='live_budget'`` (fail-closed, never clean).

    Dry-run callers must opt in explicitly with a disposable store. The main daemon
    never calls this during --dry-run. Exceptions fail open with a bounded log (no URLs).
    """
    key = os.environ.get('VIRUSTOTAL_API_KEY', '') if api_key is None else api_key
    if not key:
        return []
    now = time.time() if now is None else float(now)
    live_cap = max(0, min(int(max_live_hosts), MAX_LIVE_HOSTS))
    candidates, first_three_body = select_candidates(
        msg,
        own_domain=own_domain,
        links=links,
        extra_hosts=extra_hosts,
        mismatch_hosts=mismatch_hosts,
        qr_ocr_att_hosts=qr_ocr_att_hosts,
        sender_domain=sender_domain,
        familiar_hosts=familiar_hosts,
        approved_tracker_hosts=approved_tracker_hosts,
        max_candidate_hosts=max_candidate_hosts,
    )
    if not candidates:
        return []

    first_three_set = set(first_three_body)
    results_by_host: dict[str, dict] = {}
    futures = {}
    try:
        while not _LATE_QUOTA.empty():
            stamp = _LATE_QUOTA.get_nowait()
            try:
                store.vt_record_outcome('quota', now=stamp)
            except Exception:
                _LATE_QUOTA.put(stamp)
                raise

        # 1. Cache-first sweep across all bounded candidates (zero quota spend).
        cold_candidates: list[dict] = []
        for cand in candidates:
            host = cand['host']
            cached = store.vt_cached(host, now=now)
            if cached is not None:
                entry = dict(cached, cached=True)
                entry.setdefault('priority', cand['priority'])
                results_by_host[host] = entry
            else:
                cold_candidates.append(cand)

        # 2. Order cold candidates for the immediate live slots.
        #    - Brand-proposal extra_hosts never displace an existing link check.
        #    - Until PR 3 enables durable async follow-up (`follow_up_enabled=True`),
        #      preserve v23 immediate coverage for cold first-three body hosts and
        #      allocate any remaining/cache-freed slots in Priority 0..5 order.
        if follow_up_enabled:
            ordered_cold = (
                sorted(
                    (c for c in cold_candidates if not c['from_extra_only']),
                    key=lambda c: (c['priority'], c['order']),
                )
                + sorted(
                    (c for c in cold_candidates if c['from_extra_only']),
                    key=lambda c: (c['priority'], c['order']),
                )
            )
        else:
            cold_first_three = sorted(
                (c for c in cold_candidates if not c['from_extra_only'] and c['host'] in first_three_set),
                key=lambda c: c['order'],
            )
            cold_other_links = sorted(
                (c for c in cold_candidates if not c['from_extra_only'] and c['host'] not in first_three_set),
                key=lambda c: (c['priority'], c['order']),
            )
            cold_extra = sorted(
                (c for c in cold_candidates if c['from_extra_only']),
                key=lambda c: (c['priority'], c['order']),
            )
            ordered_cold = cold_first_three + cold_other_links + cold_extra

        selected_live = ordered_cold[:live_cap]
        deferred_cold = ordered_cold[live_cap:]

        # 3. Record over-budget cold candidates explicitly as unknown (never clean).
        for cand in deferred_cold:
            results_by_host[cand['host']] = {
                'host': cand['host'],
                'status': 'unknown',
                'reason': 'live_budget',
                'priority': cand['priority'],
            }

        # 4. Dispatch up to live_cap parallel nonblocking live GETs.
        for cand in selected_live:
            host = cand['host']
            if not _SLOTS.acquire(blocking=False):
                results_by_host[host] = {'host': host, 'status': 'busy', 'priority': cand['priority']}
                store.vt_metric('busy')
                log.warning('virustotal coverage: busy')
                continue
            try:
                status = store.vt_reserve(now=now)
            except BaseException:
                _SLOTS.release()
                raise
            if status != 'ok':
                _SLOTS.release()
                results_by_host[host] = {'host': host, 'status': status, 'priority': cand['priority']}
                store.vt_metric(status)
                log.warning('virustotal coverage: %s', status)
                continue
            futures[_submit(host, key)] = cand

        if futures:
            done, _ = wait(futures, timeout=TIMEOUT)
            for future, cand in futures.items():
                host = cand['host']
                result = future.result() if future in done else {'host': host, 'status': 'timeout'}
                result_with_prio = dict(result, priority=cand['priority'])
                results_by_host[host] = result_with_prio
                status = result['status']
                store.vt_cache_put(host, result, now=now,
                                   ttl=HOST_TTL if status == 'ok' else 300 if status == 'unknown' else 60)
                store.vt_metric(status)
                store.vt_record_outcome(status, now=now)
                if status != 'ok':
                    log.warning('virustotal coverage: %s', status)
            for future in futures:
                if future not in done:
                    future.add_done_callback(lambda f, stamp=now: _late_result(f, stamp))
                    future.cancel()
        return [results_by_host[c['host']] for c in candidates if c['host'] in results_by_host]
    except Exception as exc:
        # No exception strings: they may contain transport request headers/PII.
        log.warning('virustotal unavailable: %s', type(exc).__name__)
        try:
            store.vt_metric('unavailable')
        except Exception:
            pass  # a failed ledger cannot persist its own coverage counter
        return [results_by_host[c['host']] for c in candidates if c['host'] in results_by_host]
