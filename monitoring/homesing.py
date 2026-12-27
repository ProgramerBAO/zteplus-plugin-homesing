"""Consume only the read-only ZTEPlus router_status projection."""
import time, re, datetime
cache = {}

def collect_homesing(d, emit, now=None):
    now = time.time() if now is None else now
    plugin = next((p for p in d['plugins']['items'] if p['id'] == 'homesing'), None)
    if not plugin:
        emit('homesing_running', 0)
        emit('homesing_summary_ok', 0)
        cache.clear()
        return False
    for key in ('running', 'process_rss_bytes', 'dns_active', 'dns_answered', 'dns_fallback', 'redirect_active', 'crash_count', 'autostart'):
        emit('homesing_' + key, plugin.get(key))
    summary = plugin.get('runtime_summary') or {}
    try:
        updated = datetime.datetime.fromisoformat(summary['updated_at'].replace('Z', '+00:00')).timestamp()
        emit('homesing_report_timestamp_seconds', updated)
        if not plugin['running'] or not -30 <= now - updated <= 90:
            raise ValueError()
        match = re.fullmatch('HomeSing \\| TCP (\\d+) \\| total (\\d+) \\| DNS (native|independent) \\| blocked (\\d+) \\| nodes (\\d+) \\| order ([a-f0-9]{12}) \\| checked (\\d+)', summary['text'])
        if not match:
            raise ValueError()
        active, total, mode, blocked, n, order, checked = match.groups()
        n = int(n)
        if n > 1000:
            raise ValueError()
        m = summary['metrics']
        values = {'active_connections': int(active), 'connections_total': int(total), 'filter_independent': mode == 'independent', 'blocked_total': int(blocked), 'nodes': n, 'checked_seconds': int(checked), 'download_bytes_total': int(m['download_bytes']), 'upload_bytes_total': int(m['upload_bytes'])}
        samples = {}
        for k, v in m.items():
            if not re.fullmatch('ms_[0-9]{3}', k):
                continue
            start = int(k[3:])
            for j, delay in enumerate(v.split(','), start):
                if j >= n or not re.fullmatch('-|[0-9]{1,4}', delay):
                    raise ValueError()
                samples[j] = (updated, 0 if delay == '-' else int(delay))
        if n and (not samples):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        cache.clear()
        emit('homesing_summary_ok', 0)
        return False
    if cache.get('order') != order or cache.get('total', 0) > int(total):
        cache.clear()
    cache.update(order=order, total=int(total))
    cache.setdefault('nodes', {}).update(samples)
    emit('homesing_summary_ok', 1)
    for k, v in values.items():
        emit('homesing_' + k, v)
    names = [f'node-{i + 1:03d}' for i in range(n)]
    valid = 0
    for j, (ts, ms) in cache['nodes'].items():
        if now - ts > max(90, 60 * ((n + 47) // 48) + 40):
            continue
        if ms:
            valid += 1
            emit('homesing_node_latency_seconds', ms / 1000, node=names[j])
    emit('homesing_measured_nodes', valid)
    return True
