'use strict';

// Pure helpers behind the audit-log API: normalising stored entries, filtering,
// cursor paging, facet counts, the Overview stats and CSV export. Kept free of
// Express and the filesystem so they can be unit tested on plain arrays.

const ACTIONS = ['block', 'redact', 'replace', 'override', 'warn', 'allow'];
const ACTION_SET = new Set(ACTIONS);

const WINDOWS = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 };

// Entries written before `action` was stored only carry the extension's
// `type`/`status` labels (policy.js classify()). Map them back.
function deriveAction(entry) {
    if (entry && ACTION_SET.has(entry.action)) return entry.action;
    const type = String((entry && entry.type) || '').toLowerCase();
    const status = String((entry && entry.status) || '').toLowerCase();
    if (type === 'block') return 'block';
    if (type === 'redaction' || type === 'redact') return 'redact';
    if (type === 'replacement' || type === 'replace') return 'replace';
    if (type === 'override') return 'override';
    if (type === 'detection' && status.startsWith('flagged')) return 'warn';
    if (type === 'warn') return 'warn';
    return 'allow';
}

const isClean = (e) => String(e.type || '') === 'scan' && !(e.items && e.items.length);
const isOverridden = (e) => e.action === 'override' || (e.items || []).some((i) => i.overridden);

// Whitelist a client-supplied entry. Never trust the client to decide which
// fields are safe to keep: categories, counts and override reasons only.
function sanitiseEntry(e, { now = Date.now(), id } = {}) {
    const items = Array.isArray(e.items)
        ? e.items.map((i) => {
            const item = { category: String((i && i.category) || 'Unknown'), count: Number(i && i.count) || 0 };
            if (i && i.overridden) {
                item.overridden = true;
                item.reasons = Array.isArray(i.reasons)
                    ? i.reasons.slice(0, 10).map((r) => String(r).slice(0, 200))
                    : [];
            }
            return item;
        })
        : [];
    const out = {
        id: id || `h-${now}-${Math.random().toString(36).slice(2, 8)}`,
        clientId: e.clientId ? String(e.clientId) : null,
        at: Number(e.at) || now,
        tool: String(e.tool || 'unknown'),
        event: String(e.event || 'unknown'),
        type: String(e.type),
        status: String(e.status || 'unknown'),
        policyId: e.policyId ? String(e.policyId) : null,
        policyName: e.policyName ? String(e.policyName) : null,
        items,
        detail: e.detail ? String(e.detail).slice(0, 300) : ''
    };
    out.action = deriveAction({ ...out, action: e.action });
    if (typeof e.sent === 'boolean') out.sent = e.sent;
    return out;
}

function normaliseStored(e) {
    if (!e || typeof e !== 'object') return null;
    if (!ACTION_SET.has(e.action)) e.action = deriveAction(e);
    if (!Array.isArray(e.items)) e.items = [];
    return e;
}

function num(v) {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : null;
}

// Parse query-string filters into a predicate set. Unknown values are ignored
// rather than rejected, so a stale link still shows something.
function parseFilters(q = {}, now = Date.now()) {
    const f = {
        outcome: ACTION_SET.has(q.outcome) ? q.outcome : null,
        tool: q.tool ? String(q.tool) : null,
        policyId: q.policyId ? String(q.policyId) : null,
        since: num(q.since),
        until: num(q.until),
        includeClean: q.includeClean === '1' || q.includeClean === 'true' || q.includeClean === true
    };
    if (!f.since && WINDOWS[q.range]) f.since = now - WINDOWS[q.range];
    return f;
}

function matches(e, f, skip = {}) {
    if (!f.includeClean && isClean(e)) return false;
    if (f.since && e.at < f.since) return false;
    if (f.until && e.at > f.until) return false;
    if (f.policyId && e.policyId !== f.policyId) return false;
    if (!skip.tool && f.tool && e.tool !== f.tool) return false;
    if (!skip.outcome && f.outcome) {
        if (f.outcome === 'override' ? !isOverridden(e) : e.action !== f.outcome) return false;
    }
    return true;
}

const byNewest = (a, b) => (b.at - a.at) || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0);

function encodeCursor(e) { return Buffer.from(`${e.at}:${e.id}`).toString('base64url'); }
function decodeCursor(c) {
    try {
        const s = Buffer.from(String(c), 'base64url').toString();
        const i = s.indexOf(':');
        if (i < 1) return null;
        const at = Number(s.slice(0, i));
        return Number.isFinite(at) ? { at, id: s.slice(i + 1) } : null;
    } catch (_) {
        return null;
    }
}

// Rows strictly after the cursor in newest-first order.
const afterCursor = (e, c) => e.at < c.at || (e.at === c.at && e.id < c.id);

function queryHistory(history, q = {}, now = Date.now()) {
    const f = parseFilters(q, now);
    const limit = Math.max(1, Math.min(parseInt(q.limit, 10) || 50, 500));
    const all = history.filter((e) => matches(e, f)).sort(byNewest);
    const cursor = q.cursor ? decodeCursor(q.cursor) : null;
    const from = cursor ? all.filter((e) => afterCursor(e, cursor)) : all;
    const entries = from.slice(0, limit);
    const nextCursor = from.length > limit ? encodeCursor(entries[entries.length - 1]) : null;

    // Facets ignore their own filter so the chips/dropdown show what picking
    // another value would give.
    const outcomes = Object.fromEntries(ACTIONS.map((a) => [a, 0]));
    let overrides = 0;
    const tools = new Map();
    for (const e of history) {
        if (matches(e, f, { outcome: true })) {
            outcomes[e.action] = (outcomes[e.action] || 0) + 1;
            if (isOverridden(e) && e.action !== 'override') overrides++;
        }
        if (matches(e, f, { tool: true })) tools.set(e.tool, (tools.get(e.tool) || 0) + 1);
    }
    outcomes.override += overrides;
    outcomes.all = history.filter((e) => matches(e, f, { outcome: true })).length;

    return {
        total: all.length,
        entries,
        nextCursor,
        facets: {
            outcomes,
            tools: [...tools.entries()].sort((a, b) => b[1] - a[1]).map(([tool, count]) => ({ tool, count }))
        }
    };
}

function top(map, n, key) {
    return [...map.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, n)
        .map(([k, v]) => ({ [key]: k, ...v }));
}

function computeStats(history, windowKey = '24h', now = Date.now()) {
    const win = WINDOWS[windowKey] ? windowKey : '24h';
    const since = now - WINDOWS[win];
    const byAction = Object.fromEntries(ACTIONS.map((a) => [a, 0]));
    const cats = new Map();
    const pols = new Map();
    const tools = new Map();
    let total = 0, findings = 0, overrides = 0, withReason = 0;

    for (const e of history) {
        if (e.at < since || e.at > now || isClean(e)) continue;
        total++;
        byAction[e.action] = (byAction[e.action] || 0) + 1;
        tools.set(e.tool, { count: ((tools.get(e.tool) || {}).count || 0) + 1 });
        for (const i of e.items || []) {
            findings += i.count || 0;
            const c = cats.get(i.category) || { count: 0 };
            c.count += i.count || 0;
            cats.set(i.category, c);
        }
        if (isOverridden(e)) {
            overrides++;
            if ((e.items || []).some((i) => i.overridden && (i.reasons || []).some((r) => String(r).trim()))) withReason++;
            const key = e.policyId || 'unknown';
            const p = pols.get(key) || { count: 0, policyName: e.policyName || null };
            p.count++;
            pols.set(key, p);
        }
    }

    return {
        window: win,
        since,
        events: { total, byAction },
        findings: { total: findings, topCategories: top(cats, 8, 'category') },
        overrides: { total: overrides, withReason, topPolicies: top(pols, 5, 'policyId') },
        tools: top(tools, 10, 'tool')
    };
}

const CSV_COLUMNS = ['time_iso', 'action', 'outcome_status', 'tool', 'event', 'policy_id', 'policy_name',
    'findings', 'overridden', 'override_reasons', 'detail'];

// Quote every field; neutralise values a spreadsheet would run as a formula.
function csvField(v) {
    let s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
}

function toCsv(entries) {
    const lines = [CSV_COLUMNS.map(csvField).join(',')];
    for (const e of entries) {
        const items = e.items || [];
        lines.push([
            new Date(e.at).toISOString(),
            e.action,
            e.status,
            e.tool,
            e.event,
            e.policyId || '',
            e.policyName || '',
            items.map((i) => `${i.count}x ${i.category}`).join('; '),
            isOverridden(e) ? 'yes' : 'no',
            items.flatMap((i) => i.reasons || []).join(' | '),
            e.detail || ''
        ].map(csvField).join(','));
    }
    return lines.join('\r\n') + '\r\n';
}

function exportRows(history, q = {}, now = Date.now()) {
    const f = parseFilters(q, now);
    return history.filter((e) => matches(e, f)).sort(byNewest);
}

module.exports = {
    ACTIONS, WINDOWS, deriveAction, sanitiseEntry, normaliseStored, parseFilters,
    queryHistory, computeStats, toCsv, csvField, exportRows, encodeCursor, decodeCursor, isOverridden, isClean
};
