/*
 * Scenario selector for EUDI Wallet VeriFire.
 *
 * Everything is derived from scenarios.json as it is today. Two optional fields
 * per scenario override the guess: "category" (section in the list) and
 * "group" (rows with the same value are shown as variants of one test case).
 */
const ScenarioSelector = (() => {
    'use strict';

    const AREAS = [
        'Attributes: PID',
        'Attributes: mDL',
        'Attributes: other credentials',
        'Selection logic (claim_sets, credential_sets, values, paths)',
        'Query syntax & validation',
        'Trust, certificates & over-asking',
        'Protocol, request object & encryption'
    ];

    const FACETS = [
        { key: 'doc', title: 'Document', values: ['PID SD-JWT', 'PID mdoc', 'PID SD-JWT + mdoc', 'mDL', 'Employee ID', 'Multi-credential', 'Other'] },
        { key: 'uses', title: 'Query uses', values: ['claim_sets', 'credential_sets', 'values', 'multiple', 'trusted_authorities', 'none of these'] },
        { key: 'expected', title: 'Expected', values: ['Success', 'Error', 'Not set'] },
        { key: 'run', title: 'My test runs', values: ['Not run', 'As expected', 'Differs', 'Run, no expectation'] }
    ];

    let host = null;            // callbacks of the page
    let items = [];             // indexed scenarios, in file order
    let byId = new Map();
    let cursorId = null;        // scenario shown in the preview
    let visible = [];           // ids in display order

    // ---------- storage (per browser, may be unavailable) ----------
    const load = (key, fallback) => {
        try { return JSON.parse(localStorage.getItem('verifire.' + key)) ?? fallback; }
        catch (e) { return fallback; }
    };
    const save = (key, value) => {
        try { localStorage.setItem('verifire.' + key, JSON.stringify(value)); }
        catch (e) { /* state then lives in memory only */ }
    };

    let runs = load('runs', {});
    let favs = new Set(load('favs', []));
    const ui = Object.assign({ q: '', filters: {}, favOnly: false, grouped: true, collapsed: [] }, load('ui', {}));

    // ---------- indexing ----------
    const arr = v => (Array.isArray(v) ? v : []);
    const esc = v => String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const pathText = p => (Array.isArray(p) ? p.map(x => (x === null ? '*' : String(x))).join('.') : JSON.stringify(p));
    const queryOf = sc => sc.dcqlQuery || sc.dcql_query || {};
    const credsOf = sc => arr(queryOf(sc).credentials).filter(c => c && typeof c === 'object');

    function documentOf(id, sc) {
        if (id.startsWith('pid_sdjwt_')) return 'PID SD-JWT';
        if (id.startsWith('pid_mdoc_')) return 'PID mdoc';
        if (id.startsWith('pid_both_')) return 'PID SD-JWT + mdoc';
        if (id.startsWith('mdl_')) return 'mDL';
        if (id.startsWith('empid_')) return 'Employee ID';
        if (id.startsWith('multi_')) return 'Multi-credential';
        const types = new Set();
        credsOf(sc).forEach(c => {
            const m = c.meta || {};
            const t = String(m.doctype_value || arr(m.vct_values).join(' '));
            if (t.includes('urn:eudi:pid')) types.add('PID SD-JWT');
            else if (t.includes('eudi.pid')) types.add('PID mdoc');
            else if (t.includes('mDL')) types.add('mDL');
            else if (t.includes('employee')) types.add('Employee ID');
            else types.add('Other');
        });
        if (types.size === 1) return [...types][0];
        return types.size > 1 ? 'Multi-credential' : 'Other';
    }

    function areaOf(base, sc) {
        if (sc.category) return String(sc.category);
        if (/^(req|flow|enc)_/.test(base)) return AREAS[6];
        if (/^(trust|regcert)_/.test(base) || /cert|_aki|trusted_authorities|overasking|_oa$/.test(base)) return AREAS[5];
        if (/^dcql_|invalid_vct|^pid_(scope|unknown_format|missing_format|format_meta)|malformed|meta_|vct_empty|legacy_format|claim_sets_(empty|missing|without)|duplicate|path_empty|path_negative|values_empty|incorrect_meta|wrong_doctype|wrong_namespace|path_(one|three)/.test(base)) return AREAS[4];
        if (/claim_sets|_cs_|credential_sets|_crs_|multiple|values|_v\d?(_|$)|path|nationalities_(all|index)|_object/.test(base)) return AREAS[3];
        return base.startsWith('pid_') ? AREAS[0] : base.startsWith('mdl_') ? AREAS[1] : AREAS[2];
    }

    // pid_mdoc_given_name_v_cls_cs -> base "pid_mdoc_given_name_v", variants cls + cs
    function splitId(id) {
        let base = id;
        const variants = [];
        let m;
        while ((m = base.match(/_(no_cs|cls|cs|03|and|or)$/))) {
            variants.unshift(m[1]);
            base = base.slice(0, m.index);
        }
        return { base, variants };
    }

    const VARIANT_LABEL = { cls: 'claim_sets', cs: 'credential_sets', no_cs: 'no credential_sets', '03': 'current certs', and: 'AND', or: 'OR' };

    function index(scenarios) {
        items = Object.entries(scenarios).map(([id, sc], order) => {
            const { base, variants } = splitId(id);
            const creds = credsOf(sc);
            const claims = creds.flatMap(c => arr(c.claims).filter(x => x && typeof x === 'object'));
            const uses = [];
            if (creds.some(c => c.claim_sets !== undefined)) uses.push('claim_sets');
            if (queryOf(sc).credential_sets !== undefined) uses.push('credential_sets');
            if (claims.some(c => c.values !== undefined)) uses.push('values');
            if (creds.some(c => c.multiple === true)) uses.push('multiple');
            if (creds.some(c => c.trusted_authorities !== undefined)) uses.push('trusted_authorities');
            if (!uses.length) uses.push('none of these');

            const exp = String(sc.expectedOutcome || '').toLowerCase();
            const expected = ['success', 'ok', 'pass'].includes(exp) ? 'Success'
                : ['error', 'fail', 'failure'].includes(exp) ? 'Error' : 'Not set';
            const doc = documentOf(id, sc);

            const family = sc.group || base.replace(/^pid_(sdjwt|mdoc|both)_/, 'pid:').replace(/^mdl_mdoc_/, 'mdl:');
            const format = (id.match(/^pid_(sdjwt|mdoc|both)_/) || [])[1];
            const formatLabel = { sdjwt: 'SD-JWT', mdoc: 'mdoc', both: 'both' }[format] || (id.startsWith('mdl_') ? 'mDL' : '');
            const chip = [formatLabel, ...variants.map(v => VARIANT_LABEL[v])].filter(Boolean).join(' · ') || 'base';

            const haystack = [id, sc.name, sc.description,
                ...creds.map(c => `${c.format} ${c.meta?.doctype_value || arr(c.meta?.vct_values).join(' ')}`),
                ...claims.map(c => pathText(c.path)),
                Object.keys(sc.testBehavior || {}).join(' ')
            ].join(' ').toLowerCase();

            return { id, sc, order, doc, uses, expected, family, chip, base, variants, area: areaOf(base, sc), haystack };
        });
        byId = new Map(items.map(i => [i.id, i]));
    }

    // ---------- run results ----------
    function runState(item) {
        const run = runs[item.id];
        if (!run) return 'Not run';
        if (item.expected === 'Not set') return 'Run, no expectation';
        return run.observed === item.expected ? 'As expected' : 'Differs';
    }

    function recordRun(id, observed) {
        if (!id) return;
        runs[id] = { observed: observed === 'success' ? 'Success' : 'Error', at: new Date().toISOString() };
        save('runs', runs);
        if (isOpen()) render();
    }

    // ---------- filtering ----------
    function matches(item, skipFacet) {
        const terms = ui.q.toLowerCase().split(/\s+/).filter(Boolean);
        for (const t of terms) {
            const negate = t.length > 1 && t.startsWith('-');
            if (item.haystack.includes(negate ? t.slice(1) : t) === negate) return false;
        }
        if (ui.favOnly && !favs.has(item.id)) return false;
        return FACETS.every(f => {
            if (f.key === skipFacet) return true;
            const wanted = ui.filters[f.key] || [];
            if (!wanted.length) return true;
            const have = f.key === 'uses' ? item.uses : [f.key === 'run' ? runState(item) : item[f.key]];
            return wanted.some(w => have.includes(w));
        });
    }

    // Sections -> rows -> scenarios, keeping the order of the file.
    function buildSections() {
        const sections = new Map();
        const familyArea = new Map();
        items.forEach(i => { if (!familyArea.has(i.family)) familyArea.set(i.family, i.area); });
        items.forEach(item => {
            const area = ui.grouped ? familyArea.get(item.family) : item.area;
            if (!sections.has(area)) sections.set(area, new Map());
            const rows = sections.get(area);
            const key = ui.grouped ? item.family : item.id;
            if (!rows.has(key)) rows.set(key, { all: [], shown: [] });
            rows.get(key).all.push(item);
            if (matches(item)) rows.get(key).shown.push(item);
        });
        const rank = a => (AREAS.indexOf(a) + 1) || 99;
        return [...sections.entries()]
            .sort((a, b) => rank(a[0]) - rank(b[0]))
            .map(([area, rows]) => ({ area, rows: [...rows.entries()].filter(([, r]) => r.shown.length) }))
            .filter(s => s.rows.length);
    }

    const orderedIds = sections => sections.flatMap(s => s.rows.flatMap(([, r]) => r.shown.map(i => i.id)));

    // ---------- rendering ----------
    const $ = id => document.getElementById(id);
    const isOpen = () => !$('scenario-modal').classList.contains('hidden');
    const RUN_MARK = { 'As expected': '✓', 'Differs': '✗', 'Run, no expectation': '•', 'Not run': '' };

    const humanTitle = name => String(name).replace(/^(PID|mDL|Multi-credential)[^-]*\s-\s/i, '');

    function chipHtml(item, label) {
        const state = runState(item);
        return `<button type="button" class="chip exp-${item.expected === 'Not set' ? 'none' : item.expected.toLowerCase()}${item.id === cursorId ? ' cursor' : ''}${item.id === host.getSelectedId() ? ' active' : ''}"
            data-id="${esc(item.id)}" title="${esc(item.id)} — expected: ${esc(item.expected)}${state === 'Not run' ? '' : ' — ' + state}">${esc(label)}${RUN_MARK[state] ? ` <b class="run-${state === 'Differs' ? 'bad' : 'ok'}">${RUN_MARK[state]}</b>` : ''}</button>`;
    }

    function rowHtml([key, row]) {
        const first = row.all[0];
        if (!ui.grouped || row.all.length === 1) {
            const item = row.shown[0];
            return `<div class="row single" data-id="${esc(item.id)}">
                <div class="row-text"><div class="row-title">${favs.has(item.id) ? '★ ' : ''}${esc(item.sc.name || item.id)}</div>
                <div class="row-id">${esc(item.id)}</div></div>
                <div class="chips">${chipHtml(item, item.expected)}</div></div>`;
        }
        const hidden = row.all.length - row.shown.length;
        return `<div class="row family">
            <div class="row-text"><div class="row-title">${esc(humanTitle(first.sc.name || key))}</div>
            <div class="row-id">${esc(key.replace(/^(pid|mdl):/, (m, d) => (d === 'mdl' ? 'mDL' : 'PID') + ' · '))}${hidden ? ` · ${hidden} hidden by filters` : ''}</div></div>
            <div class="chips">${row.shown.map(i => chipHtml(i, i.chip)).join('')}</div></div>`;
    }

    function renderFacets() {
        const body = FACETS.map(f => {
            const pool = items.filter(i => matches(i, f.key));
            const options = f.values.map(v => {
                const n = pool.filter(i => (f.key === 'uses' ? i.uses.includes(v) : (f.key === 'run' ? runState(i) : i[f.key]) === v)).length;
                const on = (ui.filters[f.key] || []).includes(v);
                return `<label class="facet${n || on ? '' : ' empty'}"><input type="checkbox" data-facet="${f.key}" value="${esc(v)}"${on ? ' checked' : ''}>
                    <span>${esc(v)}</span><i>${n}</i></label>`;
            }).join('');
            return `<fieldset><legend>${f.title}</legend>${options}</fieldset>`;
        }).join('');
        $('selector-facets').innerHTML = body +
            `<fieldset><legend>Tools</legend>
                <label class="facet"><input type="checkbox" id="selector-fav-only"${ui.favOnly ? ' checked' : ''}><span>★ Favorites only</span><i>${favs.size}</i></label>
                <label class="facet"><input type="checkbox" id="selector-grouped"${ui.grouped ? ' checked' : ''}><span>Group variants</span><i></i></label>
                <button type="button" class="btn-secondary" id="selector-reset">Reset filters</button>
                <button type="button" class="btn-secondary" id="selector-export">Export runs (CSV)</button>
                <button type="button" class="btn-secondary" id="selector-clear-runs">Clear runs</button>
            </fieldset>`;
    }

    function renderList() {
        const sections = buildSections();
        visible = orderedIds(sections);
        if (!visible.includes(cursorId)) {
            cursorId = visible.includes(host.getSelectedId()) ? host.getSelectedId() : (visible[0] || null);
        }
        $('scenario-count-badge').textContent = `${visible.length} / ${items.length}`;
        $('scenario-empty-state').classList.toggle('hidden', visible.length > 0);
        $('selector-list').innerHTML = sections.map(s => {
            const closed = ui.collapsed.includes(s.area) && !ui.q;
            const count = s.rows.reduce((n, [, r]) => n + r.shown.length, 0);
            return `<section><button type="button" class="section-head" data-area="${esc(s.area)}" aria-expanded="${!closed}">
                <span>${closed ? '▸' : '▾'} ${esc(s.area)}</span><i>${count}</i></button>
                ${closed ? '' : s.rows.map(rowHtml).join('')}</section>`;
        }).join('');
    }

    // claim_sets and credential_sets in words; anything malformed is shown as it is
    function setsText(sets) {
        if (!Array.isArray(sets) || !sets.every(Array.isArray)) return `<code class="warn">${esc(JSON.stringify(sets))}</code> (unexpected shape)`;
        return '<ol>' + sets.map(o => `<li><code>${o.map(esc).join(' + ')}</code></li>`).join('') + '</ol>';
    }

    function credentialSetsHtml(sets) {
        if (sets === undefined) return '';
        const ok = Array.isArray(sets) && sets.every(s => s && !Array.isArray(s) && Array.isArray(s.options) && s.options.every(Array.isArray));
        if (!ok) return `<h4>credential_sets</h4><code class="warn">${esc(JSON.stringify(sets))}</code> (unexpected shape)`;
        return '<h4>credential_sets</h4><ul>' + sets.map(s => `<li><b>${s.required === false ? 'optional' : 'required'}:</b> ${s.options.map(o => `<code>${o.map(esc).join(' + ')}</code>`).join(' <b>or</b> ')}</li>`).join('') + '</ul>';
    }

    function renderPreview() {
        const item = byId.get(cursorId);
        const box = $('selector-preview');
        if (!item) { box.innerHTML = ''; return; }
        const { sc } = item;
        const run = runs[item.id];
        const creds = credsOf(sc).map(c => {
            const claims = arr(c.claims).filter(x => x && typeof x === 'object').map(x =>
                `<li><code>${esc(pathText(x.path))}</code>${x.values !== undefined ? ` = <code>${esc(JSON.stringify(x.values))}</code>` : ''}${x.id !== undefined ? ` <small>id ${esc(x.id)}</small>` : ''}</li>`).join('');
            return `<h4><code>${esc(c.id ?? '(no id)')}</code> <small>${esc(c.format ?? '')}${c.multiple === true ? ' · multiple' : ''}</small></h4>
                ${claims ? `<ul>${claims}</ul>` : '<p class="desc">no claims</p>'}
                ${c.claim_sets !== undefined ? '<div class="sub">claim_sets (preference order)' + setsText(c.claim_sets) + '</div>' : ''}`;
        }).join('');
        const special = ['testBehavior', 'payloadOverrides', 'headerOverrides'].filter(k => sc[k])
            .map(k => `<h4>${k}</h4><pre>${esc(JSON.stringify(sc[k], null, 2))}</pre>`).join('');
        const certs = Object.values(sc.certs || {}).map(f => `<li><code>${esc(String(f).replace(/^certs\//, ''))}</code></li>`).join('');

        box.innerHTML = `
            <div class="preview-actions">
                <button type="button" class="btn" data-action="use">Use scenario</button>
                <button type="button" class="btn-outline" data-action="start">Use &amp; start</button>
            </div>
            <h3>${esc(sc.name || item.id)}</h3>
            <div class="row-id">${esc(item.id)}
                <button type="button" class="btn-secondary" data-action="copy">Copy ID</button>
                <button type="button" class="btn-secondary" data-action="fav">${favs.has(item.id) ? '★ Favorite' : '☆ Favorite'}</button></div>
            <div class="scenario-badges">
                <span class="badge ${item.expected === 'Success' ? 'badge-ok' : item.expected === 'Error' ? 'badge-error' : ''}">Expected: ${item.expected}</span>
                <span class="badge">${esc(item.doc)}</span>
                ${item.uses.filter(u => u !== 'none of these').map(u => `<span class="badge">${u}</span>`).join('')}
            </div>
            <p class="preview-desc">${esc(sc.description || 'No description')}</p>
            <div class="run-box">${run
                ? `Last run: <b>${run.observed}</b> · ${runState(item)} · ${esc(new Date(run.at).toLocaleString())}`
                : 'Not run in this browser'}
                <div>Set result:
                    <button type="button" class="btn-secondary" data-action="run-success">Success</button>
                    <button type="button" class="btn-secondary" data-action="run-error">Error</button>
                    ${run ? '<button type="button" class="btn-secondary" data-action="run-clear">Clear</button>' : ''}
                </div></div>
            ${creds || '<p class="desc">No credential queries</p>'}
            ${credentialSetsHtml(queryOf(sc).credential_sets)}
            ${special}
            ${certs ? `<h4>Certificates</h4><ul>${certs}</ul>` : ''}
            <details><summary>DCQL query (JSON)</summary><pre>${esc(JSON.stringify(queryOf(sc), null, 2))}</pre></details>`;
        box.scrollTop = 0;
    }

    function render() {
        const scroll = [$('selector-list').scrollTop, $('selector-facets').scrollTop];
        renderFacets();
        renderList();
        renderPreview();
        [$('selector-list').scrollTop, $('selector-facets').scrollTop] = scroll;
        save('ui', ui);
    }

    // ---------- actions ----------
    function setCursor(id, scroll) {
        if (!byId.has(id)) return;
        cursorId = id;
        document.querySelectorAll('#selector-list .cursor').forEach(el => el.classList.remove('cursor'));
        const chip = [...document.querySelectorAll('#selector-list .chip')].find(el => el.dataset.id === id);
        if (chip) {
            chip.classList.add('cursor');
            if (scroll) chip.scrollIntoView({ block: 'nearest' });
        }
        renderPreview();
    }

    function use(start) {
        if (!cursorId) return;
        close();
        host.onSelect(cursorId, start);
    }

    function open() {
        cursorId = host.getSelectedId();
        const item = byId.get(cursorId);
        if (item) ui.collapsed = ui.collapsed.filter(a => a !== item.area);
        $('scenario-modal').classList.remove('hidden');
        $('scenario-search-input').value = ui.q;
        render();
        setCursor(cursorId, true);
        $('scenario-search-input').select();
    }

    function close() { $('scenario-modal').classList.add('hidden'); }

    function neighbours() {
        const ids = orderedIds(buildSections());
        return { ids, pos: ids.indexOf(host.getSelectedId()) };
    }

    // previous / next within the current filter, for working through a list
    function step(delta) {
        const { ids, pos } = neighbours();
        if (!ids.length) return;
        const next = pos < 0 ? 0 : (pos + delta + ids.length) % ids.length;
        host.onSelect(ids[next], false);
    }

    function position() {
        const { ids, pos } = neighbours();
        const filtered = ids.length !== items.length;
        return `${pos < 0 ? '–' : pos + 1} / ${ids.length}${filtered ? ' (filtered)' : ''}`;
    }

    function exportCsv() {
        const cell = v => {
            let s = String(v ?? '');
            if (/^[=+\-@]/.test(s)) s = "'" + s;
            return `"${s.replace(/"/g, '""')}"`;
        };
        const lines = [['id', 'name', 'expected', 'observed', 'result', 'time'].join(',')];
        items.forEach(i => {
            const r = runs[i.id];
            lines.push([i.id, i.sc.name, i.expected, r?.observed, runState(i), r?.at].map(cell).join(','));
        });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv' }));
        a.download = `verifire-runs-${new Date().toISOString().slice(0, 10)}.csv`;
        a.click();
        URL.revokeObjectURL(a.href);
    }

    function bind() {
        $('scenario-search-input').addEventListener('input', e => { ui.q = e.target.value; render(); });

        $('selector-facets').addEventListener('change', e => {
            const t = e.target;
            if (t.id === 'selector-fav-only') ui.favOnly = t.checked;
            else if (t.id === 'selector-grouped') ui.grouped = t.checked;
            else if (t.dataset.facet) {
                const set = new Set(ui.filters[t.dataset.facet] || []);
                t.checked ? set.add(t.value) : set.delete(t.value);
                ui.filters[t.dataset.facet] = [...set];
            }
            render();
        });

        $('selector-facets').addEventListener('click', e => {
            if (e.target.id === 'selector-reset') {
                ui.q = ''; ui.filters = {}; ui.favOnly = false;
                $('scenario-search-input').value = '';
                render();
            } else if (e.target.id === 'selector-export') exportCsv();
            else if (e.target.id === 'selector-clear-runs' && window.confirm('Delete all recorded test runs in this browser?')) {
                runs = {}; save('runs', runs); render();
            }
        });

        $('selector-list').addEventListener('click', e => {
            const head = e.target.closest('.section-head');
            if (head) {
                const a = head.dataset.area;
                ui.collapsed = ui.collapsed.includes(a) ? ui.collapsed.filter(x => x !== a) : [...ui.collapsed, a];
                render();
                return;
            }
            const hit = e.target.closest('[data-id]');
            if (hit) setCursor(hit.dataset.id);
        });
        $('selector-list').addEventListener('dblclick', e => {
            const hit = e.target.closest('[data-id]');
            if (hit) { setCursor(hit.dataset.id); use(false); }
        });

        $('selector-preview').addEventListener('click', e => {
            const action = e.target.closest('[data-action]')?.dataset.action;
            if (!action) return;
            if (action === 'use') use(false);
            else if (action === 'start') use(true);
            else if (action === 'copy') navigator.clipboard?.writeText(cursorId).catch(() => {});
            else if (action === 'fav') {
                favs.has(cursorId) ? favs.delete(cursorId) : favs.add(cursorId);
                save('favs', [...favs]); render();
            } else if (action === 'run-clear') { delete runs[cursorId]; save('runs', runs); render(); }
            else recordRun(cursorId, action === 'run-success' ? 'success' : 'error');
        });

        $('selector-filter-toggle').addEventListener('click', () => $('selector-facets').classList.toggle('open'));

        document.addEventListener('keydown', e => {
            if (!isOpen()) return;
            if (e.key === 'Escape') { close(); return; }
            const inSearch = e.target.id === 'scenario-search-input';
            if (e.key === '/' && !inSearch) { e.preventDefault(); $('scenario-search-input').focus(); return; }
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                if (!visible.length) return;
                e.preventDefault();
                const at = visible.indexOf(cursorId);
                const next = Math.min(visible.length - 1, Math.max(0, at + (e.key === 'ArrowDown' ? 1 : -1)));
                // open the section if the target is inside a collapsed one
                const area = byId.get(visible[next]).area;
                if (ui.collapsed.includes(area)) { ui.collapsed = ui.collapsed.filter(a => a !== area); render(); }
                setCursor(visible[next], true);
            } else if (e.key === 'Enter' && (inSearch || e.target.classList.contains('chip'))) {
                e.preventDefault();
                if (e.target.dataset?.id) setCursor(e.target.dataset.id);
                use(false);
            }
        });
    }

    return {
        init(callbacks) { host = callbacks; bind(); },
        load: index,
        open, close, step, position, recordRun,
        has: id => byId.has(id)
    };
})();
