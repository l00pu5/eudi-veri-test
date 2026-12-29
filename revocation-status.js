/*
 * Shows the revocation details of /api/presentation/status in the same way on
 * index.html, login-success.html and error.html.
 */
const RevocationStatus = (() => {
    'use strict';

    // level: ok = checked and valid, warn = no check took place, error = not valid
    const STATES = {
        VALID: { level: 'ok', label: 'Valid', text: 'Checked against the status list, not revoked' },
        INVALID: { level: 'error', label: 'Revoked', text: 'The status list marks this credential as revoked' },
        SUSPENDED: { level: 'error', label: 'Suspended', text: 'The status list marks this credential as suspended' },
        CHECK_FAILED: { level: 'error', label: 'Check failed', text: 'The status could not be determined' },
        NOT_PRESENT: { level: 'warn', label: 'Not checked', text: 'The credential contains no status list reference' },
        OFFLINE_SKIPPED: { level: 'warn', label: 'Not checked', text: 'The status list was not available, check skipped' },
        NOT_CHECKED: { level: 'warn', label: 'Not checked', text: 'The verifier does not check the status of ISO mdoc credentials' }
    };

    function describe(detail) {
        const known = Object.hasOwn(STATES, detail.status) ? STATES[detail.status] : null;
        const state = known || { level: 'error', label: String(detail.status), text: 'Unknown status value' };
        return { ...state, text: detail.error ? `${state.text}: ${detail.error}` : state.text };
    }

    // One entry per presented credential; several credentials for one ID get a number.
    function list(details) {
        const all = Array.isArray(details) ? details : [];
        const seen = {};
        return all.map(detail => {
            const id = String(detail.credentialId ?? '-');
            seen[id] = (seen[id] || 0) + 1;
            const several = all.filter(d => String(d.credentialId ?? '-') === id).length > 1;
            return { ...describe(detail), credential: several ? `${id} #${seen[id]}` : id, uri: detail.uri, idx: detail.idx };
        });
    }

    function cell(tr, text, className) {
        const td = document.createElement('td');
        if (className) td.className = className;
        td.textContent = text;
        tr.appendChild(td);
        return td;
    }

    // Fills a table body with the columns Credential, Status and Status List.
    function renderRows(tbody, details) {
        tbody.innerHTML = '';
        const entries = list(details);
        if (entries.length === 0) {
            cell(tbody.appendChild(document.createElement('tr')), 'The server reported no revocation result').colSpan = 3;
            return;
        }
        entries.forEach(entry => {
            const tr = tbody.appendChild(document.createElement('tr'));
            cell(tr, entry.credential, 'mono-small');

            const status = cell(tr, '');
            const badge = document.createElement('span');
            badge.className = `badge badge-${entry.level}`;
            badge.textContent = entry.label;
            status.append(badge, ` ${entry.text}`);

            cell(tr, entry.uri ? `${entry.uri} (index ${entry.idx})` : '-', 'mono-small');
        });
    }

    return { list, renderRows };
})();
