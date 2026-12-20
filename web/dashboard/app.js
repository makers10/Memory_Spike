const tokEl = document.getElementById('token');
const refreshBtn = document.getElementById('refreshBtn');
const autoRefreshEl = document.getElementById('autoRefresh');
const deleteHistoryBtn = document.getElementById('deleteHistoryBtn');
const statusBanner = document.getElementById('statusBanner');

const actionDialog = document.getElementById('actionDialog');
const dialogForm = document.getElementById('dialogForm');
const dialogTitle = document.getElementById('dialogTitle');
const dialogMessage = document.getElementById('dialogMessage');
const dialogInputWrap = document.getElementById('dialogInputWrap');
const dialogInputLabel = document.getElementById('dialogInputLabel');
const dialogInput = document.getElementById('dialogInput');
const dialogCancelBtn = document.getElementById('dialogCancelBtn');

let isReadOnlyAPI = true;
let autoTimer = null;
let refreshInFlight = false;
let activeController = null;
let dialogResolve = null;

async function api(path, opts = {}) {
  const token = tokEl.value.trim();
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (token) {
    headers['Authorization'] = 'Bearer ' + token;
  }
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (!res.ok) {
    const raw = await res.text();
    let detail = raw;
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.error === 'string') {
        detail = parsed.error;
      }
    } catch (_) {
      // keep raw text fallback
    }
    const err = new Error(res.status + ' ' + detail);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

function fmtMiB(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) {
    return '-- MiB';
  }
  return (bytes / (1024 * 1024)).toFixed(1) + ' MiB';
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[c]));
}

function setBanner(msg, isError = false) {
  if (!msg) {
    statusBanner.textContent = '';
    statusBanner.setAttribute('role', 'status');
    statusBanner.className = 'status-banner hidden';
    return;
  }
  statusBanner.textContent = msg;
  statusBanner.setAttribute('role', isError ? 'alert' : 'status');
  statusBanner.className = isError ? 'status-banner error' : 'status-banner';
}

function resetSnapshotKPIs() {
  document.getElementById('ramPct').textContent = '--';
  document.getElementById('ramDetail').textContent = '--';
  document.getElementById('swapVal').textContent = '--';
  document.getElementById('cpuVal').textContent = 'CPU: --';
  document.getElementById('procCount').textContent = '--';
}

function resetAllPanels() {
  isReadOnlyAPI = true;
  deleteHistoryBtn.disabled = true;
  document.getElementById('modeBadge').textContent = 'mode: --';
  document.getElementById('selfMem').textContent = '--';
  document.getElementById('selfHealth').textContent = 'Health: --';
  document.getElementById('alertCount').textContent = 'Active Alerts: --';
  document.getElementById('predEval').textContent = '--';
  document.getElementById('predErrDetail').textContent = 'Mean abs err: --';
  resetSnapshotKPIs();
  document.getElementById('alertsBox').textContent = '--';
  document.getElementById('approvalsBox').textContent = '--';
  document.getElementById('auditBox').textContent = '--';
}

function pauseAutoRefresh() {
  if (autoTimer) {
    clearInterval(autoTimer);
    autoTimer = null;
  }
  autoRefreshEl.checked = false;
}

function openDialog({ title, message, inputLabel = '', defaultValue = '' }) {
  return new Promise(resolve => {
    if (dialogResolve) {
      dialogResolve(null);
      dialogResolve = null;
    }
    dialogTitle.textContent = title;
    dialogMessage.textContent = message;
    if (inputLabel) {
      dialogInputLabel.textContent = inputLabel;
      dialogInput.value = defaultValue;
      dialogInputWrap.classList.remove('hidden');
    } else {
      dialogInput.value = '';
      dialogInputWrap.classList.add('hidden');
    }
    dialogResolve = resolve;
    actionDialog.showModal();
    if (inputLabel) {
      dialogInput.focus();
    }
  });
}

dialogCancelBtn.addEventListener('click', () => {
  actionDialog.close('cancel');
});

dialogForm.addEventListener('submit', e => {
  e.preventDefault();
  const hasInput = !dialogInputWrap.classList.contains('hidden');
  const val = hasInput ? dialogInput.value.trim() : true;
  const r = dialogResolve;
  dialogResolve = null;
  actionDialog.close('confirm');
  if (r) {
    r(val || null);
  }
});

actionDialog.addEventListener('close', () => {
  if (dialogResolve) {
    const r = dialogResolve;
    dialogResolve = null;
    r(null);
  }
});

function createActionButton(label, cls, ariaLabel, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = cls;
  btn.textContent = label;
  if (ariaLabel) {
    btn.setAttribute('aria-label', ariaLabel);
  }
  btn.disabled = isReadOnlyAPI;
  btn.addEventListener('click', onClick);
  return btn;
}

async function postAction(path, body, okMsg) {
  try {
    setBanner('Executing action...', false);
    await api(path, { method: 'POST', body: JSON.stringify(body) });
    setBanner(okMsg, false);
    await refreshAll(true);
  } catch (err) {
    setBanner('Action failed: ' + err.message, true);
  }
}

async function refreshAll(preserveBanner = false) {
  if (refreshInFlight) {
    return;
  }
  refreshInFlight = true;
  if (activeController) {
    activeController.abort();
  }
  activeController = new AbortController();
  const { signal } = activeController;

  refreshBtn.disabled = true;
  refreshBtn.textContent = 'Loading...';
  if (!preserveBanner) {
    setBanner('');
  }
  try {
    const [health, snap, alerts, approvals, audit] = await Promise.all([
      api('/api/v1/health', { signal }),
      api('/api/v1/snapshot', { signal }),
      api('/api/v1/alerts', { signal }),
      api('/api/v1/approvals', { signal }),
      api('/api/v1/audit?limit=15', { signal })
    ]);

    isReadOnlyAPI = Boolean(health.api_read_only);
    deleteHistoryBtn.disabled = isReadOnlyAPI;

    document.getElementById('modeBadge').textContent =
      'mode: ' + health.approval_mode + ' | api_ro: ' + health.api_read_only + ' | local_only: ' + health.local_only;
    document.getElementById('selfMem').textContent = fmtMiB(health.self_metrics?.memory_bytes);
    document.getElementById('selfHealth').textContent =
      'Collector healthy: ' + Boolean(health.collector_health?.healthy) + ' | Goroutines: ' + (health.self_metrics?.goroutines ?? 0);

    const pStats = health.prediction_error_stats;
    if (pStats) {
      document.getElementById('predEval').textContent = String(pStats.evaluated_count ?? 0);
      document.getElementById('predErrDetail').textContent =
        'Mean abs err: ' + fmtMiB(pStats.mean_abs_error_bytes);
    } else {
      document.getElementById('predEval').textContent = '--';
      document.getElementById('predErrDetail').textContent = 'Mean abs err: --';
    }

    if (snap && snap.system && snap.system.memory) {
      const m = snap.system.memory;
      const pct = typeof m.memory_pressure_percent === 'number' ? m.memory_pressure_percent.toFixed(1) : '--';
      const cpu = typeof snap.system.cpu_usage_percent === 'number' ? snap.system.cpu_usage_percent.toFixed(1) : '--';
      document.getElementById('ramPct').textContent = pct + '%';
      document.getElementById('ramDetail').textContent = fmtMiB(m.used_ram_bytes) + ' / ' + fmtMiB(m.total_ram_bytes);
      document.getElementById('swapVal').textContent = fmtMiB(m.swap_used_bytes);
      document.getElementById('cpuVal').textContent = 'CPU: ' + cpu + '%';
      document.getElementById('procCount').textContent = String((snap.processes || []).length);
    } else {
      resetSnapshotKPIs();
    }

    const alertsBox = document.getElementById('alertsBox');
    const alertList = alerts.items || [];
    document.getElementById('alertCount').textContent = 'Active Alerts: ' + alertList.length;
    alertsBox.innerHTML = alertList.length === 0
      ? '<span class="muted">No active memory anomalies.</span>'
      : '';
    alertList.forEach(a => {
      const row = document.createElement('div');
      row.className = 'item';
      row.innerHTML = `
        <strong>${esc(a.recommendation?.what_happened)}</strong>
        <div class="muted">Memory: ${esc(a.recommendation?.memory_consumed)} | Baseline: ${esc(a.recommendation?.baseline_comparison)}</div>
        <div class="muted">Why unusual: ${esc(a.recommendation?.why_considered_unusual)}</div>
        <pre>${esc((a.recommendation?.supporting_evidence || []).join('\n'))}\nUncertain: ${esc((a.recommendation?.what_is_uncertain || []).join('; '))}</pre>`;
      const actBar = document.createElement('div');
      actBar.className = 'item-actions';
      actBar.appendChild(createActionButton(
        'Dismiss Alert',
        'secondary',
        'Dismiss alert ' + a.id,
        async () => {
          const reason = await openDialog({
            title: 'Dismiss Alert',
            message: 'Enter a reason for dismissing alert ' + a.id + ':',
            inputLabel: 'Dismissal reason',
            defaultValue: 'Reviewed by operator'
          });
          if (reason) {
            postAction('/api/v1/alerts/' + encodeURIComponent(a.id) + '/dismiss', { reason }, 'Alert dismissed.');
          }
        }
      ));
      row.appendChild(actBar);
      alertsBox.appendChild(row);
    });

    const approvalsBox = document.getElementById('approvalsBox');
    const propList = approvals.items || [];
    approvalsBox.innerHTML = propList.length === 0
      ? '<span class="muted">No pending or approved proposals.</span>'
      : '';
    propList.forEach(p => {
      const status = p.status || 'pending';
      const isPending = status === 'pending';
      const isApproved = status === 'approved';
      const modeLabel = p.read_only ? 'read-only' : 'impactful';
      const row = document.createElement('div');
      row.className = 'item';
      row.innerHTML = `
        <strong>${esc(p.summary)}</strong> (PID ${esc(p.target_process?.pid)} - ${esc(p.target_process?.name)})
        <div class="muted">Status: ${esc(status)} | Action: ${esc(p.action_kind)} (${esc(modeLabel)}) | Expires: ${esc(p.expires_at)}</div>
        <div class="muted">Impact: ${esc(p.expected_impact)} | Risks: ${esc(p.possible_risks)}</div>`;
      const actBar = document.createElement('div');
      actBar.className = 'item-actions';
      const approveBtn = createActionButton('Approve', '', 'Approve proposal ' + p.proposal_id, () => {
        const msg = p.read_only
          ? 'Proposal approved. Click Execute Approved to run read-only action.'
          : 'Proposal approved. Review details and click Execute Approved.';
        postAction('/api/v1/approvals/' + encodeURIComponent(p.proposal_id) + '/decide',
          { status: 'approved', approved_by: 'dashboard-operator', reason: 'Explicit UI approval' },
          msg);
      });
      approveBtn.disabled = isReadOnlyAPI || !isPending;
      const rejectBtn = createActionButton('Reject', 'secondary', 'Reject proposal ' + p.proposal_id, () => {
        postAction('/api/v1/approvals/' + encodeURIComponent(p.proposal_id) + '/decide',
          { status: 'rejected', approved_by: 'dashboard-operator', reason: 'Rejected via UI' },
          'Proposal rejected.');
      });
      rejectBtn.disabled = isReadOnlyAPI || !isPending;
      const execBtn = createActionButton('Execute Approved', 'secondary', 'Execute approved proposal ' + p.proposal_id, () => {
        postAction('/api/v1/approvals/' + encodeURIComponent(p.proposal_id) + '/execute', {}, 'Approved action executed.');
      });
      execBtn.disabled = isReadOnlyAPI || !isApproved;
      actBar.appendChild(approveBtn);
      actBar.appendChild(rejectBtn);
      actBar.appendChild(execBtn);
      row.appendChild(actBar);
      approvalsBox.appendChild(row);
    });

    const auditBox = document.getElementById('auditBox');
    const auditList = audit.items || [];
    auditBox.innerHTML = auditList.length === 0
      ? '<span class="muted">No audit entries recorded yet.</span>'
      : auditList.map(e => `<div class="item"><code>${esc(e.timestamp)}</code> <strong>${esc(e.type)}</strong> (${esc(e.actor)}): ${esc(e.summary)}</div>`).join('');
  } catch (err) {
    if (err.name === 'AbortError') {
      return;
    }
    const status = err.status || 0;
    if (status === 401 || status === 403 || status === 429 || status >= 500 || err instanceof TypeError) {
      pauseAutoRefresh();
    }
    setBanner('API error: ' + err.message, true);
    resetAllPanels();
  } finally {
    refreshInFlight = false;
    activeController = null;
    refreshBtn.disabled = false;
    refreshBtn.textContent = 'Refresh';
  }
}

tokEl.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    e.preventDefault();
    refreshAll(false);
  }
});

autoRefreshEl.addEventListener('change', () => {
  if (autoTimer) {
    clearInterval(autoTimer);
    autoTimer = null;
  }
  if (autoRefreshEl.checked) {
    refreshAll(false);
    autoTimer = setInterval(() => refreshAll(true), 10000);
  }
});

refreshBtn.addEventListener('click', () => refreshAll(false));
deleteHistoryBtn.addEventListener('click', async () => {
  const confirmed = await openDialog({
    title: 'Delete Stored History',
    message: 'Delete all stored metrics, baselines, and incident history? Append-only audit log entries are preserved.'
  });
  if (confirmed) {
    postAction('/api/v1/history/delete', { confirm: true, actor: 'dashboard-operator' }, 'Stored history deleted.');
  }
});
