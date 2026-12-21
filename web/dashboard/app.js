const tokEl = document.getElementById('token');
const toggleTokenBtn = document.getElementById('toggleTokenBtn');
const eyeIcon = document.getElementById('eyeIcon');
const eyeOffIcon = document.getElementById('eyeOffIcon');
const refreshBtn = document.getElementById('refreshBtn');
const autoRefreshEl = document.getElementById('autoRefresh');
const deleteHistoryBtn = document.getElementById('deleteHistoryBtn');
const verifyAuditBtn = document.getElementById('verifyAuditBtn');
const auditVerifyStatus = document.getElementById('auditVerifyStatus');
const alertsStatusBadge = document.getElementById('alertsStatusBadge');
const processInspectBox = document.getElementById('processInspectBox');
const statusBanner = document.getElementById('statusBanner');
const connBadge = document.getElementById('connBadge');
const lastUpdatedEl = document.getElementById('lastUpdated');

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
let latestSystemTotalRAM = 0;
let latestAlertsList = [];
let selectedInspectPID = null;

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
    err.detail = detail;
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

function setConnState(label, tone) {
  connBadge.textContent = label;
  connBadge.className = 'badge badge-' + tone;
}

function updateMeter(el, pct) {
  const clamped = typeof pct === 'number' && Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0;
  el.style.width = clamped.toFixed(1) + '%';
  el.classList.remove('warn', 'danger');
  if (clamped >= 85) {
    el.classList.add('danger');
  } else if (clamped >= 70) {
    el.classList.add('warn');
  }
}

function primaryMemoryBytes(proc) {
  const m = proc?.memory || {};
  switch (m.primary_kind) {
    case 'private_bytes': return m.private_bytes ?? 0;
    case 'working_set': return m.working_set_bytes ?? 0;
    case 'rss': return m.rss_bytes ?? 0;
    case 'vms': return m.vms_bytes ?? 0;
    default:
      return m.private_bytes ?? m.working_set_bytes ?? m.rss_bytes ?? m.vms_bytes ?? 0;
  }
}

function inspectProcess(proc, scroll = false) {
  if (!proc) {
    selectedInspectPID = null;
    processInspectBox.classList.add('hidden');
    processInspectBox.innerHTML = '';
    return;
  }
  const id = proc.identity || {};
  selectedInspectPID = id.pid ?? null;
  const m = proc.memory || {};
  const prim = primaryMemoryBytes(proc);
  const sharePct = latestSystemTotalRAM > 0 ? ((prim / latestSystemTotalRAM) * 100).toFixed(1) + '%' : '--';
  const cpu = typeof proc.cpu_percent === 'number' && Number.isFinite(proc.cpu_percent) ? proc.cpu_percent.toFixed(1) + '%' : '--';
  const activeAlert = (latestAlertsList || []).find(a => a.signal?.process?.pid === id.pid);

  let statusNote = 'Steady / No anomaly alert active. High static memory alone does not indicate a leak without sustained monotonic growth above baseline.';
  let statusBadge = '<span class="badge badge-ok">&#10003; Normal / No Active Alert</span>';
  if (activeAlert) {
    statusBadge = '<span class="badge badge-danger">&#9679; Active Anomaly Alert</span>';
    statusNote = esc(activeAlert.recommendation?.why_considered_unusual || activeAlert.recommendation?.what_happened || 'Sustained anomaly detected.');
  }

  let uptimeText = '--';
  if (id.start_time && !String(id.start_time).startsWith('0001-')) {
    const started = new Date(id.start_time);
    if (!Number.isNaN(started.getTime())) {
      const mins = Math.max(0, Math.round((Date.now() - started.getTime()) / 60000));
      uptimeText = mins >= 60 ? Math.floor(mins / 60) + 'h ' + (mins % 60) + 'm' : mins + 'm';
    }
  }

  processInspectBox.classList.remove('hidden');
  processInspectBox.innerHTML = `
    <div class="inspect-head">
      <div>
        <strong>Memory Breakdown: ${esc(id.name || id.app_key)} (PID ${esc(id.pid)}, PPID ${esc(id.ppid)})</strong>
        ${statusBadge}
      </div>
      <button id="closeInspectBtn" type="button" class="secondary icon-btn">Close</button>
    </div>
    <div class="inspect-grid">
      <div class="inspect-stat"><div class="muted">Primary (${esc(m.primary_kind || '--')})</div><strong>${esc(fmtMiB(prim))}</strong> (${esc(sharePct)} of RAM)</div>
      <div class="inspect-stat"><div class="muted">Working Set (OS)</div><strong>${m.working_set_bytes != null ? esc(fmtMiB(m.working_set_bytes)) : '--'}</strong></div>
      <div class="inspect-stat"><div class="muted">Private Bytes (OS)</div><strong>${m.private_bytes != null ? esc(fmtMiB(m.private_bytes)) : '--'}</strong></div>
      <div class="inspect-stat"><div class="muted">RSS / VMS (OS)</div><strong>${m.rss_bytes != null ? esc(fmtMiB(m.rss_bytes)) : '--'} / ${m.vms_bytes != null ? esc(fmtMiB(m.vms_bytes)) : '--'}</strong></div>
      <div class="inspect-stat"><div class="muted">CPU / Uptime</div><strong>${esc(cpu)} / ${esc(uptimeText)}</strong></div>
    </div>
    <div class="muted"><strong>Why this memory is reported:</strong> ${statusNote} Note: OS counters show how much memory is allocated, not internal heap call sites.</div>
  `;
  const closeBtn = document.getElementById('closeInspectBtn');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      inspectProcess(null);
      document.querySelectorAll('tr.selected-row').forEach(r => r.classList.remove('selected-row'));
    });
  }
  if (scroll) {
    processInspectBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

function renderProcessesTable(procs) {
  const box = document.getElementById('processesBox');
  const countBadge = document.getElementById('procTableCount');
  const list = (procs || []).slice().sort((a, b) => primaryMemoryBytes(b) - primaryMemoryBytes(a)).slice(0, 15);
  countBadge.textContent = list.length + ' shown';
  if (list.length === 0) {
    box.innerHTML = '<span class="muted">No process telemetry in latest snapshot.</span>';
    return;
  }
  const rows = list.map((p, idx) => {
    const id = p.identity || {};
    const m = p.memory || {};
    const prim = primaryMemoryBytes(p);
    const cpu = typeof p.cpu_percent === 'number' && Number.isFinite(p.cpu_percent) ? p.cpu_percent.toFixed(1) + '%' : '--';
    const selectedClass = selectedInspectPID === id.pid ? ' class="selected-row"' : '';
    return `<tr${selectedClass}>
      <td class="num">${esc(id.pid)}</td>
      <td><strong>${esc(id.app_key || id.name)}</strong> <span class="muted">(${esc(id.name)})</span></td>
      <td><code>${esc(m.primary_kind || '--')}</code></td>
      <td class="num"><strong>${esc(fmtMiB(prim))}</strong></td>
      <td class="num">${m.working_set_bytes != null ? esc(fmtMiB(m.working_set_bytes)) : '--'}</td>
      <td class="num">${m.rss_bytes != null ? esc(fmtMiB(m.rss_bytes)) : '--'}</td>
      <td class="num">${esc(cpu)}</td>
      <td><button type="button" class="secondary icon-btn inspect-proc-btn" data-idx="${idx}">Check Why</button></td>
    </tr>`;
  }).join('');

  box.innerHTML = `<table>
    <thead>
      <tr>
        <th class="num">PID</th>
        <th>Process</th>
        <th>Primary Metric</th>
        <th class="num">Primary</th>
        <th class="num">Working Set</th>
        <th class="num">RSS</th>
        <th class="num">CPU</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>`;

  box.querySelectorAll('.inspect-proc-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-idx'));
      box.querySelectorAll('tr.selected-row').forEach(r => r.classList.remove('selected-row'));
      const row = btn.closest('tr');
      if (row) {
        row.classList.add('selected-row');
      }
      inspectProcess(list[idx], true);
    });
  });
  if (selectedInspectPID != null) {
    const match = list.find(p => p.identity?.pid === selectedInspectPID);
    if (match) {
      inspectProcess(match);
    }
  }
}

function resetSnapshotKPIs() {
  document.getElementById('ramPct').textContent = '--';
  document.getElementById('ramDetail').textContent = '--';
  document.getElementById('swapVal').textContent = '--';
  document.getElementById('cpuVal').textContent = 'CPU: --';
  document.getElementById('procCount').textContent = '--';
  document.getElementById('procTableCount').textContent = '0 shown';
  updateMeter(document.getElementById('ramBar'), 0);
  updateMeter(document.getElementById('cpuBar'), 0);
}

function resetAllPanels(placeholderMsg = '--') {
  isReadOnlyAPI = true;
  deleteHistoryBtn.disabled = true;
  verifyAuditBtn.disabled = true;
  document.getElementById('modeBadge').textContent = 'mode: --';
  document.getElementById('selfMem').textContent = '--';
  document.getElementById('selfHealth').textContent = 'Collector: --';
  document.getElementById('alertCount').textContent = 'Active Alerts: --';
  document.getElementById('predEval').textContent = '--';
  document.getElementById('predErrDetail').textContent = 'Mean abs err: --';
  alertsStatusBadge.textContent = 'Status: --';
  alertsStatusBadge.className = 'badge';
  auditVerifyStatus.className = 'badge hidden';
  inspectProcess(null);
  resetSnapshotKPIs();
  document.getElementById('processesBox').textContent = placeholderMsg;
  document.getElementById('alertsBox').textContent = placeholderMsg;
  document.getElementById('approvalsBox').textContent = placeholderMsg;
  document.getElementById('auditBox').textContent = placeholderMsg;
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
    setBanner('Action failed: ' + (err.detail || err.message), true);
  }
}

function friendlyErrorMessage(err) {
  const status = err.status || 0;
  if (status === 401) {
    return 'Authentication required: paste the bearer token from data/api.token and click Connect & Refresh.';
  }
  if (status === 429) {
    return 'Rate limit active: too many failed token attempts. Wait 60 seconds, then paste the valid token from data/api.token.';
  }
  if (status === 403) {
    return 'Forbidden: ' + (err.detail || 'API is in read-only mode.');
  }
  if (err instanceof TypeError) {
    return 'Cannot reach MemGuard API at ' + window.location.origin + '. Verify the daemon is running.';
  }
  return 'API error: ' + err.message;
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
  refreshBtn.textContent = 'Connecting...';
  if (!preserveBanner) {
    setBanner('');
  }
  try {
    // Authenticate / probe health first (1 request) so missing/wrong tokens never burn 5x rate-limit quota.
    const health = await api('/api/v1/health', { signal });
    const [snap, alerts, approvals, audit] = await Promise.all([
      api('/api/v1/snapshot', { signal }),
      api('/api/v1/alerts', { signal }),
      api('/api/v1/approvals', { signal }),
      api('/api/v1/audit?limit=15', { signal })
    ]);

    isReadOnlyAPI = Boolean(health.api_read_only);
    deleteHistoryBtn.disabled = isReadOnlyAPI;
    verifyAuditBtn.disabled = false;

    setConnState(isReadOnlyAPI ? 'Connected (Read-Only)' : 'Connected (Assisted)', 'ok');
    lastUpdatedEl.textContent = 'Updated: ' + new Date().toLocaleTimeString();

    document.getElementById('modeBadge').textContent =
      'mode: ' + health.approval_mode + ' | local_only: ' + health.local_only;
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
      latestSystemTotalRAM = typeof m.total_ram_bytes === 'number' ? m.total_ram_bytes : 0;
      const pctNum = typeof m.memory_pressure_percent === 'number' ? m.memory_pressure_percent : 0;
      const cpuNum = typeof snap.system.cpu_usage_percent === 'number' ? snap.system.cpu_usage_percent : 0;
      document.getElementById('ramPct').textContent = pctNum.toFixed(1) + '%';
      document.getElementById('ramDetail').textContent = fmtMiB(m.used_ram_bytes) + ' / ' + fmtMiB(m.total_ram_bytes);
      document.getElementById('swapVal').textContent = fmtMiB(m.swap_used_bytes);
      document.getElementById('cpuVal').textContent = 'CPU: ' + cpuNum.toFixed(1) + '%';
      document.getElementById('procCount').textContent = String((snap.processes || []).length);
      updateMeter(document.getElementById('ramBar'), pctNum);
      updateMeter(document.getElementById('cpuBar'), cpuNum);
    } else {
      latestSystemTotalRAM = 0;
      resetSnapshotKPIs();
      document.getElementById('processesBox').textContent = 'Waiting for first snapshot...';
    }

    const alertsBox = document.getElementById('alertsBox');
    const alertList = alerts.items || [];
    latestAlertsList = alertList;
    if (snap && snap.system && snap.system.memory) {
      renderProcessesTable(snap.processes || []);
    }
    document.getElementById('alertCount').textContent = 'Active Alerts: ' + alertList.length;
    if (alertList.length === 0) {
      alertsStatusBadge.innerHTML = '&#10003; Healthy (0 Alerts)';
      alertsStatusBadge.className = 'badge badge-ok';
      alertsBox.innerHTML = '<span class="badge badge-ok">&#10003; Healthy</span> <span class="muted">No active memory anomalies detected.</span>';
    } else {
      alertsStatusBadge.innerHTML = '&#9679; ' + alertList.length + ' Active Alert(s)';
      alertsStatusBadge.className = 'badge badge-danger';
      alertsBox.innerHTML = '';
    }
    alertList.forEach(a => {
      const row = document.createElement('div');
      row.className = 'item';
      const verdict = a.recommendation?.leak_verdict || 'unknown';
      row.innerHTML = `
        <div class="item-head">
          <span class="badge badge-warn">${esc(verdict)}</span>
          <strong>${esc(a.recommendation?.what_happened)}</strong>
        </div>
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
      ? '<span class="muted">No pending or approved proposals. When an anomaly suggests a diagnostic or restart action, it appears here for Approve &rarr; Execute.</span>'
      : '';
    propList.forEach(p => {
      const status = p.status || 'pending';
      const isPending = status === 'pending';
      const isApproved = status === 'approved';
      const modeLabel = p.read_only ? 'read-only' : 'impactful';
      const row = document.createElement('div');
      row.className = 'item';
      row.innerHTML = `
        <div class="item-head">
          <span class="badge ${isApproved ? 'badge-ok' : 'badge-warn'}">${esc(status)}</span>
          <strong>${esc(p.summary)}</strong> (PID ${esc(p.target_process?.pid)} &ndash; ${esc(p.target_process?.name)})
        </div>
        <div class="muted">Action: ${esc(p.action_kind)} (${esc(modeLabel)}) | Expires: ${esc(p.expires_at)}</div>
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
      : auditList.map(e => `<div class="item"><code>${esc(e.timestamp)}</code> <span class="badge">${esc(e.type)}</span> <strong>${esc(e.actor)}</strong>: ${esc(e.summary)}</div>`).join('');
  } catch (err) {
    if (err.name === 'AbortError') {
      return;
    }
    const status = err.status || 0;
    if (status === 401 || status === 403 || status === 429 || status >= 500 || err instanceof TypeError) {
      pauseAutoRefresh();
    }
    if (status === 429) {
      setConnState('Rate Limited', 'danger');
    } else if (status === 401) {
      setConnState('Token Required', 'warn');
    } else {
      setConnState('Disconnected', 'danger');
    }
    setBanner(friendlyErrorMessage(err), true);
    resetAllPanels('Waiting for valid connection.');
  } finally {
    refreshInFlight = false;
    activeController = null;
    refreshBtn.disabled = false;
    refreshBtn.textContent = 'Connect & Refresh';
  }
}

toggleTokenBtn.addEventListener('click', () => {
  const show = tokEl.type === 'password';
  tokEl.type = show ? 'text' : 'password';
  eyeIcon.classList.toggle('hidden', show);
  eyeOffIcon.classList.toggle('hidden', !show);
  const label = show ? 'Hide bearer token' : 'Show bearer token';
  toggleTokenBtn.setAttribute('aria-label', label);
  toggleTokenBtn.setAttribute('aria-pressed', String(show));
  toggleTokenBtn.title = label;
});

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

verifyAuditBtn.addEventListener('click', async () => {
  verifyAuditBtn.disabled = true;
  auditVerifyStatus.textContent = 'Checking...';
  auditVerifyStatus.className = 'badge badge-warn';
  try {
    setBanner('Verifying audit hash chain...', false);
    const res = await api('/api/v1/audit/verify');
    if (res.valid) {
      auditVerifyStatus.innerHTML = '&#10003; Chain Verified';
      auditVerifyStatus.className = 'badge badge-ok';
      setBanner('Audit log SHA-256 hash chain verified intact.', false);
    } else {
      auditVerifyStatus.innerHTML = '&#10007; Integrity Failed';
      auditVerifyStatus.className = 'badge badge-danger';
      setBanner('Audit integrity check failed.', true);
    }
  } catch (err) {
    auditVerifyStatus.innerHTML = '&#10007; Verify Error';
    auditVerifyStatus.className = 'badge badge-danger';
    setBanner(friendlyErrorMessage(err), true);
  } finally {
    verifyAuditBtn.disabled = false;
  }
});

deleteHistoryBtn.addEventListener('click', async () => {
  const confirmed = await openDialog({
    title: 'Delete Stored History',
    message: 'Delete all stored metrics, baselines, and incident history? Append-only audit log entries are preserved.'
  });
  if (confirmed) {
    postAction('/api/v1/history/delete', { confirm: true, actor: 'dashboard-operator' }, 'Stored history deleted.');
  }
});
