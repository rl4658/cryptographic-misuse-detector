/* =================================================
   CryptoScan · app.js
   SSE client, UI logic, finding renderer
   ================================================= */

(function () {
  'use strict';

  /* ── DOM refs ── */
  const $ = id => document.getElementById(id);

  const urlInput     = $('url-input');
  const urlWrap      = $('url-input-wrap');
  const urlError     = $('url-error');
  const scanBtn      = $('scan-btn');
  const cancelBtn    = $('cancel-btn');
  const progressSec  = $('progress-section');
  const progressMsg  = $('progress-msg');
  const resultsSec   = $('results-section');
  const metricsSec   = $('metrics-section');
  const metricsBody  = $('metrics-body');
  const semgrepList  = $('semgrep-list');
  const llmList      = $('llm-list');
  const semgrepCount = $('semgrep-count');
  const llmCount     = $('llm-count');
  const doneBadge    = $('done-badge');
  const toastBox     = $('toast-container');
  const sysText      = $('sys-text');
  const pulseDot     = document.querySelector('.pulse-dot');

  /* ── State ── */
  let controller = null;
  let sgCount = 0, llmCnt = 0;

  /* ── URL helpers ── */
  const GH_RE = /^https?:\/\/github\.com\/[\w.\-]+\/[\w.\-]+(\.git)?(\/.*)?$/;

  function fullUrl() {
    const v = urlInput.value.trim();
    if (v.startsWith('http')) return v;
    return v ? 'https://github.com/' + v : '';
  }

  function validateUrl() {
    const u = fullUrl();
    if (!u) {
      setUrlErr('Enter a GitHub repository URL.');
      return false;
    }
    if (!GH_RE.test(u)) {
      setUrlErr('Must be a valid GitHub URL: https://github.com/owner/repo');
      return false;
    }
    clearUrlErr();
    return true;
  }

  function setUrlErr(msg) {
    urlError.textContent = '\u26A0 ' + msg;
    urlError.hidden = false;
    urlWrap.style.borderColor = 'var(--crit)';
    urlWrap.style.boxShadow   = '0 0 0 3px rgba(255,68,68,.08)';
  }

  function clearUrlErr() {
    urlError.hidden = true;
    urlWrap.style.borderColor = '';
    urlWrap.style.boxShadow   = '';
  }

  /* ── Mode ── */
  function getMode() {
    const r = document.querySelector('input[name="mode"]:checked');
    return r ? r.value : 'both';
  }

  /* ── UI transitions ── */
  function setScanning(on) {
    scanBtn.disabled  = on;
    cancelBtn.hidden  = !on;
    progressSec.hidden = !on;

    if (on) {
      pulseDot.style.background = 'var(--cyan)';
      pulseDot.style.boxShadow  = '0 0 8px var(--cyan)';
      sysText.textContent = 'SCANNING';
    } else {
      pulseDot.style.background = '';
      pulseDot.style.boxShadow  = '';
      sysText.textContent = 'READY';
    }
  }

  function resetResults() {
    resultsSec.hidden = true;
    metricsSec.hidden = true;
    doneBadge.hidden  = true;
    metricsBody.innerHTML = '';
    semgrepList.innerHTML = '<div class="no-findings">awaiting scan\u2026</div>';
    llmList.innerHTML     = '<div class="no-findings">awaiting scan\u2026</div>';
    sgCount = 0;
    llmCnt  = 0;
    semgrepCount.textContent = '0';
    llmCount.textContent     = '0';
    semgrepCount.classList.remove('has-findings');
    llmCount.classList.remove('has-findings');
  }

  /* ── Finding card ── */
  const SEV_SHORT = { CRITICAL: 'CRIT', HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW' };

  const VULN_LABELS = {
    hardcoded_key:           'Hardcoded Key',
    hardcoded_credential:    'Hardcoded Credential',
    weak_algorithm:          'Weak Algorithm',
    ecb_mode:                'ECB Mode',
    iv_reuse:                'IV Reuse',
    insecure_random:         'Insecure Random',
    insufficient_key_length: 'Weak Key Length',
  };

  function vtypeLabel(t) {
    return VULN_LABELS[t] || (t ? t.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()) : 'Unknown');
  }

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g,  '&amp;')
      .replace(/</g,  '&lt;')
      .replace(/>/g,  '&gt;')
      .replace(/"/g,  '&quot;');
  }

  function shortPath(p) {
    const parts = String(p || '').replace(/\\/g, '/').split('/');
    return parts.length > 3 ? '\u2026/' + parts.slice(-3).join('/') : (p || '');
  }

  function buildCard(f) {
    const sev   = (f.severity || 'MEDIUM').toUpperCase();
    const label = SEV_SHORT[sev] || sev;
    const path  = shortPath(f.file || '');
    const line  = f.line || 0;

    const div = document.createElement('div');
    div.className = 'finding-card';
    div.innerHTML = `
      <div class="fc-top">
        <span class="sev-badge sev-${esc(sev)}">${label}</span>
        <span class="vtype-chip">${esc(vtypeLabel(f.vuln_type))}</span>
        ${f.cwe_id ? `<span class="cwe-chip">${esc(f.cwe_id)}</span>` : ''}
      </div>
      <div class="fc-file">${esc(path)}<span class="ln">:${line}</span></div>
      ${f.description   ? `<div class="fc-desc">${esc(f.description)}</div>` : ''}
      ${f.vulnerable_code ? `<div class="fc-code">${esc(f.vulnerable_code)}</div>` : ''}
      ${f.remediation ? `
        <button class="fc-fix-btn" type="button" aria-expanded="false">
          <span class="fc-arrow">\u25B6</span><span>FIX</span>
        </button>
        <div class="fc-fix-body" hidden>${esc(f.remediation)}</div>
      ` : ''}
    `;

    const fixBtn = div.querySelector('.fc-fix-btn');
    if (fixBtn) {
      fixBtn.addEventListener('click', () => {
        const body  = fixBtn.nextElementSibling;
        const arrow = fixBtn.querySelector('.fc-arrow');
        const open  = !body.hidden;
        body.hidden = open;
        arrow.classList.toggle('open', !open);
        fixBtn.setAttribute('aria-expanded', String(!open));
      });
    }

    return div;
  }

  function appendFinding(f) {
    resultsSec.hidden = false;
    const card = buildCard(f);

    if (f.tool === 'semgrep') {
      const empty = semgrepList.querySelector('.no-findings');
      if (empty) empty.remove();
      semgrepList.appendChild(card);
      sgCount++;
      semgrepCount.textContent = sgCount;
      semgrepCount.classList.add('has-findings');
    } else {
      const empty = llmList.querySelector('.no-findings');
      if (empty) empty.remove();
      llmList.appendChild(card);
      llmCnt++;
      llmCount.textContent = llmCnt;
      llmCount.classList.add('has-findings');
    }
  }

  /* ── Metrics renderer ── */
  function renderMetrics(d) {
    metricsSec.hidden = false;
    const llm = d.llm || {total: 0, unique: 0};
    const sg  = d.semgrep || {total: 0, unique: 0};

    function panelHtml(m, label, ico, color) {
      return `
        <div class="metric-panel">
          <div class="mp-title">
            <span class="mp-ico" style="color:${color}">${ico}</span>${label}
          </div>
          <table class="m-table">
            <thead>
              <tr><th>Metric</th><th>Count</th></tr>
            </thead>
            <tbody>
              <tr>
                <td>Total Findings</td>
                <td><span class="mv c">${m.total}</span></td>
              </tr>
              <tr>
                <td>Unique to Tool</td>
                <td><span class="mv c">${m.unique}</span></td>
              </tr>
            </tbody>
          </table>
        </div>`;
    }

    metricsBody.innerHTML = `
      <div class="agreement-row" style="margin-bottom:1rem; padding:1.25rem; background:rgba(0,0,0,0.2); border:1px solid rgba(255,255,255,0.1); border-radius:6px;">
        <div style="font-weight:600; margin-bottom:0.5rem; color:var(--cyan)">Evaluation Conclusion</div>
        <div style="color:rgba(255,255,255,0.8); line-height:1.4">${esc(d.conclusion || 'Comparison complete.')}</div>
      </div>
      <div class="agreement-row">
        <span class="agree-num">${d.agreement ?? 0}</span>
        <span>findings agreed upon by both tools&nbsp;&mdash; same file&nbsp;+&nbsp;vuln type</span>
      </div>
      <div class="metrics-panels">
        ${panelHtml(sg,  'SEMGREP',       '&#x2B21;', 'var(--cyan)')}
        ${panelHtml(llm, 'LLM&nbsp;(' + (d.llm_engine || 'GEMINI') + ')', '&#x25C8;', 'var(--green)')}
      </div>
    `;
  }

  /* ── Toast ── */
  function showToast(msg, ms) {
    ms = ms || 7000;
    const t = document.createElement('div');
    t.className = 'toast';
    t.innerHTML = `<span class="toast-lbl">ERR:</span><span>${esc(msg)}</span>`;
    toastBox.appendChild(t);
    setTimeout(() => {
      t.classList.add('toast-out');
      setTimeout(() => t.remove(), 280);
    }, ms);
  }

  /* ── SSE event handler ── */
  function handleEvent(ev) {
    switch (ev.type) {
      case 'progress': progressMsg.textContent = ev.message || ''; break;
      case 'finding':  appendFinding(ev); break;
      case 'metrics':  renderMetrics(ev); break;
      case 'done':     doneBadge.hidden = false; break;
      case 'error':    showToast(ev.message || 'Scan error'); break;
    }
  }

  /* ── Scan ── */
  async function startScan() {
    if (!validateUrl()) return;

    resetResults();
    setScanning(true);

    controller = new AbortController();
    const url  = fullUrl();
    const mode = getMode();

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ github_url: url, mode }),
        signal: controller.signal,
      });

      if (!res.ok) {
        throw new Error('Server responded ' + res.status + ': ' + res.statusText);
      }

      const reader  = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buf += decoder.decode(value, { stream: true });
        const lines = buf.split('\n');
        buf = lines.pop(); // keep incomplete line

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const raw = line.slice(6).trim();
          if (!raw) continue;
          try { handleEvent(JSON.parse(raw)); }
          catch (e) { /* ignore malformed frames */ }
        }
      }

    } catch (err) {
      if (err.name !== 'AbortError') {
        showToast(err.message);
      } else {
        progressMsg.textContent = 'Scan aborted.';
      }
    } finally {
      setScanning(false);
      controller = null;
    }
  }

  function cancelScan() {
    if (controller) controller.abort();
  }

  /* ── Wire up events ── */
  scanBtn.addEventListener('click', startScan);
  cancelBtn.addEventListener('click', cancelScan);

  urlInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') startScan();
  });

  urlInput.addEventListener('input', () => {
    if (!urlError.hidden) clearUrlErr();
  });

  /* Smart paste: strip github.com prefix so input stays as owner/repo */
  urlInput.addEventListener('paste', e => {
    const text = e.clipboardData.getData('text').trim();
    if (text.startsWith('https://github.com/')) {
      e.preventDefault();
      urlInput.value = text
        .replace('https://github.com/', '')
        .replace(/\.git$/, '');
      clearUrlErr();
    }
  });

})();
