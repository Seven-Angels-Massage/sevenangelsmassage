/**
 * SAM independent GitHub Actions scheduler.
 * Copy into a private standalone Google Apps Script project.
 * Set GITHUB_TOKEN as a script property (fine-grained, this repository only,
 * Actions: read and write). Do not commit or log the token.
 * Run testConnection, then installScheduler. Do not deploy a web app.
 */
const CONFIG = Object.freeze({
  // One-minute trial: review daily Apps Script runtime and runner utilization;
  // revert to 5 if quotas, queueing, or resource usage become a concern.
  intervalMinutes: 1,
  repo: 'Seven-Angels-Massage/sevenangelsmassage',
  workflowId: 433965164,
  ref: 'main',
  apiVersion: '2026-03-10'
});

function apiRequest_(path, method, payload) {
  const p = PropertiesService.getScriptProperties();
  const token = p.getProperty('GITHUB_TOKEN');
  if (!token || !token.trim()) throw new Error('Set GITHUB_TOKEN in Script Properties first.');
  const options = {
    method: method,
    headers: {
      Authorization: 'Bearer ' + token.trim(),
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': CONFIG.apiVersion
    },
    followRedirects: false,
    validateHttpsCertificates: true,
    muteHttpExceptions: true
  };
  if (payload !== undefined) {
    options.contentType = 'application/json';
    options.payload = JSON.stringify(payload);
  }
  let response;
  try {
    response = UrlFetchApp.fetch('https://api.github.com/repos/' + CONFIG.repo + path, options);
  } catch (_) {
    // Never expose the underlying exception or Authorization header.
    throw new Error('GitHub request failed; no immediate retry.');
  }
  const status = response.getResponseCode();
  const headers = response.getAllHeaders();
  const lower = {};
  Object.keys(headers).forEach(k => { lower[k.toLowerCase()] = String(headers[k]); });
  if (status === 403 || status === 429) {
    const retry = Number(lower['retry-after']);
    const reset = Number(lower['x-ratelimit-reset']);
    const now = Date.now();
    let until = now + 15 * 60 * 1000;
    if (Number.isFinite(retry) && retry > 0) until = Math.max(until, now + retry * 1000);
    if (lower['x-ratelimit-remaining'] === '0' && Number.isFinite(reset)) {
      until = Math.max(until, reset * 1000 + 5000);
    }
    p.setProperty('BACKOFF_UNTIL_MS', String(until));
  }
  return { status: status, body: response.getContentText() };
}

function workflowPath_() {
  return '/actions/workflows/' + CONFIG.workflowId;
}

function recentRuns_() {
  const result = apiRequest_(workflowPath_() + '/runs?branch=main&per_page=20', 'get');
  if (result.status !== 200) throw new Error('Run history request failed: HTTP ' + result.status);
  let data;
  try { data = JSON.parse(result.body); } catch (_) { throw new Error('Invalid run history JSON.'); }
  if (!Array.isArray(data.workflow_runs)) throw new Error('Unexpected run history; dispatch withheld.');
  return data.workflow_runs;
}

// Read-only. This checks authentication and workflow state, not dispatch rights.
function testConnection() {
  const result = apiRequest_(workflowPath_(), 'get');
  if (result.status !== 200) throw new Error('Workflow lookup failed: HTTP ' + result.status);
  let data;
  try { data = JSON.parse(result.body); } catch (_) { throw new Error('Invalid workflow response.'); }
  if (data.id !== CONFIG.workflowId || data.state !== 'active') {
    throw new Error('Expected active SAM workflow was not found.');
  }
  const runs = recentRuns_();
  console.log('Workflow reachable: ' + data.name + '; state=' + data.state +
    '; recent runs=' + runs.length + '. No DNS changes or dispatch.');
}

// Run once manually for a read-only dispatch test; no automatic mode is requested.
function testDispatch() {
  dispatch_(false);
}

// Time-driven trigger handler. The workflow itself enforces automatic mode,
// global pause, and the pinned START/STOP issue.
function scheduledCheck() {
  dispatch_(true);
}

function dispatch_(automatic) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(500)) { console.log('Skipped: another scheduler tick is active.'); return; }
  try {
    const p = PropertiesService.getScriptProperties();
    const now = Date.now();
    if (Number(p.getProperty('BACKOFF_UNTIL_MS') || '0') > now) {
      console.log('Skipped: API backoff is active.'); return;
    }
    const dispatchCooldownMs = Math.min(90000, CONFIG.intervalMinutes * 45000);
    if (Number(p.getProperty('LAST_DISPATCH_ATTEMPT_MS') || '0') + dispatchCooldownMs > now) {
      console.log('Skipped: recent dispatch attempt.'); return;
    }
    const runs = recentRuns_();
    if (runs.some(r => r.status !== 'completed')) {
      console.log('Skipped: an existing controller workflow is not completed.'); return;
    }
    // Avoid creating a second automatic run immediately after a native cron,
    // issue event, or manual dispatch. Ignore code-push delivery-only runs.
    const recentWindowMs = Math.min(CONFIG.intervalMinutes * 60 * 1000 / 2, 150000);
    if (automatic && runs.some(r => r.event !== 'push' &&
        Number.isFinite(Date.parse(r.created_at)) &&
        now - Date.parse(r.created_at) < recentWindowMs)) {
      console.log('Skipped: controller ran recently.'); return;
    }
    // Persist before POST: an ambiguous network failure may still have queued a run.
    p.setProperty('LAST_DISPATCH_ATTEMPT_MS', String(Date.now()));
    const result = apiRequest_(workflowPath_() + '/dispatches', 'post', {
      ref: CONFIG.ref,
      inputs: { apply: 'false', external_scheduler: automatic ? 'true' : 'false' }
    });
    if (result.status !== 200 && result.status !== 204) {
      throw new Error('GitHub dispatch rejected: HTTP ' + result.status);
    }
    let id = '';
    if (result.status === 200) {
      try { id = String(JSON.parse(result.body).workflow_run_id || ''); } catch (_) {}
    }
    console.log('GitHub accepted ' + (automatic ? 'automatic' : 'observe-only') +
      ' dispatch' + (id && /^\d+$/.test(id) ? '; run ID=' + id : '') +
      '. Acceptance is not proof of completion.');
  } finally {
    lock.releaseLock();
  }
}

function installScheduler() {
  if ([1, 5, 10, 15, 30].indexOf(CONFIG.intervalMinutes) === -1) {
    throw new Error('Unsupported Apps Script interval.');
  }
  testConnection();
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    const old = ScriptApp.getProjectTriggers().filter(t => t.getHandlerFunction() === 'scheduledCheck');
    const created = ScriptApp.newTrigger('scheduledCheck')
      .timeBased().everyMinutes(CONFIG.intervalMinutes).create();
    old.forEach(t => {
      if (t.getUniqueId() !== created.getUniqueId()) ScriptApp.deleteTrigger(t);
    });
    console.log('Installed a ' + CONFIG.intervalMinutes + '-minute time-driven trigger.');
  } finally {
    lock.releaseLock();
  }
}

function stopScheduler() {
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    ScriptApp.getProjectTriggers()
      .filter(t => t.getHandlerFunction() === 'scheduledCheck')
      .forEach(t => ScriptApp.deleteTrigger(t));
    console.log('Google scheduler stopped. Native GitHub cron and DNS records unchanged.');
  } finally {
    lock.releaseLock();
  }
}
