/**
 * SAM independent GitHub Actions scheduler.
 * Copy into a private standalone Google Apps Script project.
 * Set GITHUB_TOKEN as a script property (fine-grained, this repository only,
 * Actions: read and write). Do not commit or log the token.
 * Run testConnection, then installScheduler. Do not deploy a web app.
 */
const CONFIG = Object.freeze({
  intervalMinutes: 1,
  repo: 'Seven-Angels-Massage/sevenangelsmassage',
  workflowId: 433965164,
  ref: 'main',
  apiVersion: '2026-03-10'
});

function apiRequest_(path, method, payload) {
  const p = PropertiesService.getScriptProperties();
  if (Number(p.getProperty('BACKOFF_UNTIL_MS') || '0') > Date.now()) {
    throw new Error('GitHub API backoff is active.');
  }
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
  const body = response.getContentText();
  if (status === 403 || status === 429) {
    applySchedulerRateLimit_(p, status, response.getAllHeaders(), body);
  }
  return { status: status, body: body };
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
    const blockingRun = recoverQueue_(runs, now, automatic);
    if (blockingRun) {
      reportBlockedApexQueue_(p, blockingRun, now, automatic);
      return;
    }
    if (p.getProperty('APEX_QUEUE_ALERT_RUN_ID')) p.deleteProperty('APEX_QUEUE_ALERT_RUN_ID');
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

function reportBlockedApexQueue_(properties, run, now, automatic) {
  const id = String(run.id || '');
  const number = String(run.run_number || '');
  const age = now - Date.parse(run.created_at);
  const label = /^\d+$/.test(number) ? '#' + number : '(unknown number)';
  console.log('Skipped: GitHub controller run ' + label + ' is ' + run.status + '.');
  // Fail a single automatic tick so Apps Script sends its native trigger email.
  if (automatic && /^\d+$/.test(id) && Number.isFinite(age) && age >= 5 * 60 * 1000 &&
      properties.getProperty('APEX_QUEUE_ALERT_RUN_ID') !== id) {
    properties.setProperty('APEX_QUEUE_ALERT_RUN_ID', id);
    throw new Error('SAM Apex DNS scheduled dispatch is blocked by GitHub run ' + label +
      ' for at least five minutes. Run: https://github.com/' + CONFIG.repo + '/actions/runs/' + id);
  }
}

/**
 * A GitHub run can remain queued forever without a job. Check its job list and
 * fresh run status before letting a scheduled tick pass it. Workflow concurrency
 * stays in force, which serializes jobs if GitHub later starts the old run.
 */
function recoverQueue_(runs, now, automatic) {
  return runs.find(run => {
    if (run.status === 'completed') return false;
    const age = now - Date.parse(run.created_at);
    const eligible = automatic && run.workflow_id === CONFIG.workflowId &&
      run.head_branch === CONFIG.ref &&
      (run.event === 'workflow_dispatch' || run.event === 'schedule') &&
      ['queued', 'pending', 'requested'].includes(run.status) &&
      /^\d+$/.test(String(run.id)) &&
      Number.isFinite(age) && age >= 3 * 60 * 1000;
    if (!eligible) return true;

    try {
      if (!stillEmptyQueuedRun_(run)) return true;
      console.warn('Bypassing an unstarted GitHub run #' + run.run_number +
        ' after confirmed stale queue age; allowing a replacement dispatch.');
      return false;
    } catch (_) {
      console.warn('Could not verify the state of a queued GitHub run. Will check again.');
      return true;
    }
  });
}

function stillEmptyQueuedRun_(run) {
  const path = '/actions/runs/' + run.id;
  const jobsResponse = apiRequest_(path + '/jobs?per_page=1&filter=all', 'get');
  if (jobsResponse.status !== 200) return false;
  const jobs = JSON.parse(jobsResponse.body);
  if (jobs.total_count !== 0 || !Array.isArray(jobs.jobs) || jobs.jobs.length !== 0) return false;
  const response = apiRequest_(path, 'get');
  if (response.status !== 200) return false;
  const current = JSON.parse(response.body);
  return current.id === run.id && current.run_number === run.run_number &&
    current.workflow_id === run.workflow_id && current.head_branch === run.head_branch &&
    current.event === run.event && current.created_at === run.created_at &&
    current.status === run.status;
}

/** Honor GitHub's retry guidance without treating a permissions error as throttling. */
function applySchedulerRateLimit_(properties, status, headers, body) {
  if (status !== 403 && status !== 429) return;
  const lower = {};
  Object.keys(headers).forEach(key => { lower[key.toLowerCase()] = String(headers[key]); });
  const retryAfter = lower['retry-after'];
  const exhausted = lower['x-ratelimit-remaining'] === '0';
  if (status !== 429 && !retryAfter && !exhausted && !/rate limit/i.test(body)) return;

  const now = Date.now();
  const last = Number(properties.getProperty('LAST_RATE_LIMIT_MS') || '0');
  const previous = now - last < 15 * 60000
    ? Number(properties.getProperty('RATE_LIMIT_STREAK') || '0') : 0;
  const streak = Math.min((Number.isFinite(previous) && previous > 0 ? previous : 0) + 1, 3);
  let until = now + 60000 * 2 ** (streak - 1);
  if (retryAfter) {
    const seconds = Number(retryAfter);
    const retryTime = Number.isFinite(seconds) && seconds >= 0
      ? now + seconds * 1000 : Date.parse(retryAfter);
    if (Number.isFinite(retryTime)) until = Math.max(until, retryTime);
  }
  const reset = Number(lower['x-ratelimit-reset']);
  if (exhausted && Number.isFinite(reset)) until = Math.max(until, reset * 1000 + 5000);
  properties.setProperties({
    LAST_RATE_LIMIT_MS: String(now),
    RATE_LIMIT_STREAK: String(streak),
    BACKOFF_UNTIL_MS: String(until)
  });
}
