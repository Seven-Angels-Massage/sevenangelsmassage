/**
 * Seven Angels Massage - DNSSEC monitor scheduler (v1.0)
 * Use in a SEPARATE private standalone Google Apps Script project.
 * Script property GITHUB_TOKEN: repo-scoped fine-grained PAT, Actions R/W.
 * Run testConnection(), testDispatch(), installScheduler(), in that order.
 * Never deploy as a web app. The Python workflow is strictly read-only.
 */
const CONFIG = Object.freeze({
  repo: 'Seven-Angels-Massage/sevenangelsmassage',
  workflowId: 438668924,
  workflowPath: '.github/workflows/dnssec-monitor.yml',
  workflowName: 'SAM DNSSEC Key Monitor',
  ref: 'main',
  apiVersion: '2026-03-10',
  intervalMinutes: 1,
  recentWindowMs: 285000,
  attemptCooldownMs: 45000,
  handler: 'scheduledDnssecCheck'
});

function properties_() {
  return PropertiesService.getScriptProperties();
}

function workflowPath_() {
  return '/actions/workflows/' + CONFIG.workflowId;
}

function numericProperty_(key) {
  const value = Number(properties_().getProperty(key) || '0');
  if (!Number.isFinite(value) || value < 0) {
    throw new Error('Invalid scheduler state: ' + key);
  }
  return value;
}

function apiRequest_(path, method, payload) {
  const p = properties_();
  const now = Date.now();
  if (numericProperty_('BACKOFF_UNTIL_MS') > now) {
    throw new Error('GitHub API backoff is active.');
  }
  const token = (p.getProperty('GITHUB_TOKEN') || '').trim();
  if (!token) throw new Error('Set GITHUB_TOKEN in Script Properties.');
  const options = {
    method: method,
    headers: {
      Authorization: 'Bearer ' + token,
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
    // Underlying exception could include sensitive request information.
    throw new Error('GitHub request failed; no immediate retry.');
  }
  const status = response.getResponseCode();
  const body = response.getContentText();
  if (status === 403 || status === 429) {
    applySchedulerRateLimit_(p, status, response.getAllHeaders(), body);
  }
  return { status: status, body: body };
}

function json_(body, label) {
  try { return JSON.parse(body); }
  catch (_) { throw new Error('Invalid ' + label + ' JSON; dispatch withheld.'); }
}

function recentRuns_() {
  const r = apiRequest_(workflowPath_() + '/runs?branch=main&per_page=20', 'get');
  if (r.status !== 200) throw new Error('Run history request failed: HTTP ' + r.status);
  const data = json_(r.body, 'run history');
  if (!data || !Array.isArray(data.workflow_runs)) {
    throw new Error('Unexpected run history; dispatch withheld.');
  }
  // PR/branch previews are not production monitor observations.
  const allowed = ['push', 'schedule', 'workflow_dispatch'];
  const runs = data.workflow_runs.filter(w => w && w.head_branch === CONFIG.ref && allowed.includes(w.event));
  if (runs.some(w => w.workflow_id !== CONFIG.workflowId || typeof w.status !== 'string' ||
      !Number.isFinite(Date.parse(w.created_at)))) {
    throw new Error('Unexpected production run metadata; dispatch withheld.');
  }
  return runs;
}

// Authenticated GETs only. Does not verify permission to POST a dispatch.
function testConnection() {
  const r = apiRequest_(workflowPath_(), 'get');
  if (r.status !== 200) throw new Error('Workflow lookup failed: HTTP ' + r.status);
  const w = json_(r.body, 'workflow');
  if (!w || w.id !== CONFIG.workflowId || w.path !== CONFIG.workflowPath ||
      w.name !== CONFIG.workflowName || w.state !== 'active') {
    throw new Error('Expected active SAM DNSSEC workflow was not found.');
  }
  const runs = recentRuns_();
  console.log('Connection OK: ' + CONFIG.workflowName + '; active; ' +
    runs.length + ' recent production run(s). No dispatch.');
  if (runs.length) {
    const latest = runs.slice().sort((a,b) => Date.parse(b.created_at)-Date.parse(a.created_at))[0];
    console.log('Latest production run: ' + latest.id + '; ' + latest.event + '; ' +
      latest.status + '; ' + (latest.conclusion || 'pending') + '; ' + latest.created_at);
  }
}

// One actual read-only production monitor run; normal alert policy applies.
function testDispatch() { dispatch_(false); }
function scheduledDnssecCheck() { dispatch_(true); }

function dispatch_(automatic) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(500)) { console.log('Skipped: another scheduler tick is active.'); return; }
  try {
    const p = properties_();
    const now = Date.now();
    if (numericProperty_('BACKOFF_UNTIL_MS') > now) {
      console.log('Skipped: GitHub API backoff is active.'); return;
    }
    if (numericProperty_('LAST_DISPATCH_ATTEMPT_MS') + CONFIG.attemptCooldownMs > now) {
      console.log('Skipped: recent dispatch attempt.'); return;
    }
    const runs = recentRuns_();
    const blockingRun = recoverQueue_(runs, now, automatic);
    if (blockingRun) {
      reportBlockedDnssecQueue_(p, blockingRun, now, automatic);
      return;
    }
    if (p.getProperty('DNSSEC_QUEUE_ALERT_RUN_ID')) p.deleteProperty('DNSSEC_QUEUE_ALERT_RUN_ID');
    // Include completed main-push runs; unlike the AAAA workflow, they execute
    // the real monitor. Avoid duplicating a recent native cron or manual run.
    if (automatic && runs.some(w => w.conclusion === 'success' &&
        now - Date.parse(w.created_at) < CONFIG.recentWindowMs)) {
      console.log('Skipped: recent production DNSSEC run.'); return;
    }
    // Persist BEFORE POST: a lost response may still have queued the run.
    p.setProperty('LAST_DISPATCH_ATTEMPT_MS', String(Date.now()));
    const r = apiRequest_(workflowPath_() + '/dispatches', 'post', { ref: CONFIG.ref });
    if (r.status !== 200 && r.status !== 204) {
      throw new Error('GitHub dispatch rejected: HTTP ' + r.status);
    }
    p.setProperty('LAST_ACCEPTED_DISPATCH_MS', String(Date.now()));
    let id = '';
    if (r.status === 200) {
      try { id = String(JSON.parse(r.body).workflow_run_id || ''); } catch (_) {}
    }
    console.log('GitHub accepted ' + (automatic ? 'scheduled' : 'test') +
      ' DNSSEC dispatch; HTTP ' + r.status + (/^\d+$/.test(id) ? '; run ID=' + id : '') +
      '. Acceptance is not proof of completion.');
  } finally { lock.releaseLock(); }
}

function schedulerTriggers_() {
  return ScriptApp.getProjectTriggers().filter(t => t.getHandlerFunction() === CONFIG.handler);
}

function installScheduler() {
  testConnection();
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    // Create replacement first; delete only our own previous triggers.
    const old = schedulerTriggers_();
    const created = ScriptApp.newTrigger(CONFIG.handler).timeBased()
      .everyMinutes(CONFIG.intervalMinutes).create();
    old.forEach(t => {
      if (t.getUniqueId() !== created.getUniqueId()) ScriptApp.deleteTrigger(t);
    });
    const count = schedulerTriggers_().length;
    if (count !== 1) throw new Error('Expected exactly one DNSSEC trigger; inspect Triggers.');
    console.log('Installed one one-minute DNSSEC scheduler; healthy observations retain a five-minute cadence.');
  } finally { lock.releaseLock(); }
}

function stopScheduler() {
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    schedulerTriggers_().forEach(t => ScriptApp.deleteTrigger(t));
    console.log('DNSSEC GAS scheduler stopped. Native GitHub cron remains configured.');
  } finally { lock.releaseLock(); }
}

function showSchedulerStatus() {
  function iso(key) {
    const ms = numericProperty_(key);
    return ms ? new Date(ms).toISOString() : 'none';
  }
  console.log(JSON.stringify({
    handler: CONFIG.handler,
    configuredIntervalMinutes: CONFIG.intervalMinutes,
    installedTriggersForCurrentAccount: schedulerTriggers_().length,
    lastDispatchAttemptUTC: iso('LAST_DISPATCH_ATTEMPT_MS'),
    lastAcceptedDispatchUTC: iso('LAST_ACCEPTED_DISPATCH_MS'),
    apiBackoffUntilUTC: iso('BACKOFF_UNTIL_MS')
  }, null, 2));
}
function reportBlockedDnssecQueue_(properties, run, now, automatic) {
  const id = String(run.id || '');
  const age = now - Date.parse(run.created_at);
  console.log('Skipped: DNSSEC run #' + run.run_number + ' is ' + run.status + '.');
  if (automatic && /^\d+$/.test(id) && Number.isFinite(age) && age >= 5 * 60 * 1000 &&
      properties.getProperty('DNSSEC_QUEUE_ALERT_RUN_ID') !== id) {
    properties.setProperty('DNSSEC_QUEUE_ALERT_RUN_ID', id);
    throw new Error('SAM DNSSEC dispatch has been blocked for at least five minutes. Run: https://github.com/' +
      CONFIG.repo + '/actions/runs/' + id);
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
