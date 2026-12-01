// ===================== TAB / GROUP SWITCHING =====================

document.querySelectorAll('.group-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.group-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const group = btn.getAttribute('data-group');
    document.querySelectorAll('.tabs').forEach(t => t.classList.toggle('hidden', t.getAttribute('data-group') !== group));
    document.querySelectorAll('.pane').forEach(p => p.classList.add('hidden'));
    const activeTab = document.querySelector(`.tabs[data-group="${group}"] .tab.active`) || document.querySelector(`.tabs[data-group="${group}"] .tab`);
    document.querySelectorAll(`.tabs[data-group="${group}"] .tab`).forEach(t => t.classList.remove('active'));
    activeTab.classList.add('active');
    document.getElementById(activeTab.getAttribute('data-tab')).classList.remove('hidden');
  });
});

document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    const group = tab.closest('.tabs').getAttribute('data-group');
    document.querySelectorAll(`.tabs[data-group="${group}"] .tab`).forEach(t => t.classList.remove('active'));
    tab.classList.add('active');
    document.querySelectorAll(`.pane[data-group="${group}"]`).forEach(p => p.classList.add('hidden'));
    document.getElementById(tab.getAttribute('data-tab')).classList.remove('hidden');
  });
});

// ===================== GLOBAL SECURITY OPERATIONS LOG =====================

const secLogEvents = [];

function logEvent(source, severity, message) {
  const entry = { ts: new Date(), source, severity, message };
  secLogEvents.push(entry);
  const body = document.getElementById('seclog-body');
  const row = document.createElement('div');
  row.className = `seclog-row sev-${severity}`;
  const ts = entry.ts.toLocaleTimeString();
  row.innerHTML = `<span class="ts">${ts}</span><span class="src">[${source}]</span><span class="msg">${message}</span>`;
  body.appendChild(row);
  body.scrollTop = body.scrollHeight;
  document.getElementById('seclog-count').textContent = `${secLogEvents.length} events`;
}

document.getElementById('seclog-toggle').addEventListener('click', () => {
  document.getElementById('seclog-panel').classList.toggle('collapsed');
});
document.getElementById('seclog-clear').addEventListener('click', (e) => {
  e.stopPropagation();
  secLogEvents.length = 0;
  document.getElementById('seclog-body').innerHTML = '';
  document.getElementById('seclog-count').textContent = '0 events';
});

logEvent('SYSTEM', 'good', 'Security operations log initialized. Click this bar to expand/collapse.');

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ===================== PART A: TATA POWER =====================

let SIM_DATA = null;

async function loadThreatData() {
  const res = await fetch('data/tata-sim.json');
  SIM_DATA = await res.json();
  renderTpOverview();
  renderTpControls();
  renderTpThreatsRef();
  renderTpControlsRef();
  renderTpResponse();
  renderTpTimeline();
  renderAttackGraph('tp-sim-sysview', SIM_DATA.nodes, SIM_DATA.edges);
  renderTpPhaseTimeline();
}

function renderTpOverview() {
  const systems = [
    ['Corporate IT', 'Email, collaboration, identity, endpoint and directory services'],
    ['ERP and business applications', 'Finance, procurement, HR, payroll, contracts, asset management'],
    ['Customer service platforms', 'Portal/apps, billing, payments, service requests, contact centre'],
    ['Generation OT', 'DCS, SCADA, HMI, PLCs and plant sensors'],
    ['Grid and distribution OT', 'EMS/DMS, SCADA, RTUs, IEDs and substation communication'],
    ['Data and recovery services', 'Operational databases, document stores, backup and DR'],
    ['Security monitoring', 'Firewalls, EDR, SIEM, vulnerability management, incident records'],
    ['External connectivity', 'Regulators, grid counterparties, payment gateways, vendors, cloud partners']
  ];
  document.getElementById('tp-systems-table').innerHTML =
    '<tr><th>System</th><th>Function</th></tr>' +
    systems.map(s => `<tr><td>${s[0]}</td><td>${s[1]}</td></tr>`).join('');

  const cia = [
    ['SCADA / EMS / DMS', 'High', 'High', 'High'],
    ['DCS / PLC / RTU / IED', 'Medium', 'High', 'High'],
    ['Customer / billing data', 'High', 'High', 'Medium'],
    ['Employee / supplier records', 'High', 'Medium', 'Low'],
    ['Privileged accounts / credentials', 'High', 'High', 'High'],
    ['ERP / finance / procurement', 'High', 'High', 'High'],
    ['Config files / PLC logic / backups', 'High', 'High', 'High'],
    ['Network devices / logs', 'Medium', 'High', 'High']
  ];
  document.getElementById('tp-cia-table').innerHTML =
    '<tr><th>Asset</th><th>C</th><th>I</th><th>A</th></tr>' +
    cia.map(r => `<tr><td>${r[0]}</td><td>${r[1]}</td><td>${r[2]}</td><td>${r[3]}</td></tr>`).join('');
}

function renderTpControls() {
  const el = document.getElementById('tp-controls');
  el.innerHTML = SIM_DATA.controls.map(c =>
    `<label><input type="checkbox" class="tp-control-toggle" data-id="${c.id}"> ${c.name}</label>`
  ).join('');
}

function activeTpControls() {
  return [...document.querySelectorAll('.tp-control-toggle:checked')].map(cb => cb.getAttribute('data-id'));
}

function renderTpPhaseTimeline(currentPhase, results) {
  const el = document.getElementById('tp-phase-timeline');
  el.innerHTML = SIM_DATA.phases.map(p => {
    let cls = 'phase-chip';
    if (results && results[p.n]) cls += results[p.n] === 'blocked' ? ' done-blocked' : ' done-hit';
    else if (currentPhase === p.n) cls += ' active';
    return `<span class="${cls}">${p.n}. ${p.title}</span>`;
  }).join('');
}

function renderTpThreatsRef() {
  document.getElementById('tp-threats-table').innerHTML =
    '<tr><th>ID</th><th>Threat</th><th>Used in phase(s)</th></tr>' +
    SIM_DATA.threats.map(t => `<tr><td>${t.id}</td><td>${t.name}</td><td>${t.usedInPhases.join(', ')}</td></tr>`).join('');
}

function renderTpControlsRef() {
  document.getElementById('tp-controls-ref-table').innerHTML =
    '<tr><th>Control</th><th>Blocks phase</th><th>Effect</th></tr>' +
    SIM_DATA.controls.map(c => `<tr><td>${c.name}</td><td>${c.blocksPhase}${c.mitigatesPhase ? ' (mitigates ' + c.mitigatesPhase + ')' : ''}</td><td>${c.log}</td></tr>`).join('');
}

function renderTpTimeline() {
  const rows = [
    ['3 Oct 2022', 'claimed', 'Hive ransomware group claims initial encryption of Tata Power systems (Hive/Kaspersky reporting — not confirmed by Tata Power on this date).'],
    ['14 Oct 2022', 'confirmed', 'Tata Power discloses to stock exchanges that it experienced a cyber attack impacting some IT systems; precautionary measures taken including restricting access to some servers and the customer/employee portals.'],
    ['24 Oct 2022', 'claimed', 'Hive publishes a leak of alleged exfiltrated employee, supplier and employee-related files on its dark-web site (Hive\'s claim; file authenticity/extent not independently confirmed by Tata Power).']
  ];
  document.getElementById('tp-timeline-table').innerHTML =
    '<tr><th>Date</th><th>Status</th><th>Event</th></tr>' +
    rows.map(r => `<tr><td>${r[0]}</td><td class="${r[1]}">${r[1].toUpperCase()}</td><td>${r[2]}</td></tr>`).join('');
}

// ---- Run-all-loadouts (every 2^n combination of controls) ----

document.getElementById('tp-run-all').addEventListener('click', () => {
  const controls = SIM_DATA.controls;
  const combos = [];
  for (let mask = 0; mask < (1 << controls.length); mask++) {
    const active = controls.filter((c, i) => mask & (1 << i)).map(c => c.id);
    combos.push(active);
  }

  const results = combos.map(active => {
    const outcome = simulateLoadout(active);
    return {
      controlsActive: active,
      outcome: outcome.outcome,
      phaseReached: outcome.phaseReached,
      systemsCompromised: outcome.systemsCompromised,
      estimatedImpact: outcome.estimatedImpact
    };
  });

  const snapshot = { timestamp: new Date().toISOString(), totalLoadouts: results.length, results };
  document.getElementById('tp-snapshot-title').classList.remove('hidden');
  document.getElementById('tp-snapshot').classList.remove('hidden');
  document.getElementById('tp-snapshot').textContent = JSON.stringify(snapshot, null, 2);

  logEvent('ATTACK-SIM', 'good', `Ran ${results.length} control loadouts; snapshot ready for the report appendix.`);
});

function simulateLoadout(activeControlIds) {
  const activeControls = SIM_DATA.controls.filter(c => activeControlIds.includes(c.id));
  const shielded = new Set();
  activeControls.forEach(c => (c.shieldsNodes || []).forEach(n => shielded.add(n)));

  let phaseReached = 0;
  let blockedAtPhase = null;
  const systemsCompromised = new Set();

  for (const phase of SIM_DATA.phases) {
    const blockingControl = phase.blockedBy && activeControlIds.includes(phase.blockedBy)
      ? activeControls.find(c => c.id === phase.blockedBy) : null;
    if (blockingControl) { blockedAtPhase = phase.n; break; }
    phaseReached = phase.n;
    (phase.visitNodes || []).forEach(n => { if (!shielded.has(n)) systemsCompromised.add(n); });
  }

  let outcome, estimatedImpact;
  if (blockedAtPhase) {
    outcome = `Contained at phase ${blockedAtPhase}`;
    estimatedImpact = 'Low — attack intercepted before ransomware deployment';
  } else if (activeControlIds.includes('backups')) {
    outcome = 'Ransomware deployed, mitigated via immutable backups';
    estimatedImpact = 'Medium — service disruption, no ransom paid, no permanent data loss';
  } else {
    outcome = 'Full attack chain succeeded';
    estimatedImpact = 'Critical — data encrypted, records exfiltrated, customer portal offline, ransom/extortion demand active';
  }

  return { outcome, phaseReached, systemsCompromised: [...systemsCompromised], estimatedImpact };
}

// ---- Live phase-by-phase attack-chain simulation ----

let simRunning = false;

function appendSimStep(sev, html) {
  const el = document.createElement('div');
  el.className = `sim-step-row sev-${sev}`;
  el.innerHTML = `<span class="sim-ts">${new Date().toLocaleTimeString()}</span>${html}`;
  document.getElementById('tp-sim-steps').appendChild(el);
  document.getElementById('tp-sim-steps').scrollTop = document.getElementById('tp-sim-steps').scrollHeight;
}

async function runAttackSimulation() {
  if (simRunning) return;
  simRunning = true;
  document.getElementById('tp-sim-play').disabled = true;

  const activeControlIds = activeTpControls();
  const activeControls = SIM_DATA.controls.filter(c => activeControlIds.includes(c.id));
  const shielded = new Set();
  activeControls.forEach(c => (c.shieldsNodes || []).forEach(n => shielded.add(n)));

  graphClearHighlights('tp-sim-sysview');
  document.getElementById('tp-sim-steps').innerHTML = '';
  const results = {};

  logEvent('ATTACK-SIM', 'warn', `Starting 8-phase attack-chain simulation with controls [${activeControlIds.join(', ') || 'none'}].`);
  appendSimStep('warn', `<strong>Starting attack-chain simulation</strong> — active controls: ${activeControlIds.join(', ') || 'none'}`);
  await sleep(400);

  shielded.forEach(n => graphMarkNode('tp-sim-sysview', n, 'shielded'));

  let finished = false;

  for (const phase of SIM_DATA.phases) {
    renderTpPhaseTimeline(phase.n, results);

    const blockingControl = phase.blockedBy && activeControlIds.includes(phase.blockedBy)
      ? activeControls.find(c => c.id === phase.blockedBy) : null;

    (phase.traverseEdges || []).forEach(e => graphMarkEdge('tp-sim-sysview', e, blockingControl ? 'blocked-edge' : 'traversed'));

    if (blockingControl) {
      appendSimStep('blocked', `⛔ <strong>Phase ${phase.n} — ${phase.title}: BLOCKED</strong><br>${blockingControl.name}: ${blockingControl.log}`);
      logEvent('ATTACK-SIM', 'good', `Phase ${phase.n} (${phase.title}) blocked by "${blockingControl.name}".`);
      results[phase.n] = 'blocked';
      finished = true;
      break;
    }

    graphMarkNode('tp-sim-sysview', phase.compromiseNode, 'current');
    (phase.visitNodes || []).forEach(n => {
      if (!shielded.has(n)) graphMarkNode('tp-sim-sysview', n, 'compromised');
    });

    const sev = phase.n >= 7 ? 'crit' : (phase.n >= 4 ? 'bad' : 'warn');
    appendSimStep(sev, `<strong>Phase ${phase.n} — ${phase.title}</strong> [${phase.threatRef}]<br>${phase.narrative}`);
    logEvent('ATTACK-SIM', sev, `Phase ${phase.n}/${SIM_DATA.phases.length}: ${phase.title}.`);
    results[phase.n] = 'hit';

    if (phase.n === 8) {
      if (activeControlIds.includes(phase.mitigatedBy)) {
        const mitigator = SIM_DATA.controls.find(c => c.id === phase.mitigatedBy);
        appendSimStep('mitigated', `♻ <strong>MITIGATED</strong>: ${mitigator.name} — operations restored from immutable backup without paying the ransom.`);
        logEvent('ATTACK-SIM', 'good', `Final phase mitigated by "${mitigator.name}" — no ransom paid.`);
      } else {
        appendSimStep('crit', '🔴 <strong>ATTACK SUCCEEDED</strong> — full impact realised, no backup mitigation active.');
        logEvent('ATTACK-SIM', 'crit', 'Attack chain completed uncontained.');
      }
    }

    await sleep(900);
  }

  renderTpPhaseTimeline(null, results);
  document.getElementById('tp-sim-inspector').innerHTML = finished
    ? `<strong>Simulation stopped — attack contained.</strong>`
    : `<strong>Simulation complete — full chain traversed.</strong>`;

  simRunning = false;
  document.getElementById('tp-sim-play').disabled = false;
}

document.getElementById('tp-sim-play').addEventListener('click', runAttackSimulation);
document.getElementById('tp-sim-reset').addEventListener('click', () => {
  document.getElementById('tp-sim-steps').innerHTML = '';
  graphClearHighlights('tp-sim-sysview');
  renderTpPhaseTimeline();
});

function renderTpResponse() {
  const steps = [
    ['Preparation', 'Maintain 24x7 contacts, IT/OT playbooks, asset inventory, tested backups, tabletop exercises.'],
    ['Detection & analysis', 'Validate EDR/SIEM/firewall/OT-monitoring alerts; identify affected hosts, data, time window.'],
    ['Containment', 'Isolate infected IT segments; suspend vendor access; never power off OT assets without OT-lead approval.'],
    ['Notification', 'Activate incident team; report to CERT-In within 6 hours where applicable; coordinate with power-sector authorities.'],
    ['Eradication', 'Forensic imaging, remove malware/unauthorized accounts, patch exploited weaknesses, rotate credentials.'],
    ['Recovery', 'Restore from verified clean/immutable backups; OT recovery requires engineering validation before reconnection.'],
    ['Lessons learned', 'Root-cause analysis, update risk register and playbooks, assign corrective-action owners.']
  ];
  document.getElementById('tp-ir-checklist').innerHTML = steps.map(s =>
    `<div class="step"><h4>${s[0]}</h4><p>${s[1]}</p></div>`
  ).join('');
}

loadThreatData();

// ===================== PART B: ANDROID OTA CRYPTO LAB =====================

function renderOtaOverview() {
  const profile = [
    ['Organization', 'Nova Mobile Technologies (fictional OEM)'],
    ['Industry', 'Smartphone design, manufacturing and software support'],
    ['Products', 'Android smartphones across three device families'],
    ['Infrastructure', 'Source control, build pipeline, release approval, signing/HSM, artifact repo, OTA/CDN, monitoring'],
    ['Security objective', 'Only approved and authentic software is installed and booted; updates remain available and recoverable']
  ];
  document.getElementById('ota-profile-table').innerHTML =
    '<tr><th>Attribute</th><th>Description</th></tr>' +
    profile.map(p => `<tr><td>${p[0]}</td><td>${p[1]}</td></tr>`).join('');

  const lifecycle = [
    'Engineering develops and reviews OS changes under source control.',
    'CI/CD builds the release and runs security/compatibility tests with a provenance record.',
    'Release owner approves; signing service signs the package with the OEM private key.',
    'Signed artifact + metadata published to a versioned repository and the OTA service.',
    'Device contacts the OTA service over TLS, authenticates it, downloads and verifies the update.',
    'Update engine applies the update (A/B or Virtual A/B preserves a known-working state).',
    'On reboot, Verified Boot checks the boot chain; rollback protection checks version state.'
  ];
  document.getElementById('ota-lifecycle').innerHTML = lifecycle.map(l => `<li>${l}</li>`).join('');
}

function renderOtaResponse() {
  const steps = [
    ['Suspend signing', 'Isolate HSM access immediately; identify the key usage window and every release signed since suspected compromise.'],
    ['Revoke', 'Mark the compromised key ID as untrusted in the device trust-anchor plan; stop all publication using that key.'],
    ['Rotate', 'Generate a new OEM signing key in the HSM under dual control; prepare the authenticated device trust-migration path.'],
    ['Re-sign', 'Re-sign known-good releases with the new key once the migration path is validated on test devices.'],
    ['Push emergency update', 'Distribute the re-signed, rotated-key release through the OTA/CDN with rollout monitoring.'],
    ['Notify', 'Inform security leadership, legal, affected device cohorts and, where applicable, regulators of the key-compromise incident.']
  ];
  document.getElementById('ota-ir-checklist').innerHTML = steps.map(s =>
    `<div class="step"><h4>${s[0]}</h4><p>${s[1]}</p></div>`
  ).join('');
}

renderOtaOverview();
renderOtaSysview();
renderSysview('ota-crypto-sysview', OTA_HOSTS, 'ota-crypto-inspector');
renderOtaResponse();

// ---- Crypto Lab simulation helpers ----

function cryptoLogClear(containerId) {
  document.getElementById(containerId).innerHTML = '';
}

function cryptoLog(containerId, sev, html) {
  const el = document.createElement('div');
  el.className = `sim-step-row sev-${sev}`;
  el.innerHTML = `<span class="sim-ts">${new Date().toLocaleTimeString()}</span>${html}`;
  const container = document.getElementById(containerId);
  container.appendChild(el);
  container.scrollTop = container.scrollHeight;
}

async function cryptoStep(containerId, sev, html, delay = 650) {
  cryptoLog(containerId, sev, html);
  await sleep(delay);
}

function cryptoClearPipeline() {
  graphClearHighlights('ota-crypto-sysview');
}

function cryptoPulse(nodeId, cls) {
  graphMarkNode('ota-crypto-sysview', nodeId, cls);
}

// ---- helpers ----
function buf2hex(buf) { return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join(''); }
function hex2buf(hex) { const b = new Uint8Array(hex.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16); return b; }

// ---- Lab 1: SHA-256 avalanche ----
document.getElementById('lab1-run').addEventListener('click', async () => {
  const r = 'lab1-result';
  cryptoLogClear(r);
  cryptoClearPipeline();
  const original = 'NMT-OTA-PACKAGE::ModelX::v14.2.0::rollback=7';
  const flipped = 'NMT-OTA-PACKAGE::ModelX::v14.2.1::rollback=7'; // one char changed
  const enc = new TextEncoder();

  cryptoPulse('artifact-repo', 'current');
  await cryptoStep(r, 'warn', `Fetching package metadata from the artifact repository:<br><code>${original}</code>`);

  const h1 = buf2hex(await crypto.subtle.digest('SHA-256', enc.encode(original)));
  await cryptoStep(r, 'warn', `Computed SHA-256 over the original metadata:<br><code>${h1}</code>`);

  await cryptoStep(r, 'bad', `Attacker (or a build error) changes one version digit: <code>v14.2.0</code> → <code>v14.2.1</code>.`);

  const h2 = buf2hex(await crypto.subtle.digest('SHA-256', enc.encode(flipped)));
  let diffBits = 0;
  for (let i = 0; i < h1.length; i += 2) {
    const a = parseInt(h1.substr(i, 2), 16), b = parseInt(h2.substr(i, 2), 16);
    let x = a ^ b;
    while (x) { diffBits += x & 1; x >>= 1; }
  }
  await cryptoStep(r, 'bad', `Recomputed SHA-256 over the modified metadata:<br><code>${h2}</code>`);

  cryptoPulse('artifact-repo', 'compromised');
  cryptoLog(r, 'mitigated',
    `<strong>Result:</strong> ${diffBits}/256 bits (~${(diffBits / 256 * 100).toFixed(1)}%) of the digest changed from a single-character edit. ` +
    `A hash alone proves integrity only if the device also has an authentic, tamper-proof copy of the expected hash — this is why Lab 3 (signing) exists.`);

  logEvent('CRYPTO-LAB1', 'good', `SHA-256 avalanche test run: ${diffBits}/256 bits changed from a 1-character edit.`);
});

// ---- Lab 2: symmetric encryption (user text or build artifact) via backend ----
let lab2State = null;
document.getElementById('lab2-encrypt').addEventListener('click', async () => {
  const r = 'lab2-result';
  cryptoLogClear(r);
  cryptoClearPipeline();
  const plaintext = document.getElementById('lab2-plaintext').value;
  const algorithm = document.getElementById('lab2-algorithm').value;

  cryptoPulse('cicd', 'current');
  await cryptoStep(r, 'warn', `Staging build artifact in the CI/CD pipeline, selected cipher: <strong>${algorithm}</strong>.`);

  const res = await fetch('/api/aes/encrypt', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ plaintext, algorithm })
  });
  lab2State = await res.json();
  if (lab2State.error) {
    cryptoLog(r, 'crit', `Error: ${lab2State.error}`);
    return;
  }

  cryptoPulse('cicd', 'shielded');
  cryptoLog(r, lab2State.authenticated ? 'good' : 'bad',
    `Encrypted with ${lab2State.algorithm} (${lab2State.authenticated ? 'authenticated' : '<strong>NOT authenticated — no integrity check</strong>'}).<br>` +
    `Key: <code>${lab2State.key}</code><br>IV: <code>${lab2State.iv}</code><br>` +
    `Ciphertext: <code>${lab2State.ciphertext.slice(0, 80)}...</code><br>` +
    `Auth tag: <code>${lab2State.tag || '(none)'}</code>`);

  ['lab2-decrypt', 'lab2-wrongkey', 'lab2-tamper'].forEach(id => document.getElementById(id).disabled = false);
  logEvent('CRYPTO-LAB2', 'good', `Plaintext encrypted with ${lab2State.algorithm}.`);
});

async function lab2Attempt(opts) {
  const { key, iv, ciphertext, tag, algorithm } = lab2State;
  const body = {
    algorithm,
    key: opts.wrongKey ? buf2hex(window.crypto.getRandomValues(new Uint8Array(key.length / 2))) : key,
    iv,
    ciphertext: opts.tamper ? ciphertext.slice(0, -2) + (ciphertext.slice(-2) === '00' ? '01' : '00') : ciphertext,
    tag
  };
  const res = await fetch('/api/aes/decrypt', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json();
  return data;
}

document.getElementById('lab2-decrypt').addEventListener('click', async () => {
  const r = 'lab2-result';
  cryptoPulse('update-client', 'current');
  await cryptoStep(r, 'warn', 'Device update client attempts decryption with the correct key...');
  const data = await lab2Attempt({});
  cryptoPulse('update-client', data.success ? 'shielded' : 'compromised');
  cryptoLog(r, data.success ? 'good' : 'bad', data.success
    ? `Decryption${lab2State.authenticated ? ' + authentication' : ''} succeeded.<br>Recovered plaintext: <code>${data.plaintext.slice(0, 200)}</code>`
    : `Unexpected failure: ${data.error}`);
  logEvent('CRYPTO-LAB2', data.success ? 'good' : 'bad', `Decrypt with correct key (${lab2State.algorithm}): ${data.success ? 'SUCCESS' : 'FAILED'}.`);
});
document.getElementById('lab2-wrongkey').addEventListener('click', async () => {
  const r = 'lab2-result';
  cryptoPulse('update-client', 'current');
  await cryptoStep(r, 'bad', 'An attacker-supplied / mismatched key is used to attempt decryption...');
  const data = await lab2Attempt({ wrongKey: true });
  if (lab2State.authenticated) {
    cryptoPulse('update-client', 'shielded');
    cryptoLog(r, data.success ? 'crit' : 'blocked', `Wrong-key attempt: ${data.success ? 'succeeded (unexpected!)' : '⛔ REJECTED — ' + data.error}`);
    logEvent('CRYPTO-LAB2', data.success ? 'crit' : 'warn', `Decrypt with WRONG key (${lab2State.algorithm}): ${data.success ? 'succeeded unexpectedly!' : 'rejected (auth tag mismatch).'}`);
  } else {
    cryptoPulse('update-client', 'compromised');
    cryptoLog(r, 'bad',
      `Wrong-key attempt (${lab2State.algorithm} has no authentication):<br>` +
      `${data.success ? 'Decryption "succeeded" but produced garbage plaintext: <code>' + JSON.stringify(data.plaintext) + '</code>' : data.error}<br><br>` +
      `This is why unauthenticated modes like CBC are unsafe for OTA artifacts — a wrong key silently produces corrupted output instead of a verifiable failure.`);
    logEvent('CRYPTO-LAB2', 'warn', `Decrypt with WRONG key (${lab2State.algorithm}, unauthenticated): produced garbage output instead of a detectable failure.`);
  }
});
document.getElementById('lab2-tamper').addEventListener('click', async () => {
  const r = 'lab2-result';
  cryptoPulse('update-client', 'current');
  await cryptoStep(r, 'bad', 'A tampered ciphertext (one flipped byte in transit) is delivered to the device...');
  const data = await lab2Attempt({ tamper: true });
  if (lab2State.authenticated) {
    cryptoPulse('update-client', 'shielded');
    cryptoLog(r, data.success ? 'crit' : 'blocked', `Tampered-ciphertext attempt: ${data.success ? 'succeeded (unexpected!)' : '⛔ REJECTED — ' + data.error}`);
    logEvent('CRYPTO-LAB2', data.success ? 'crit' : 'warn', `Decrypt tampered ciphertext (${lab2State.algorithm}): ${data.success ? 'succeeded unexpectedly!' : 'rejected (integrity check failed).'}`);
  } else {
    cryptoPulse('update-client', 'compromised');
    cryptoLog(r, 'bad',
      `Tampered-ciphertext attempt (${lab2State.algorithm} has no authentication):<br>` +
      `${data.success ? 'Decryption "succeeded" but produced corrupted plaintext: <code>' + JSON.stringify(data.plaintext) + '</code>' : data.error}<br><br>` +
      `No integrity check means tampering is not detected at all — the device would install a modified artifact unknowingly.`);
    logEvent('CRYPTO-LAB2', 'warn', `Decrypt tampered ciphertext (${lab2State.algorithm}, unauthenticated): tampering went undetected.`);
  }
});

// ---- Lab 3: OTA package signing ----
async function lab3Run(useAttackerKey, tamperAfterSigning) {
  const r = 'lab3-result';
  cryptoLogClear(r);
  cryptoClearPipeline();

  cryptoPulse('signing-hsm', 'current');
  await cryptoStep(r, useAttackerKey ? 'bad' : 'warn',
    `Signing service requests the ${useAttackerKey ? '<strong>attacker-controlled</strong>' : 'OEM'} private key from the HSM to sign the OTA package.`);

  const signRes = await fetch('/api/ota/sign', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ useAttackerKey, tamperAfterSigning })
  });
  const signed = await signRes.json();
  cryptoPulse('signing-hsm', useAttackerKey ? 'compromised' : 'shielded');
  await cryptoStep(r, 'warn', `Package signed with <strong>${signed.signedWith}</strong>. Digest: <code>${signed.digest}</code>`);

  if (tamperAfterSigning) {
    cryptoPulse('artifact-repo', 'compromised');
    await cryptoStep(r, 'bad', `Package modified <strong>after</strong> signing while staged in the artifact repository (one byte flipped).`);
  }

  cryptoPulse('update-client', 'current');
  await cryptoStep(r, 'warn', 'Device update client verifies the package signature against the trusted OEM public key...');

  const verifyRes = await fetch('/api/ota/verify', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ packageText: signed.package, signature: signed.signature })
  });
  const verify = await verifyRes.json();

  cryptoPulse('update-client', verify.valid ? 'shielded' : 'blocked-hit');
  cryptoLog(r, verify.valid ? 'good' : 'blocked',
    `Device-side verification: ${verify.valid ? '✅ PASS — package accepted' : '⛔ FAIL — package rejected'}` +
    (verify.error ? `<br>Error: ${verify.error}` : ''));

  logEvent('CRYPTO-LAB3', verify.valid ? 'good' : 'warn',
    `OTA package signed with ${signed.signedWith}${signed.tampered ? ' (tampered post-signing)' : ''} — device verification: ${verify.valid ? 'ACCEPTED' : 'REJECTED'}.`);
}
document.getElementById('lab3-signverify').addEventListener('click', () => lab3Run(false, false));
document.getElementById('lab3-attacker').addEventListener('click', () => lab3Run(true, false));
document.getElementById('lab3-tamper').addEventListener('click', () => lab3Run(false, true));

// ---- Lab 4: PKI chain validation (simulated X.509 chain with real signature checks) ----
async function generateChain() {
  const rootKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const interKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const leafKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const rogueKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

  async function sign(key, data) {
    return crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(data));
  }
  async function verify(key, sig, data) {
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, new TextEncoder().encode(data));
  }

  const interCertData = 'CN=NMT-Intermediate-CA;issuer=NMT-Root-CA';
  const leafCertData = 'CN=ota.novamobile.example;issuer=NMT-Intermediate-CA;revoked=false';

  const interSig = await sign(rootKeys.privateKey, interCertData);
  const leafSig = await sign(interKeys.privateKey, leafCertData);

  return { rootKeys, interKeys, leafKeys, rogueKeys, interCertData, leafCertData, interSig, leafSig, sign, verify };
}

document.getElementById('lab4-run').addEventListener('click', async () => {
  const r = 'lab4-result';
  cryptoLogClear(r);
  cryptoClearPipeline();
  const scenario = document.getElementById('lab4-scenario').value;

  cryptoPulse('ota-cdn', 'current');
  await cryptoStep(r, 'warn', `Device opens a TLS connection to the OTA service/CDN. Scenario: <strong>${scenario}</strong>.`);

  const chain = await generateChain();
  let valid = true;

  let leafCertData = chain.leafCertData;
  let leafSig = chain.leafSig;
  let interSig = chain.interSig;
  let verifyingKey = chain.interKeys.publicKey;
  let expectedHostname = 'ota.novamobile.example';
  let requestedHostname = 'ota.novamobile.example';

  if (scenario === 'hostname') {
    requestedHostname = 'evil.attacker.example';
  } else if (scenario === 'tampered') {
    leafCertData = leafCertData.replace('revoked=false', 'revoked=true-but-tampered');
  } else if (scenario === 'revoked') {
    leafCertData = chain.leafCertData.replace('revoked=false', 'revoked=true');
    leafSig = await chain.sign(chain.interKeys.privateKey, leafCertData);
  } else if (scenario === 'rogue') {
    verifyingKey = chain.rogueKeys.publicKey; // device wrongly trusts a rogue intermediate
  }

  // Step 1: intermediate signed by root?
  const interValid = await chain.verify(chain.rootKeys.publicKey, chain.interSig, chain.interCertData);
  if (!interValid) valid = false;
  await cryptoStep(r, interValid ? 'warn' : 'bad', `Step 1 — Intermediate CA cert signed by trusted root: <strong>${interValid ? 'VALID' : 'INVALID'}</strong>`);

  // Step 2: leaf signed by intermediate (using whichever key the device trusts)?
  const leafValid = await chain.verify(verifyingKey, leafSig, leafCertData);
  if (!leafValid) valid = false;
  await cryptoStep(r, leafValid ? 'warn' : 'bad', `Step 2 — Leaf (server) cert signature verifies against trusted intermediate: <strong>${leafValid ? 'VALID' : 'INVALID'}</strong>`);

  // Step 3: hostname match
  const hostnameMatch = requestedHostname === expectedHostname;
  if (!hostnameMatch) valid = false;
  await cryptoStep(r, hostnameMatch ? 'warn' : 'bad', `Step 3 — Hostname match (requested "${requestedHostname}" vs cert CN "${expectedHostname}"): <strong>${hostnameMatch ? 'MATCH' : 'MISMATCH'}</strong>`);

  // Step 4: revocation
  const revoked = leafCertData.includes('revoked=true');
  if (revoked) valid = false;
  await cryptoStep(r, revoked ? 'bad' : 'warn', `Step 4 — Revocation status: <strong>${revoked ? 'REVOKED' : 'not revoked'}</strong>`);

  cryptoPulse('ota-cdn', valid ? 'shielded' : 'blocked-hit');
  cryptoLog(r, valid ? 'good' : 'blocked',
    `<strong>Overall TLS session decision: ${valid ? '✅ ACCEPT connection' : '⛔ REJECT connection'}</strong>`);
  logEvent('CRYPTO-LAB4', valid ? 'good' : 'warn', `PKI chain validation (${scenario}): ${valid ? 'ACCEPTED' : 'REJECTED'}.`);
});

// ---- Lab 5: Verified Boot + rollback protection ----
async function computePartitionHash(tamper) {
  const base = 'boot-partition::system-image::NMT-ModelX::build-042';
  const data = tamper ? base + '::TAMPERED' : base;
  return buf2hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data)));
}

document.getElementById('lab5-run').addEventListener('click', async () => {
  const r = 'lab5-result';
  cryptoLogClear(r);
  cryptoClearPipeline();
  const deviceIndex = parseInt(document.getElementById('lab5-device-index').value, 10);
  const imageIndex = parseInt(document.getElementById('lab5-image-index').value, 10);
  const tamperPartition = document.getElementById('lab5-tamper-partition').checked;

  cryptoPulse('bootloader-avb', 'current');
  await cryptoStep(r, 'warn', 'Device reboots into the candidate image. Bootloader + AVB hardware root of trust begins verification...');

  let boot = true;

  await cryptoStep(r, 'warn', `Checking rollback index: candidate=${imageIndex}, device=${deviceIndex}...`);
  if (imageIndex < deviceIndex) {
    await cryptoStep(r, 'bad', `⛔ Rollback check FAILED: candidate index (${imageIndex}) is lower than the device's current index (${deviceIndex}). Downgrade-to-vulnerable-version attack blocked.`);
    boot = false;
  } else {
    await cryptoStep(r, 'warn', `Rollback check passed: candidate index (${imageIndex}) ≥ device index (${deviceIndex}).`);
  }

  const expectedHash = await computePartitionHash(false);
  const actualHash = await computePartitionHash(tamperPartition);
  await cryptoStep(r, 'warn', `Expected vbmeta partition hash: <code>${expectedHash}</code><br>Actual partition hash at boot: <code>${actualHash}</code>`);
  if (expectedHash !== actualHash) {
    await cryptoStep(r, 'bad', '⛔ Verified Boot FAILED: partition hash does not match the signed vbmeta descriptor. Boot halted / recovery mode triggered.');
    boot = false;
  } else {
    await cryptoStep(r, 'warn', 'Verified Boot passed: partition hash matches the trusted vbmeta descriptor.');
  }

  cryptoPulse('bootloader-avb', boot ? 'shielded' : 'blocked-hit');
  cryptoLog(r, boot ? 'good' : 'blocked',
    `<strong>Final outcome:</strong> ${boot ? '✅ DEVICE BOOTS successfully into the new verified image.' : '⛔ DEVICE DOES NOT BOOT the candidate image — fails safely.'}`);
  logEvent('CRYPTO-LAB5', boot ? 'good' : 'warn', `Verified Boot attempt (device idx ${deviceIndex}, image idx ${imageIndex}, tampered=${tamperPartition}): ${boot ? 'BOOTED' : 'BLOCKED'}.`);
});
