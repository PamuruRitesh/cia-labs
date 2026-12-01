// Renders the two architecture diagrams as inline SVG with clickable host inspectors.

const OTA_HOSTS = [
  { id: 'source-repo', x: 10, y: 80, label: 'Source Repository', zone: 'Development',
    detail: 'Stores Android source, vendor changes, build scripts. Risk: unauthorized code changes, compromised developer identities.' },
  { id: 'cicd', x: 150, y: 80, label: 'CI/CD Build', zone: 'Development',
    detail: 'Compiles source and creates OTA artifacts. Risk: build worker compromise, artifact substitution (T4).' },
  { id: 'release-approval', x: 290, y: 80, label: 'Release Approval', zone: 'Release',
    detail: 'Two-person approval and change ticket before signing. Risk: insider abuse, approval bypass (T5).' },
  { id: 'signing-hsm', x: 430, y: 80, label: 'Signing Service / HSM', zone: 'Release',
    detail: 'Uses the OEM private key (non-exportable) to sign release artifacts. The highest-value asset — compromise is T3, Critical.' },
  { id: 'artifact-repo', x: 430, y: 180, label: 'Artifact Repository', zone: 'Distribution',
    detail: 'Immutable, versioned signed packages with hashes and release metadata.' },
  { id: 'ota-cdn', x: 290, y: 180, label: 'OTA Service / CDN', zone: 'Distribution',
    detail: 'Public delivery network — treated as potentially hostile (T1 server compromise, T9 DoS).' },
  { id: 'update-client', x: 150, y: 180, label: 'Android Update Client', zone: 'Device',
    detail: 'update_engine: downloads payload over TLS, verifies metadata/payload signature before applying.' },
  { id: 'bootloader-avb', x: 10, y: 180, label: 'Bootloader + AVB', zone: 'Device',
    detail: 'Hardware root of trust verifies vbmeta/partitions and checks the rollback index before trusting the new OS (T6, T7).' }
];

// ---- Phase-by-phase attack-chain graph (Tata Power simulation tab) ----

function renderAttackGraph(containerId, nodes, edges) {
  const container = document.getElementById(containerId);
  const width = 680, height = 300;
  const nodeW = 130, nodeH = 44;
  const byId = {};
  nodes.forEach(n => byId[n.id] = n);

  let svg = `<svg viewBox="0 0 ${width} ${height}" width="100%" height="300">`;
  svg += '<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z"></path></marker></defs>';

  edges.forEach(e => {
    const a = byId[e.from], b = byId[e.to];
    if (!a || !b) return;
    const x1 = a.x + nodeW / 2, y1 = a.y + nodeH / 2;
    const x2 = b.x + nodeW / 2, y2 = b.y + nodeH / 2;
    svg += `<line class="edge" id="edge-${e.id}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" marker-end="url(#arrow)"></line>`;
  });

  nodes.forEach(n => {
    svg += `<g class="node" data-id="${n.id}" transform="translate(${n.x},${n.y})">
      <rect width="${nodeW}" height="${nodeH}" rx="6"></rect>
      <text x="8" y="18">${n.label}</text>
      <text x="8" y="34" font-size="9">${n.zone}</text>
    </g>`;
  });

  svg += '</svg>';
  container.innerHTML = svg;

  container.querySelectorAll('.node').forEach(node => {
    node.addEventListener('click', () => {
      const n = byId[node.getAttribute('data-id')];
      const inspector = container.parentElement.querySelector('.inspector') || document.getElementById('tp-sim-inspector');
      if (inspector) inspector.innerHTML = `<strong>${n.label}</strong> (${n.zone})`;
    });
  });
}

function graphClearHighlights(containerId) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.querySelectorAll('.node').forEach(n => n.classList.remove('current', 'compromised', 'shielded'));
  container.querySelectorAll('.edge').forEach(e => e.classList.remove('traversed', 'blocked-edge'));
}

function graphMarkNode(containerId, nodeId, className) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const node = container.querySelector(`.node[data-id="${nodeId}"]`);
  if (node) node.classList.add(className);
}

function graphMarkEdge(containerId, edgeId, className) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const edge = container.querySelector(`#edge-${edgeId}`);
  if (edge) edge.classList.add(className);
}

function renderSysview(containerId, hosts, inspectorId) {
  const container = document.getElementById(containerId);
  const width = 650, height = 260;
  let svg = `<svg viewBox="0 0 ${width} ${height}" width="100%" height="260">`;
  hosts.forEach(h => {
    svg += `<g class="node" data-id="${h.id}" transform="translate(${h.x},${h.y})">
      <rect width="130" height="46" rx="6"></rect>
      <text x="8" y="18">${h.label.split(' / ')[0]}</text>
      <text x="8" y="34" font-size="9">${h.zone}</text>
    </g>`;
  });
  svg += '</svg>';
  container.innerHTML = svg;

  container.querySelectorAll('.node').forEach(node => {
    node.addEventListener('click', () => {
      const host = hosts.find(h => h.id === node.getAttribute('data-id'));
      document.getElementById(inspectorId).innerHTML =
        `<strong>${host.label}</strong> (${host.zone})<br>${host.detail}`;
    });
  });
}

function renderOtaSysview() { renderSysview('ota-sysview', OTA_HOSTS, 'ota-inspector'); }
