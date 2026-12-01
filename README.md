# Tata Power Risk Simulation & Android OTA Crypto Lab

An interactive, single-page lab pairing two CIA 1 reports — *Tata Power Cyber Risk Assessment* (Component 1) and *Android OTA Cryptographic Security Case Study* (Component 2) — in the same Node.js + vanilla JS tech stack as the JLR Ransomware Simulation Lab. Every cryptographic demonstration runs real code — real AES-256-GCM, real ECDSA (P-256) signing, real SHA-256 hashing and a real certificate-chain check (Web Crypto API in the browser, Node's `crypto` module on the backend) — not staged screenshots.

## What it is

A two-part app, switched with a top-level group selector:

### Part A — Tata Power Risk Simulation (`tata` group)

| Tab | What it shows |
|---|---|
| Overview | Tata Power's principal information-system categories and CIA ratings (Tables 1–2) |
| Simulation | An 8-phase attack-chain engine with a connected node/edge graph (corporate email/vendor access → employee endpoint → identity/AD → domain admin → [OT DMZ → SCADA/DCS/PLC/RTU] / [ERP/file shares → egress] / [backup/DR] → corporate IT estate + customer portal). Toggle the six controls, run the simulation to watch each phase highlight, traverse, or get blocked on the graph in real time, and use "Run All Loadouts" to generate a `results.json`-style snapshot (outcome, phase reached, systems compromised, estimated impact) across every control combination, for a report appendix table. |
| Threats | Table 6's eight threats (T1–T8) as a reference matrix, each linked to the simulation phase(s) that dramatize it |
| Security Controls | The six controls used across the attack-chain phases, as a reference list |
| Incident Response | The report's ransomware-specific incident response checklist (Chapter 6), plus the confirmed timeline (Table 4: 3 Oct claimed encryption, 14 Oct disclosure, 24 Oct leak) labelled as confirmed-by-Tata-Power vs. Hive/third-party-claimed |

Driven by `data/tata-sim.json`, which encodes the 8 phases (narrative, nodes visited, edges traversed, blocking control, shielded nodes), the graph (nodes/edges), the six controls, and the T1–T8 reference matrix.

### Part B — Android OTA Crypto Lab (`ota` group)

| Tab | What it shows |
|---|---|
| Overview | Nova Mobile Technologies OEM profile and the 7-step OTA lifecycle (section 2.3) |
| System Components | The OTA pipeline (source repo → CI/CD → release approval → signing/HSM → artifact repo → OTA/CDN → device update client → bootloader/AVB) with a clickable component inspector |
| Crypto Lab | 5 live experiments (below) |
| Incident Response | The signing-key-compromise playbook: suspend, isolate, revoke, rotate, re-sign, push emergency update, notify |

**Crypto Lab experiments:**

1. **Package integrity hashing** — SHA-256 avalanche effect over OTA package metadata.
2. **Secure storage/transport encryption** — AES-256-GCM over a staged build artifact; decrypt with the correct key, then show auth failure with a wrong key or tampered ciphertext.
3. **OTA package signing** — ECDSA P-256 signs a sample OTA package via a simulated OEM "HSM"; verification against the trusted OEM public key rejects packages signed with an attacker key or tampered after signing.
4. **TLS / PKI chain validation** — real ECDSA signatures chain a leaf cert to an intermediate to a root; wrong-hostname, tampered-certificate, revoked-certificate and rogue-CA cases are all independently rejected.
5. **Verified Boot + rollback protection** — simulates a rollback-index check (rejects installing an older index than the device holds) and a vbmeta partition-hash check (rejects a tampered boot/system partition), each failing safely.

## Backend (`server.js`)

Serves the static app and runs real Node `crypto` operations for Lab 2 (AES-256-GCM encrypt/decrypt) and Lab 3 (ECDSA sign/verify) against sandboxed files in `sandbox/`:
- `sandbox/build/staged_build_artifact.bin` — dummy build-pipeline artifact for Lab 2.
- `sandbox/ota/ota_package.bin` — dummy OTA package for Lab 3.
- `sandbox/ota/oem_private.pem` / `oem_public.pem` — OEM signing keypair (P-256), generated on first run.
- `sandbox/ota/attacker_private.pem` / `attacker_public.pem` — attacker keypair used for the "signed with the wrong key" rejection demo.

Lab 1 (hashing), Lab 4 (PKI chain) and Lab 5 (Verified Boot/rollback) run entirely in the browser via the Web Crypto API.

## File structure

```
cia/
  server.js          Express backend: static serving + AES-GCM / ECDSA routes
  index.html          Two-group, tabbed single-page app
  app.js              Tab/group switching + Part A risk engine + Part B Crypto Lab
  sysview.js           Architecture diagram renderer (Tata Power IT/OT + OTA pipeline)
  styles.css           Dark dashboard styling
  data/threats.json    T1-T8 risk register + 8 controls
  package.json
  sandbox/
    build/              Staged build artifact for AES-GCM demo
    ota/                 OTA package, OEM keys, attacker keys
```

## Build / run

```bash
cd cia
npm install
node server.js        # defaults to port 3000
```
Then open `http://localhost:3000/`.

## Regenerating report screenshots

Capture with Playwright against a running local instance: click through both tab groups, toggle Tata Power controls and run the heat map, run each of the five OTA crypto labs, then crop to specific DOM element bounding boxes (`.card`, `.sysview`, `.data-table`, `.lab-result`) for use as figures in the two CIA 1 reports.
