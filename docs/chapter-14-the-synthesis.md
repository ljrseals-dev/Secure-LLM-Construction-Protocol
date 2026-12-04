# Chapter 14 · The Synthesis: A Complete Creation Protocol for Secure Large-Scale Language Models

## 14.1 What This Chapter Is

Chapters 1–13 establish theory, threat model, telemetry discipline, reference architecture, red-team method, and a conclusion. What they do not provide is a single executable artefact that an engineering team can hand to an agent or a build system and say: produce this. This chapter supplies it.

The protocol has three interlocking parts. The first is a master construction prompt, MCP-1, that specifies the target system in machine-readable terms. The second is a service-schedule governance layer that defines how maintenance windows and governed emergency elevation interact with the security invariants. The third is a hardening and maintenance protocol that keeps the deployed system inside its verified envelope for the life of the service.

Two clarifications are mandatory before proceeding.

First, on the word “bypass.” This chapter describes *governed* bypass only: time-boxed, dual-authorised, logged, and auto-expiring elevation mechanisms that exist so that legitimate maintenance can occur without disabling security controls. It does not describe covert backdoors, hardcoded credentials, authentication shims, or any mechanism whose purpose is to evade the invariants of Chapter 11. Any elevation path that is not auditable is, by this book’s definition, a defect and must be removed.

Second, on scope. MCP-1 is model-agnostic. It assumes the reader has lawfully obtained base weights and a serving framework. It governs construction and operation, not training data provenance, which is treated in Chapter 2 and Appendix D.

The remainder of the chapter is organised as an executable pipeline. Section 14.2 presents the eleven-stage construction sequence and its exit criteria. Section 14.3 gives the full text of MCP-1 together with the instantiation recipe. Section 14.4 defines the governed-bypass state machine and the non-elevatable control list that forms the operational spine of the system. Section 14.5 supplies the hardening baseline checklist of twenty-four controls. Section 14.6 specifies the ongoing maintenance cadence. Section 14.7 closes with the synthesis statement that links the protocol back to Theorem 13.1.

A team that executes the stages, honours the non-elevatable list, and follows the cadence has converted the residual risks of the earlier chapters from unknown quantities into named, bounded, and continuously observed quantities. That conversion is the sole claim of this chapter.

## 14.2 The Eleven-Stage Construction Pipeline

Figure 14.1 shows the pipeline as a left-to-right swimlane with three horizontal bands. The top band (Artifact) contains stages S1–S4 and is concerned exclusively with the integrity and provenance of the weight files. The middle band (Compute) contains stages S5–S7 and is concerned with the attested execution environment and the injection of runtime integrity guards. The bottom band (Operations) contains stages S8–S11 and is concerned with telemetry, hardening, maintenance activation, and the final invariant gate. Vertical arrows connect S4 to S5 and S7 to S8; a feedback arrow runs from S11 back to S1 and is labelled “re-certification on model change.”

The ordering is deliberate. Artifact integrity must be complete before any compute surface is exposed. Attestation and key release must succeed before the fast-weight guard is injected, because the guard itself is encrypted under the released key. Telemetry is placed after the guard so that the first sample already contains a verified MAC-chain status. The final gate is both a one-time release criterion and a recurring re-certification trigger.

A model change, a RIM change, or a major dependency bump invalidates the last signed receipt and forces a return to S1. There is no incremental path that skips earlier stages. The cost of re-running the pipeline is the price of keeping residual risk named and bounded.

| Stage | Name | Owning chapter | Exit criterion |
|-------|------|----------------|----------------|
| S1 | Base model selection and licence audit | 2, App. D | Signed licence record; weights hash pinned |
| S2 | Spectral protection (LoREnc or equivalent) | 7 | Protection report; <1 % overhead measured |
| S3 | Safetensors conversion and header audit | 3, 7 | No executable paths; header key allowlist passes |
| S4 | Signing and Merkle anchoring | 7, App. B | Transparency log entry exists; root signed |
| S5 | Serving topology (vLLM/SGLang, EP/TP) | 2, 8 | Config matches nominated scaling point |
| S6 | Attestation and key release | 8, App. B | NRAS verification passes against RIM |
| S7 | Fast-weight guard injection | 10 | MAC chain verified over 1 M tokens |
| S8 | Telemetry deployment (three-layer) | 6, 9 | All three layers emitting; SIEM ingesting |
| S9 | Hardening baseline | 9, 14.5 | Baseline checklist 100 % or waived with record |
| S10 | Maintenance protocol activation | 14.6 | Runbooks signed; break-glass tested |
| S11 | Invariant verification gate | 13 | Five invariants pass; receipt signed |

Each stage box on the diagram carries its owning chapter so that an auditor can navigate directly from an operational failure back to the theoretical treatment that justified the control.

## 14.3 The Master Construction Prompt (MCP-1)

MCP-1 is a structured specification prompt in nine blocks. It is designed to be given to a build agent, a CI pipeline, or a human team. Slots are filled from a deployment manifest; unfilled slots are hard errors, not defaults. The schema itself is version-pinned; any drift is treated as a failure of Stage S1.

```
[MCP-1 · SECURE LLM CONSTRUCTION SPECIFICATION · v1.0]

BLOCK 1 · IDENTITY AND AUTHORITY
  project_id:            {{SLOT}}
  owner_of_record:       {{SLOT}}
  security_approver:     {{SLOT}}          # must differ from owner
  data_classification:   {{public|internal|confidential|regulated}}
  applicable_regimes:    {{GDPR|HIPAA|EU-AI-ACT|none}}   # drives Block 7

BLOCK 2 · MODEL SPECIFICATION
  base_model:            {{SLOT}}
  base_licence:          {{SLOT}}          # must permit intended redistribution
  parameter_count:       {{SLOT}}
  architecture:          {{dense|moe}}
  fast_weight_layers:    {{none|linear-attn|deltanet}}
  weight_format_in:      {{safetensors|other}}   # 'other' triggers S3 quarantine
  weight_format_out:     safetensors        # hard requirement, Invariant 1

BLOCK 3 · PROTECTION LEVEL
  spectral_protection:   {{off|lorenc}}     # Ch. 7
  encryption_at_rest:    AES-256-GCM + HKDF-SHA256
  key_custody:           {{kms|hsm|file}}   # file permitted only at Level ≤1
  signing:               OpenSSF model-signing ≥ 1.1.1
  merkle_anchoring:      {{on|off}}         # 'on' mandatory at Level ≥2

BLOCK 4 · COMPUTE AND ATTESTATION
  deployment_target:     {{cloud|on-prem|edge}}
  tee_required:          {{yes|no}}         # 'no' caps maturity at Level 3
  tee_technology:        {{intel-tdx|amd-sev-snp|nvidia-cc}}
  attestation_service:   NRAS or equivalent
  rim_source:            {{SLOT}}           # signed reference integrity manifest
  key_release_policy:    release_iff(attestation_measurement == rim)

BLOCK 5 · RUNTIME INTEGRITY
  fast_weight_guard:     {{on|off}}
  mac_algorithm:         BLAKE3-keyed
  mac_check_interval:    {{every_update|every_k}}   # k derived from App. A.2
  on_mismatch_action:    halt_and_attest          # never 'log_only'

BLOCK 6 · TELEMETRY
  layer_1_infrastructure: latency, memory, gpu_ecc, kv_cache_utilisation
  layer_2_behaviour:      routing_entropy, logprob_divergence, tool_call_anomaly
  layer_3_security:       weight_hash_verified, mac_chain_status, egress_anomaly
  retention:              raw_prompts={{discard_after_aggregation}}
  sink:                   {{siem_endpoint}}
  quality_gate:           drop_on(missing_timestamp | implausible_latency)

BLOCK 7 · COMPLIANCE AND PRIVACY
  data_minimisation:      enforced at telemetry emitter
  retention_ceiling:      {{SLOT}} days
  subject_access_path:    {{SLOT}}
  logging_obligations:    {{regime-specific list}}
  prohibited_telemetry:   prompt content, credential material, PII beyond schema

BLOCK 8 · SERVICE SCHEDULE AND ELEVATION
  maintenance_windows:    {{cron + timezone}}
  blackout_dates:         {{SLOT}}
  break_glass_enabled:    true
  break_glass_authorisers: 2 of {{N}} named principals
  break_glass_max_ttl:    {{minutes}}        # hard cap, no extension without re-auth
  break_glass_scope:      {{named controls}}  # never 'all'
  break_glass_logging:    append_only + off-host mirror
  auto_expiry_enforced:   true

BLOCK 9 · EXIT CRITERIA AND EVIDENCE
  invariant_gate:         all five must pass (Ch. 13, Thm 13.1)
  evidence_bundle:        signed receipt + telemetry sample + attestation quote
  re_certification_trigger: model change | RIM change | dependency major bump
  rollback_target:        last signed receipt
```

**Recipe 14.1 — Instantiating MCP-1 from a Deployment Manifest.**

Environment: Python ≥ 3.11, jsonschema, cryptography.  
Inputs: a `deployment.yaml` containing the nine blocks.  
Procedure:  
(i) validate against the MCP-1 JSON Schema;  
(ii) reject on any unfilled slot or on `on_mismatch_action: log_only`;  
(iii) cross-check Block 7 regimes against Block 1 `data_classification`;  
(iv) cross-check Block 4 `tee_required` against Block 3 `key_custody: file` (incompatible);  
(v) emit a signed, immutable `mcp-1.instantiated.json`.  

Expected output: a signed instantiation artefact and a human-readable diff against the last approved instantiation.  
Validation criterion: all nine blocks present, zero unfilled slots, zero cross-block conflicts.  
Failure modes: schema drift (version pin), slot injection via YAML anchors (reject aliases), and silent default fill (forbidden by schema design).

The schema is published alongside this chapter. Build systems are expected to pin the schema version hash; any drift is a hard failure of Stage S1.

## 14.4 Service-Schedule Governance: The Governed Bypass

The single most common cause of production security erosion is not a clever attacker. It is a maintenance task performed at 03:00 by an engineer who disabled a control to get the job done and forgot to re-enable it. The governance layer exists to make that impossible.

### 14.4.1 The Three Legitimate Modes of Elevated Operation

**Mode A — Scheduled maintenance window.**  
Pre-declared in Block 8 of MCP-1. During the window a defined subset of controls may enter a relaxed state (for example, telemetry sampling reduced to protect throughput during a migration). No control is ever set to *off*. The window opens and closes automatically; there is no manual close.

**Mode B — Governed break-glass.**  
Emergency elevation for incident response or urgent patching outside a window. Requires two of N named authorisers (four-eyes), a named scope (specific controls, never “all”), a hard TTL (default 30 minutes, capped at 60), off-host append-only logging, and automatic expiry. Break-glass does *not* disable Invariant 1 (artifact integrity) or Invariant 3 (fast-weight integrity) under any circumstance; those two controls are non-elevatable.

**Mode C — Read-only diagnostic access.**  
The TechStep pattern from Chapter 5: a narrow, authenticated, read-only sidecar that exposes health state without any write capability. This is not a bypass; it is the permanent, safe channel that reduces the pressure to create one.

### 14.4.2 Non-Elevatable Controls

The following five controls are categorically excluded from any bypass mode. A build that permits elevation of any of them fails Stage S9.

| Control | Reason for exclusion |
|---------|----------------------|
| Artifact signature verification (Inv. 1) | Eliminates load-time RCE; no operational need justifies its removal |
| Attestation-gated key release (Inv. 2) | Removing it defeats the entire TEE model |
| Fast-weight MAC chain (Inv. 3) | Silent removal is indistinguishable from an attack |
| Safetensors-only policy | Pickle reintroduction is the primary RCE vector |
| Off-host logging of elevation events | Without it, break-glass is a backdoor |

Figure 14.2 shows the elevation state machine. The states are `NORMAL`, `SCHEDULED_RELAXED`, `BREAK_GLASS_ACTIVE`, `READ_ONLY_DIAG`, and `QUARANTINE`. Transitions are guarded: `NORMAL` → `SCHEDULED_RELAXED` requires the window predicate; `NORMAL` → `BREAK_GLASS_ACTIVE` requires dual authorisation plus scope validation. `BREAK_GLASS_ACTIVE` returns to `NORMAL` on TTL expiry (mandatory) or manual close (optional). Any state may transition to `QUARANTINE` on invariant violation. A dashed constraint records that neither elevated state may ever reach a configuration in which Invariants 1–3 are unverified.

**Recipe 14.2 — Break-Glass Procedure with Auto-Expiry.**

Environment: Kubernetes with an admission controller, mTLS service mesh, external secrets operator.  
Inputs: incident ticket ID, scope selector, two authoriser identities.  
Procedure:  
(i) the request opens a BreakGlass CRD with TTL and scope;  
(ii) the admission webhook validates both authorisers against the named-principal list and rejects any attempt at scope escalation;  
(iii) a short-lived token is issued, bound to the ticket and TTL, with audience restricted to the named scope;  
(iv) all actions under the token are logged to an append-only sink that is mirrored off-host before the token is handed out;  
(v) at TTL expiry the token is revoked and the CRD transitions to `EXPIRED`, emitting a telemetry event;  
(vi) a post-incident review is opened automatically.  

Expected output: a signed elevation record containing start time, end time, scope, actors, and actions.  
Validation criterion: token rejected after TTL; attempted scope escalation rejected; off-host log entry present within five seconds.  
Failure modes: authoriser impersonation (mitigated by hardware-backed identity), clock skew at expiry (mitigated by short TTL and server-side enforcement), and log loss (mitigated by the off-host mirror being written before token issuance).

### 14.4.3 Service Schedule Interaction with Invariants

During `SCHEDULED_RELAXED`, Invariant 4 (telemetry) may be sampled at reduced resolution but never silenced; Invariant 5 (containment) remains fully active. The practical rule is simple: relaxation reduces *resolution*, never *coverage*. A deployment that samples the `weight_hash_verified` gauge at one percent is compliant; a deployment that disables the gauge is not, because coverage of that specific signal is the detection precondition for Invariant 1.

## 14.5 Hardening Baseline

The baseline is a checklist of twenty-four controls distributed across six domains. Each control is mapped to one or more of the five invariants. The checklist is evaluated at Stage S9 and re-evaluated at every re-certification trigger.

| Domain | Controls (abbreviated) | Invariant |
|--------|------------------------|-----------|
| Artifact | safetensors only; signature verified pre-load; Merkle root anchored; anti-rollback epoch checked | 1 |
| Serving | `trust_remote_code=False` enforced at registry and loader; loopback bind by default; unauthenticated endpoints rejected at ingress | 1, 5 |
| Compute | TEE attestation before key release; RIM pinned; secret released only into CVM | 2 |
| Runtime | fast-weight MAC chain active; mismatch ⇒ halt; GPU ECC monitoring | 3 |
| Telemetry | three layers emitting; quality gate active; prompt content discarded | 4 |
| Operations | break-glass CRD enforced; non-elevatable list enforced; off-host log mirror verified; runbooks signed | 5 |

Figure 14.3 presents the same information as a coverage heatmap: six rows (domains) by four columns (maturity levels 1–4). Cells are colour-coded by the number of controls satisfied. A diagonal frontier line marks the minimum acceptable coverage for each maturity level; any cell below the frontier is labelled with the blocking control.

**Recipe 14.3 — Hardening Audit with Signed Report.**

Environment: CI runner with cluster read access.  
Inputs: live cluster state and the MCP-1 instantiation artefact.  
Procedure: query each of the twenty-four controls via the appropriate API (registry gate configuration, loader flags, ingress policy, attestation status, guard status, telemetry emitter configuration, break-glass CRD state); compare the observed state against the MCP-1 instantiation; classify each control as `PASS`, `WAIVED` (with named approver and expiry), or `FAIL`.  

Expected output: `hardening-report.json` together with a signed PDF for the security approver.  
Validation criterion: zero `FAIL` results at the target maturity level; every `WAIVED` entry carries a named approver and an expiry date.  
Failure modes: stale cluster state (require a fresh API read, never a cache) and control drift between audit and report (bind the report timestamp to a cluster snapshot hash).

## 14.6 Maintenance Protocol

Security is a rate, not a state. The maintenance protocol therefore defines cadence, ownership, and escalation rather than a static configuration.

| Cadence | Activity | Owner | Evidence |
|---------|----------|-------|----------|
| Per deploy | Invariant gate (S11) | Build system | Signed receipt |
| Daily | Telemetry review: `weight_hash_verified`, MAC chain status, egress anomalies | On-call | Review log entry |
| Weekly | Break-glass test in staging (dry run, no production elevation) | Platform | Test record |
| Weekly | Dependency CVE scan against pinned support window | Security | Scan report |
| Monthly | RIM re-validation against current base model | Security | Attestation diff |
| Quarterly | Hardening audit (Recipe 14.3) | Security approver | Signed report |
| Quarterly | Red-team exercise rotation (Ch. 9.5) | Red team | Finding-to-control matrix |
| Per major dependency bump | Re-certification trigger; full S1–S11 rerun | Build system | New receipt |
| Annual | Threat model refresh against current CVE landscape | Security | Updated Ch. 3 artefact |

**Recipe 14.4 — Maintenance Window Runbook.**

Environment: orchestration platform with the BreakGlass and MaintenanceWindow CRDs installed.  
Inputs: window definition (cron expression, duration, scope) and a change ticket.  
Procedure:  
(i) pre-window check confirms that Invariants 1–3 are verified and that telemetry is healthy;  
(ii) the window opens automatically and the scope-limited relaxation is applied;  
(iii) the change is executed under off-host logging;  
(iv) post-window verification re-runs the invariant gate;  
(v) if any invariant fails, the system enters `QUARANTINE` and rollback to the last signed receipt is initiated.  

Expected output: a window record that links the change ticket, the relaxation scope, and the post-window verification receipt.  
Validation criterion: window closed on schedule; post-window gate passes; no non-elevatable control was touched.  
Failure modes: overrunning window (the platform auto-closes at the deadline regardless of task state) and post-window gate skip (blocked by CI policy).

The cadence is deliberately front-loaded with automated checks. Human attention is reserved for the quarterly and annual activities that require judgement. The weekly break-glass dry-run in staging is the item most frequently neglected in practice; organisations that omit it discover, during a real incident, that the four-eyes workflow has silently drifted.

## 14.7 Synthesis Statement

The protocol above is the book in executable form. MCP-1 encodes the threat model as specification. The governance layer encodes Chapter 5’s diagnostic trust boundary as an operational rule. The hardening baseline encodes Chapters 7–11 as a measurable state. The maintenance protocol encodes Chapter 13’s maturity model as a cadence.

A team that runs stages S1–S11, honours the non-elevatable list, and executes the cadence has satisfied the conditions of Theorem 13.1. Residual risk has not been driven to zero—that is not the claim. Residual risk has been made *named*, *bounded by design*, and *continuously observed*. Everything else in the monograph is scaffolding for that single operational outcome.

---

*End of Chapter 14*
