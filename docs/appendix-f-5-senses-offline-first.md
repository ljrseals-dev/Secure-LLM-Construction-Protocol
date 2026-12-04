# Appendix F · The 5-Senses Offline-First Model

**Bonus companion appendix · book marketing and demonstration kit**

**Provenance note, stated plainly.**  
This appendix is written as a specification template. I could not verify the contents of `ljrseals-dev/5-Senses` from available sources, so the design below is presented as the architecture the book would document, with placeholder markers where the authors must substitute verified repository detail (file paths, exact model size, licence, CLI flags). The authors should reconcile every `{{VERIFY}}` marker against the repository before publication. This note is retained in the printed edition as a matter of research integrity.

## F.1 Why an Offline-First Model Belongs in a Security Monograph

The reference architecture of Chapter 11 assumes network-connected serving. The strongest possible answer to a large class of threats enumerated in Chapter 3—supply-chain tampering, endpoint enumeration, credential exfiltration via egress—is the complete absence of network egress. An offline-first model is not a retreat from scale; it is a reduction of attack surface to the artifact itself, which is precisely the surface that Invariants 1 and 3 are designed to protect.

The 5-Senses framing extends the idea: a model that operates without network access must rely on local sensing channels—text, image, audio, structured data, and time—rather than on retrieval from remote services. Each “sense” is a local modality adapter. The offline constraint forces the security architecture into a closed world: no remote code, no remote weights, no remote callbacks.

Figure F.1 depicts the architecture. Five input adapters feed a shared encoder bridge that in turn feeds a single local model core. A hard egress barrier is drawn as a solid vertical line; the only permitted crossing is a signed local artifact load path. Beneath the core sit a local fast-weight guard and a local telemetry ring buffer. No arrows leave the barrier toward any network symbol.

## F.2 Design Constraints Imposed by Offline Operation

| Constraint | Consequence for the architecture |
|------------|----------------------------------|
| No remote attestation service | Attestation degrades to local RIM comparison plus a signed receipt, with periodic reconciliation when connectivity later becomes available |
| No remote key release | Keys are derived locally from a passphrase-protected keystore; break-glass remains subject to Chapter 14.4 rules, but the authoriser quorum is local and physical-access-gated |
| No remote telemetry sink | Telemetry is buffered in a tamper-evident ring buffer with append-only semantics and is exported only on the next controlled sync |
| No remote model updates | Updates arrive as signed offline bundles delivered by physical or air-gapped channel and are verified by the same Merkle-anchored path defined in Chapter 7 |
| No network time | A monotonic clock is combined with a signed time attestation carried inside the update bundle; clock skew is an explicit threat |

These constraints do not relax the five invariants; they relocate the enforcement points. Invariant 1 is checked at every local load. Invariant 2 becomes a local RIM comparison whose result is recorded in a signed receipt. Invariant 3 remains fully local and is strengthened by the absence of remote influence. Invariant 4 becomes a ring buffer whose integrity is itself MAC-protected. Invariant 5 is satisfied by the physical absence of an egress path.

## F.3 Five-Sense Input Handling as a Security Boundary

Each modality adapter is an untrusted parser. Historically, parsers are where memory-safety vulnerabilities concentrate; the same discipline that produced the LIMA analysis of Chapter 3 applies here. Every adapter must run in a sandboxed process with a syscall allowlist and with no filesystem write capability beyond its designated ring-buffer slot.

The five senses and their adapters are:

1. **Text** — tokeniser and prompt sanitiser.  
2. **Image** — vision encoder (`{{VERIFY: model path and size}}`).  
3. **Audio** — speech-to-feature pipeline (`{{VERIFY: codec and sample-rate constraints}}`).  
4. **Structured / tabular** — schema-validated dataframe loader.  
5. **Temporal** — monotonic clock plus signed time attestation from the last verified bundle.

No adapter may open a network socket, spawn a subprocess outside its sandbox, or write outside its ring-buffer slot.

**Recipe F.1 — Offline Bundle Verification and Load.**

Environment: air-gapped host, minisign or Sigstore offline verifier, cryptography library.  
Inputs: signed bundle (weights + manifest + RIM + timestamp attestation) and local keystore passphrase.  
Procedure:  
(i) verify the bundle signature against the pinned public key;  
(ii) verify the Merkle root over the weight shards;  
(iii) verify the anti-rollback epoch against the local NVRAM counter;  
(iv) verify that the timestamp attestation is monotonic and within tolerance;  
(v) decrypt the weights into memory only;  
(vi) launch the adapters in sandboxed processes;  
(vii) start the local ring buffer;  
(viii) emit a signed local receipt.  

Expected output: a running offline model together with a local receipt suitable for later reconciliation.  
Validation criterion: a tampered bundle is rejected at step (i) or (ii); a rollback attempt is rejected at (iii); no plaintext weights are written to disk.  
Failure modes: keystore passphrase loss (recovery requires a second sealed key, documented separately) and clock tampering (detected at step (iv), causing entry into `QUARANTINE`).

## F.4 Use as a Marketing and Demonstration Artefact

The offline model is the book’s most persuasive demonstration because it is falsifiable in public. The proposed demonstration kit comprises four elements:

1. **Airplane-mode demonstration.** Run the full pipeline on a device whose network interface has been physically disabled. Show signed bundle verification, a local attestation receipt, and a complete inference while a network monitor on the same screen records zero egress.

2. **Reproducible receipt.** Publish the local receipt and the exact verification instructions so that any reader can confirm the demonstration was not staged.

3. **Chapter-linked demo scripts.** Each demonstration maps onto a chapter (bundle verification → Chapter 7; local guard → Chapter 10; ring buffer → Chapter 6; break-glass → Chapter 14.4). The marketing artefact therefore doubles as pedagogical apparatus.

4. **Honest limitations page.** State plainly what the offline model cannot do: no remote attestation, weaker telemetry reconciliation, and a residual physical-access break-glass risk. Credibility in a security book is earned by stating limits before reviewers discover them.

The offline-first model is therefore both a technical reduction of attack surface and a rhetorical device: it makes the central claim of the monograph—that residual risk can be named, bounded, and observed—visible to anyone willing to turn the network off and watch the monitor stay quiet.

---

*End of Appendix F*
