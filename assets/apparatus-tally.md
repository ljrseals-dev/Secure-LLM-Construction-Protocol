# Updated Apparatus Tally

| Element                        | Count | Added in this continuation |
|--------------------------------|-------|----------------------------|
| Engineering diagrams           | 32    | Construction pipeline (14.1), elevation state machine (14.2), hardening heatmap (14.3), closed-world architecture (F.1) |
| Workflows / state machines     | 15    | Elevation state machine; maintenance cadence |
| Recipes                        | 22    | MCP-1 instantiation (14.1), break-glass (14.2), hardening audit (14.3), maintenance runbook (14.4), offline bundle verification (F.1) |
| Non-elevatable control list    | 1 (5 controls) | New — the governance spine of the operational chapters |
| Provenance notes               | 1     | Appendix F, retained in the printed edition |

## Canonical Non-Elevatable Controls

1. Artifact signature verification (Invariant 1)
2. Attestation-gated key release (Invariant 2)
3. Fast-weight MAC chain (Invariant 3)
4. Safetensors-only policy
5. Off-host logging of elevation events

A build that permits elevation of any of the above fails Stage S9.
