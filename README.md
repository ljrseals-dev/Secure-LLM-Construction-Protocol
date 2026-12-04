# Secure LLM Construction Protocol — Chapter 14 + Appendix F

**Complete executable companion to Chapter 14 of the monograph.**

This repository contains:

1. **Polished full text** of Chapter 14 (~3 000 words) and Appendix F
2. **MCP-1 JSON Schema** (strict, no silent defaults)
3. **C++17 reference implementation** of validation, elevation state machine, and the eleven-stage pipeline
4. **Example deployment manifest**
5. **Mermaid source** for Figures 14.1 and 14.2
6. **Apparatus tally** and non-elevatable control list

## Quick start — C++ demonstration

```bash
cd cpp
mkdir build && cd build
cmake ..
cmake --build .
./mcp1
```

Expected result: full pipeline PASS, non-elevatable controls enforced, break-glass correctly rejects attempts to elevate Invariant 1/2/3 controls.

## Quick start — schema validation (Python)

```bash
pip install jsonschema pyyaml
python -c "
import json, yaml, jsonschema
schema = json.load(open('../schemas/mcp-1.schema.json'))
manifest = yaml.safe_load(open('../examples/deployment.example.yaml'))
jsonschema.validate(manifest, schema)
print('MCP-1 instantiation is valid')
"
```

## Layout

```
docs/
  chapter-14-the-synthesis.md      # full polished chapter
  appendix-f-5-senses-offline-first.md
schemas/
  mcp-1.schema.json
cpp/
  include/   src/   CMakeLists.txt
examples/
  deployment.example.yaml
figures/
  14.1-pipeline.mmd
  14.2-elevation.mmd
assets/
  apparatus-tally.md
```

## Non-elevatable controls (canonical)

1. Artifact signature verification (Invariant 1)
2. Attestation-gated key release (Invariant 2)
3. Fast-weight MAC chain (Invariant 3)
4. Safetensors-only policy
5. Off-host logging of elevation events

Any build that permits elevation of these controls fails Stage S9.

## Provenance

Appendix F retains the research-integrity provenance note. Every `{{VERIFY}}` marker must be reconciled by the authors against the actual 5-Senses repository before publication.
