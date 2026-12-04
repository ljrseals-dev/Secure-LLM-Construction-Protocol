/**
 * MCP-1 Construction Protocol — C++ reference implementation
 * Built from Chapter 14 of the Secure Large-Scale Language Model monograph.
 *
 * Demonstrates:
 *   - MCP-1 specification validation (Recipe 14.1)
 *   - Eleven-stage construction pipeline
 *   - Governed elevation state machine (Modes A/B/C)
 *   - Non-elevatable control enforcement
 */

#include "mcp1_types.hpp"
#include "mcp1_validate.hpp"
#include "mcp1_elevation.hpp"
#include "mcp1_pipeline.hpp"

#include <iostream>
#include <string>

using namespace mcp1;

// ─── Build a realistic example specification (mirrors deployment.example.yaml)

Mcp1Spec make_example_spec() {
    Mcp1Spec s;

    // Block 1
    s.identity.project_id          = "acme-secure-llm-prod-2026";
    s.identity.owner_of_record     = "platform-engineering@acme.example";
    s.identity.security_approver   = "security-office@acme.example";
    s.identity.data_classification = DataClassification::Confidential;
    s.identity.applicable_regimes  = {"GDPR", "EU-AI-ACT"};

    // Block 2
    s.model.base_model           = "meta-llama/Llama-3.1-70B-Instruct";
    s.model.base_licence         = "Llama 3.1 Community License";
    s.model.parameter_count      = "70B";
    s.model.architecture         = Architecture::Dense;
    s.model.fast_weight_layers   = FastWeightLayers::None;
    s.model.weight_format_in     = WeightFormatIn::Safetensors;

    // Block 3
    s.protection.spectral_protection = SpectralProtection::LoREnc;
    s.protection.key_custody         = KeyCustody::Hsm;
    s.protection.merkle_anchoring    = MerkleAnchoring::On;

    // Block 4
    s.compute.deployment_target   = DeploymentTarget::OnPrem;
    s.compute.tee_required        = TeeRequired::Yes;
    s.compute.tee_technology      = TeeTechnology::IntelTdx;
    s.compute.attestation_service = "NRAS";
    s.compute.rim_source          = "s3://acme-rim-bucket/llama-3.1-70b-v1.rim.signed";

    // Block 5
    s.runtime.fast_weight_guard  = FastWeightGuard::On;
    s.runtime.mac_check_interval = MacCheckInterval::EveryUpdate;

    // Block 6
    s.telemetry.layer1_infrastructure = {"latency", "memory", "gpu_ecc", "kv_cache_utilisation"};
    s.telemetry.layer2_behaviour      = {"routing_entropy", "logprob_divergence", "tool_call_anomaly"};
    s.telemetry.layer3_security       = {"weight_hash_verified", "mac_chain_status", "egress_anomaly"};
    s.telemetry.sink                  = "https://siem.acme.example/ingest/v1";
    s.telemetry.quality_gate          = "drop_on(missing_timestamp | implausible_latency)";

    // Block 7
    s.compliance.retention_ceiling_days = 90;
    s.compliance.subject_access_path    = "https://privacy.acme.example/dsar";
    s.compliance.logging_obligations    = {"GDPR Art. 30", "EU AI Act high-risk logging"};
    s.compliance.prohibited_telemetry   = {"prompt content", "credential material", "PII beyond schema"};

    // Block 8
    s.schedule.maintenance_windows              = "0 2 * * 0 Europe/London";
    s.schedule.blackout_dates                   = {"2026-12-24", "2026-12-25"};
    s.schedule.break_glass_enabled              = true;
    s.schedule.break_glass_authorisers.required = 2;
    s.schedule.break_glass_authorisers.of       = 5;
    s.schedule.break_glass_authorisers.named_principals =
        {"alice@acme.example", "bob@acme.example", "carol@acme.example",
         "dave@acme.example", "eve@acme.example"};
    s.schedule.break_glass_max_ttl_minutes = 30;
    s.schedule.break_glass_scope =
        {"telemetry_sampling_rate", "kv_cache_eviction_policy"};
    s.schedule.auto_expiry_enforced = true;

    // Block 9
    s.exit_criteria.re_certification_trigger =
        {"model change", "RIM change", "dependency major bump"};

    return s;
}

void print_banner() {
    std::cout <<
        "╔══════════════════════════════════════════════════════════════╗\n"
        "║  MCP-1 · Secure LLM Construction Protocol (C++ reference)   ║\n"
        "║  Chapter 14 — The Synthesis                                 ║\n"
        "╚══════════════════════════════════════════════════════════════╝\n\n";
}

void print_receipt(const PipelineReceipt& r) {
    std::cout << "── Pipeline Receipt ─────────────────────────────────────────\n";
    std::cout << "  project_id : " << r.project_id << "\n";
    std::cout << "  timestamp  : " << r.instantiated_at_iso << "\n";
    std::cout << "  receipt    : " << r.receipt_hash << "\n";
    std::cout << "  result     : " << (r.all_passed ? "PASS" : "FAIL") << "\n\n";

    for (const auto& s : r.stages) {
        std::cout << "  [" << (s.passed ? "PASS" : "FAIL") << "] "
                  << stage_name(s.stage) << "\n"
                  << "         " << s.message << "\n"
                  << "         evidence: " << s.evidence << "\n";
    }
    std::cout << "─────────────────────────────────────────────────────────────\n\n";
}

void demo_elevation(const Mcp1Spec& spec) {
    std::cout << "── Elevation State Machine Demo ─────────────────────────────\n";

    auto off_host = [](const std::string& msg) {
        std::cout << "  " << msg << "\n";
    };

    ElevationStateMachine sm(spec.schedule, off_host);

    // Mode C — read-only diagnostic
    sm.enter_read_only_diag("oncall@acme.example");
    std::cout << "  state after READ_ONLY_DIAG: "
              << static_cast<int>(sm.current()) << " (ReadOnlyDiag)\n";
    // Return to normal for further demos
    sm.quarantine("demo reset");  // will go to Quarantine
    // Force back to Normal by constructing a fresh machine for the remaining demos
    ElevationStateMachine sm2(spec.schedule, off_host);

    // Mode A — scheduled window
    sm2.enter_scheduled_relaxed("window-2026-12-07");
    std::cout << "  can relax telemetry_sampling_rate? "
              << (sm2.can_relax("telemetry_sampling_rate") ? "yes" : "no") << "\n";
    std::cout << "  can relax ArtifactSignatureVerification? "
              << (sm2.can_relax("ArtifactSignatureVerification") ? "yes" : "no") << "\n";
    sm2.exit_scheduled_relaxed();

    // Mode B — successful break-glass
    BreakGlassRequest ok_req;
    ok_req.incident_ticket_id   = "INC-2026-4417";
    ok_req.authoriser_ids       = {"alice@acme.example", "bob@acme.example"};
    ok_req.requested_scope      = {"telemetry_sampling_rate"};
    ok_req.requested_ttl_minutes = 15;

    auto rec = sm2.request_break_glass(ok_req);
    if (rec) {
        std::cout << "  BREAK_GLASS granted ticket=" << rec->ticket_id
                  << " ttl=" << rec->ttl_minutes << "m\n";
    }

    // Attempt to elevate a non-elevatable control — must be rejected
    BreakGlassRequest bad_req;
    bad_req.incident_ticket_id   = "INC-EVIL";
    bad_req.authoriser_ids       = {"alice@acme.example", "carol@acme.example"};
    bad_req.requested_scope      = {"FastWeightMacChain"};   // non-elevatable
    bad_req.requested_ttl_minutes = 10;

    auto rejected = sm2.request_break_glass(bad_req);
    std::cout << "  attempt to elevate FastWeightMacChain: "
              << (rejected ? "GRANTED (BUG!)" : "REJECTED (correct)") << "\n";

    sm2.force_expiry();
    std::cout << "─────────────────────────────────────────────────────────────\n\n";
}

void print_non_elevatable() {
    std::cout << "── Non-Elevatable Controls (Chapter 14.4.2) ─────────────────\n";
    for (auto c : kNonElevatableControls) {
        std::cout << "  • " << to_string(c) << "\n";
    }
    std::cout << "─────────────────────────────────────────────────────────────\n\n";
}

int main() {
    print_banner();
    print_non_elevatable();

    Mcp1Spec spec = make_example_spec();

    // Validate
    auto vr = validate(spec);
    std::cout << "── MCP-1 Validation ─────────────────────────────────────────\n";
    if (vr) {
        std::cout << "  Specification is valid.\n";
    } else {
        std::cout << "  Specification FAILED validation:\n";
        for (const auto& e : vr.errors) {
            std::cout << "    [" << e.block << "] " << e.message << "\n";
        }
        return 1;
    }
    std::cout << "─────────────────────────────────────────────────────────────\n\n";

    // Run the eleven-stage pipeline
    ConstructionPipeline pipeline(spec);
    auto receipt = pipeline.run();
    print_receipt(receipt);

    // Elevation demo
    demo_elevation(spec);

    // Re-certification example
    std::cout << "── Re-certification (model change) ──────────────────────────\n";
    auto recert = pipeline.recertify("model change");
    std::cout << "  new receipt hash: " << recert.receipt_hash
              << "  result: " << (recert.all_passed ? "PASS" : "FAIL") << "\n";
    std::cout << "─────────────────────────────────────────────────────────────\n";

    return receipt.all_passed ? 0 : 1;
}
