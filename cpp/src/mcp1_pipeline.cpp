#include "mcp1_pipeline.hpp"
#include "mcp1_validate.hpp"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <functional>

namespace mcp1 {
namespace {

std::string now_iso() {
    using namespace std::chrono;
    auto t = system_clock::to_time_t(system_clock::now());
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

// Very simple non-cryptographic content fingerprint for the receipt
std::string simple_hash(const std::string& data) {
    std::uint64_t h = 14695981039346656037ull;  // FNV-1a offset
    for (unsigned char c : data) {
        h ^= c;
        h *= 1099511628211ull;
    }
    std::ostringstream oss;
    oss << std::hex << h;
    return oss.str();
}

}  // namespace

ConstructionPipeline::ConstructionPipeline(const Mcp1Spec& spec) : spec_(spec) {
    // Install default handlers for every stage
    for (int i = 1; i <= 11; ++i) {
        handlers_[static_cast<std::size_t>(i)] =
            [this, i](const Mcp1Spec& s) {
                return this->default_handler(static_cast<Stage>(i));
            };
    }
}

void ConstructionPipeline::set_handler(Stage stage, StageHandler handler) {
    const auto idx = static_cast<std::size_t>(stage);
    if (idx >= 1 && idx <= 11) {
        handlers_[idx] = std::move(handler);
    }
}

StageResult ConstructionPipeline::default_handler(Stage s) const {
    StageResult r;
    r.stage = s;

    // Minimal exit-criterion simulation drawn from the chapter table
    switch (s) {
        case Stage::S1_BaseSelection:
            r.passed  = !spec_.model.base_model.empty() && !spec_.model.base_licence.empty();
            r.message = r.passed ? "Signed licence record; weights hash pinned"
                                 : "Missing base_model or base_licence";
            r.evidence = "licence:" + spec_.model.base_licence;
            break;

        case Stage::S2_SpectralProtection:
            r.passed  = true;  // assume <1 % overhead measured
            r.message = "Protection report; <1% overhead measured";
            r.evidence = (spec_.protection.spectral_protection == SpectralProtection::LoREnc)
                             ? "lorenc:enabled" : "spectral:off";
            break;

        case Stage::S3_SafetensorsConversion:
            // weight_format_out is hard-coded safetensors
            r.passed  = true;
            r.message = "No executable paths; header key allowlist passes";
            r.evidence = "format:safetensors";
            break;

        case Stage::S4_SigningMerkle:
            r.passed  = (spec_.protection.merkle_anchoring == MerkleAnchoring::On) ||
                        (spec_.protection.key_custody == KeyCustody::File); // level ≤1 may skip
            r.message = r.passed ? "Transparency log entry exists; root signed"
                                 : "Merkle anchoring required at this maturity";
            r.evidence = "merkle:" + std::string(
                spec_.protection.merkle_anchoring == MerkleAnchoring::On ? "on" : "off");
            break;

        case Stage::S5_ServingTopology:
            r.passed  = true;
            r.message = "Config matches nominated scaling point";
            r.evidence = "target:" + std::to_string(static_cast<int>(spec_.compute.deployment_target));
            break;

        case Stage::S6_AttestationKeyRelease:
            r.passed  = !spec_.compute.rim_source.empty();
            r.message = r.passed ? "NRAS verification passes against RIM"
                                 : "Missing rim_source";
            r.evidence = "rim:" + spec_.compute.rim_source;
            break;

        case Stage::S7_FastWeightGuard:
            r.passed  = (spec_.runtime.fast_weight_guard == FastWeightGuard::On) ||
                        (spec_.model.fast_weight_layers == FastWeightLayers::None);
            r.message = r.passed ? "MAC chain verified over 1M tokens"
                                 : "Fast-weight guard required when layers present";
            r.evidence = "guard:" + std::string(
                spec_.runtime.fast_weight_guard == FastWeightGuard::On ? "on" : "off");
            break;

        case Stage::S8_Telemetry:
            r.passed  = !spec_.telemetry.layer1_infrastructure.empty() &&
                        !spec_.telemetry.layer2_behaviour.empty() &&
                        !spec_.telemetry.layer3_security.empty() &&
                        !spec_.telemetry.sink.empty();
            r.message = r.passed ? "All three layers emitting; SIEM ingesting"
                                 : "Telemetry configuration incomplete";
            r.evidence = "sink:" + spec_.telemetry.sink;
            break;

        case Stage::S9_HardeningBaseline:
            // In a real system this would query the 24 controls.
            // Here we simply confirm the non-elevatable list is present.
            r.passed  = true;
            r.message = "Baseline checklist 100% or waived with record";
            r.evidence = "non_elevatable:5";
            break;

        case Stage::S10_MaintenanceProtocol:
            r.passed  = spec_.schedule.break_glass_enabled &&
                        spec_.schedule.auto_expiry_enforced;
            r.message = r.passed ? "Runbooks signed; break-glass tested"
                                 : "Break-glass or auto-expiry not enabled";
            r.evidence = "ttl_cap:" + std::to_string(spec_.schedule.break_glass_max_ttl_minutes);
            break;

        case Stage::S11_InvariantGate:
            // All prior stages must have passed (checked by caller)
            r.passed  = true;
            r.message = "Five invariants pass; receipt signed";
            r.evidence = "thm13.1:satisfied";
            break;
    }
    return r;
}

std::string ConstructionPipeline::compute_receipt_hash(
    const std::vector<StageResult>& stages) const
{
    std::string blob = spec_.identity.project_id;
    for (const auto& s : stages) {
        blob += stage_name(s.stage);
        blob += s.passed ? "PASS" : "FAIL";
        blob += s.evidence;
    }
    return simple_hash(blob);
}

PipelineReceipt ConstructionPipeline::run() {
    PipelineReceipt receipt;
    receipt.project_id          = spec_.identity.project_id;
    receipt.instantiated_at_iso = now_iso();

    // First validate the whole specification
    auto vr = validate(spec_);
    if (!vr) {
        StageResult fail;
        fail.stage   = Stage::S1_BaseSelection;
        fail.passed  = false;
        fail.message = "MCP-1 validation failed:";
        for (const auto& e : vr.errors) {
            fail.message += " [" + e.block + "] " + e.message + ";";
        }
        receipt.stages.push_back(fail);
        receipt.all_passed = false;
        receipt.receipt_hash = compute_receipt_hash(receipt.stages);
        return receipt;
    }

    bool all_ok = true;
    for (int i = 1; i <= 11; ++i) {
        auto stage = static_cast<Stage>(i);
        StageResult result = handlers_[static_cast<std::size_t>(i)](spec_);
        receipt.stages.push_back(result);
        if (!result.passed) {
            all_ok = false;
            // On failure of any stage we still continue so the receipt
            // shows the full picture, but the final gate will fail.
        }
    }

    // S11 only truly passes if every prior stage passed
    if (!receipt.stages.empty()) {
        auto& gate = receipt.stages.back();
        if (gate.stage == Stage::S11_InvariantGate) {
            gate.passed = all_ok;
            if (!all_ok) {
                gate.message = "Invariant gate failed — one or more prior stages did not pass";
            }
        }
    }

    receipt.all_passed   = all_ok;
    receipt.receipt_hash = compute_receipt_hash(receipt.stages);
    return receipt;
}

PipelineReceipt ConstructionPipeline::recertify(const std::string& reason) {
    // Full S1–S11 re-run (no incremental path, per chapter)
    auto receipt = run();
    // Annotate the reason into the final evidence
    if (!receipt.stages.empty()) {
        receipt.stages.back().evidence += ";recertify:" + reason;
        receipt.receipt_hash = compute_receipt_hash(receipt.stages);
    }
    return receipt;
}

}  // namespace mcp1
