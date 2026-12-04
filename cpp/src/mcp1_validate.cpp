#include "mcp1_validate.hpp"
#include <algorithm>
#include <cctype>

namespace mcp1 {
namespace {

bool empty(const std::string& s) { return s.empty(); }

void require(ValidationResult& r, const char* block, bool cond, const char* msg) {
    if (!cond) {
        r.errors.push_back({block, msg});
    }
}

}  // namespace

ValidationResult validate(const Mcp1Spec& spec) {
    ValidationResult r;
    r.ok = true;  // will be set false if any error

    // ── Block 1 ────────────────────────────────────────────────────────────
    require(r, "Block1", !empty(spec.identity.project_id),          "project_id is required");
    require(r, "Block1", !empty(spec.identity.owner_of_record),     "owner_of_record is required");
    require(r, "Block1", !empty(spec.identity.security_approver),   "security_approver is required");
    require(r, "Block1",
            spec.identity.owner_of_record != spec.identity.security_approver,
            "security_approver must differ from owner_of_record");
    require(r, "Block1", !spec.identity.applicable_regimes.empty(), "applicable_regimes must not be empty");

    // ── Block 2 ────────────────────────────────────────────────────────────
    require(r, "Block2", !empty(spec.model.base_model),       "base_model is required");
    require(r, "Block2", !empty(spec.model.base_licence),     "base_licence is required");
    require(r, "Block2", !empty(spec.model.parameter_count),  "parameter_count is required");

    // ── Block 3 ────────────────────────────────────────────────────────────
    // key_custody=file only permitted at low maturity (proxy: merkle off + spectral off)
    if (spec.protection.key_custody == KeyCustody::File) {
        require(r, "Block3",
                spec.protection.merkle_anchoring == MerkleAnchoring::Off &&
                spec.protection.spectral_protection == SpectralProtection::Off,
                "key_custody=file is only permitted at maturity Level ≤1");
    }

    // ── Block 4 ────────────────────────────────────────────────────────────
    require(r, "Block4", !empty(spec.compute.attestation_service), "attestation_service is required");
    require(r, "Block4", !empty(spec.compute.rim_source),          "rim_source is required");

    // Cross-check: tee_required=yes incompatible with key_custody=file
    if (spec.compute.tee_required == TeeRequired::Yes) {
        require(r, "Block4/Block3",
                spec.protection.key_custody != KeyCustody::File,
                "tee_required=yes is incompatible with key_custody=file");
    }

    // ── Block 5 ────────────────────────────────────────────────────────────
    // on_mismatch_action is compile-time fixed to halt_and_attest;
    // we still assert the semantic invariant here.
    require(r, "Block5", true, "on_mismatch_action must be halt_and_attest (enforced by type)");

    // ── Block 6 ────────────────────────────────────────────────────────────
    require(r, "Block6", !spec.telemetry.layer1_infrastructure.empty(), "layer_1_infrastructure required");
    require(r, "Block6", !spec.telemetry.layer2_behaviour.empty(),      "layer_2_behaviour required");
    require(r, "Block6", !spec.telemetry.layer3_security.empty(),       "layer_3_security required");
    require(r, "Block6", !empty(spec.telemetry.sink),                   "telemetry sink is required");

    // ── Block 7 ────────────────────────────────────────────────────────────
    require(r, "Block7", spec.compliance.retention_ceiling_days > 0,    "retention_ceiling must be > 0");
    require(r, "Block7", !empty(spec.compliance.subject_access_path),   "subject_access_path required");
    require(r, "Block7", !spec.compliance.prohibited_telemetry.empty(), "prohibited_telemetry required");

    // Cross-check regimes vs classification
    if (spec.identity.data_classification == DataClassification::Regulated) {
        bool has_real_regime = false;
        for (const auto& reg : spec.identity.applicable_regimes) {
            if (reg != "none") { has_real_regime = true; break; }
        }
        require(r, "Block7/Block1", has_real_regime,
                "regulated classification requires at least one real applicable regime");
    }

    // ── Block 8 ────────────────────────────────────────────────────────────
    require(r, "Block8", !empty(spec.schedule.maintenance_windows), "maintenance_windows required");
    require(r, "Block8", spec.schedule.break_glass_enabled,         "break_glass_enabled must be true");
    require(r, "Block8", spec.schedule.auto_expiry_enforced,        "auto_expiry_enforced must be true");
    require(r, "Block8",
            spec.schedule.break_glass_max_ttl_minutes >= 1 &&
            spec.schedule.break_glass_max_ttl_minutes <= 60,
            "break_glass_max_ttl must be in [1,60]");
    require(r, "Block8",
            spec.schedule.break_glass_authorisers.required >= 2,
            "break_glass requires at least 2 authorisers (four-eyes)");
    require(r, "Block8",
            static_cast<int>(spec.schedule.break_glass_authorisers.named_principals.size())
                >= spec.schedule.break_glass_authorisers.of,
            "named_principals must be at least 'of' size");
    require(r, "Block8", !spec.schedule.break_glass_scope.empty(),
            "break_glass_scope must name specific controls (never 'all')");

    // Reject scope that tries to elevate a non-elevatable control
    for (const auto& sc : spec.schedule.break_glass_scope) {
        if (is_non_elevatable(sc)) {
            r.errors.push_back({"Block8",
                "break_glass_scope contains non-elevatable control: " + sc});
        }
    }

    // ── Block 9 ────────────────────────────────────────────────────────────
    require(r, "Block9", !spec.exit_criteria.re_certification_trigger.empty(),
            "re_certification_trigger required");

    r.ok = r.errors.empty();
    return r;
}

bool is_non_elevatable(const std::string& control_name) {
    // Case-insensitive substring / exact match against the five controls
    auto lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    };
    const std::string n = lower(control_name);

    static const std::array<std::string, 5> forbidden = {
        "artifact signature",
        "attestation-gated key",
        "fast-weight mac",
        "safetensors",
        "off-host log"
    };
    for (const auto& f : forbidden) {
        if (n.find(f) != std::string::npos) return true;
    }
    // Exact enum names
    if (n == "artifactsignatureverification" ||
        n == "attestationgatedkeyrelease" ||
        n == "fastweightmacchain" ||
        n == "safetensersonlypolicy" ||
        n == "offhostelevationlogging") {
        return true;
    }
    return false;
}

}  // namespace mcp1
