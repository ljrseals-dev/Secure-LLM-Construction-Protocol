#pragma once
/**
 * MCP-1 · Secure LLM Construction Specification · C++ types
 * Derived directly from Chapter 14 / MCP-1 v1.0
 *
 * Unfilled slots are hard errors. Silent defaults are forbidden.
 */

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcp1 {

// ─── Enumerations matching the schema ───────────────────────────────────────

enum class DataClassification { Public, Internal, Confidential, Regulated };
enum class Architecture       { Dense, MoE };
enum class FastWeightLayers   { None, LinearAttn, DeltaNet };
enum class WeightFormatIn     { Safetensors, Other };
enum class SpectralProtection { Off, LoREnc };
enum class KeyCustody         { Kms, Hsm, File };
enum class MerkleAnchoring    { On, Off };
enum class DeploymentTarget   { Cloud, OnPrem, Edge };
enum class TeeRequired        { Yes, No };
enum class TeeTechnology      { IntelTdx, AmdSevSnp, NvidiaCc };
enum class FastWeightGuard    { On, Off };
enum class MacCheckInterval   { EveryUpdate, EveryK };
enum class ElevationState {
    Normal,
    ScheduledRelaxed,
    BreakGlassActive,
    ReadOnlyDiag,
    Quarantine
};

// ─── Non-elevatable controls (Chapter 14.4.2) ───────────────────────────────
// These five controls may never be disabled or relaxed under any mode.

enum class NonElevatableControl : std::uint8_t {
    ArtifactSignatureVerification = 0,  // Invariant 1
    AttestationGatedKeyRelease,         // Invariant 2
    FastWeightMacChain,                 // Invariant 3
    SafetensorsOnlyPolicy,
    OffHostElevationLogging
};

constexpr std::array<NonElevatableControl, 5> kNonElevatableControls = {
    NonElevatableControl::ArtifactSignatureVerification,
    NonElevatableControl::AttestationGatedKeyRelease,
    NonElevatableControl::FastWeightMacChain,
    NonElevatableControl::SafetensorsOnlyPolicy,
    NonElevatableControl::OffHostElevationLogging
};

constexpr std::string_view to_string(NonElevatableControl c) {
    switch (c) {
        case NonElevatableControl::ArtifactSignatureVerification: return "ArtifactSignatureVerification (Inv.1)";
        case NonElevatableControl::AttestationGatedKeyRelease:     return "AttestationGatedKeyRelease (Inv.2)";
        case NonElevatableControl::FastWeightMacChain:             return "FastWeightMacChain (Inv.3)";
        case NonElevatableControl::SafetensorsOnlyPolicy:          return "SafetensorsOnlyPolicy";
        case NonElevatableControl::OffHostElevationLogging:        return "OffHostElevationLogging";
    }
    return "Unknown";
}

// ─── Eleven construction stages (Chapter 14.2) ──────────────────────────────

enum class Stage : std::uint8_t {
    S1_BaseSelection = 1,
    S2_SpectralProtection,
    S3_SafetensorsConversion,
    S4_SigningMerkle,
    S5_ServingTopology,
    S6_AttestationKeyRelease,
    S7_FastWeightGuard,
    S8_Telemetry,
    S9_HardeningBaseline,
    S10_MaintenanceProtocol,
    S11_InvariantGate
};

constexpr std::string_view stage_name(Stage s) {
    switch (s) {
        case Stage::S1_BaseSelection:         return "S1 Base model selection and licence audit";
        case Stage::S2_SpectralProtection:    return "S2 Spectral protection (LoREnc or equivalent)";
        case Stage::S3_SafetensorsConversion: return "S3 Safetensors conversion and header audit";
        case Stage::S4_SigningMerkle:         return "S4 Signing and Merkle anchoring";
        case Stage::S5_ServingTopology:       return "S5 Serving topology";
        case Stage::S6_AttestationKeyRelease: return "S6 Attestation and key release";
        case Stage::S7_FastWeightGuard:       return "S7 Fast-weight guard injection";
        case Stage::S8_Telemetry:             return "S8 Telemetry deployment (three-layer)";
        case Stage::S9_HardeningBaseline:     return "S9 Hardening baseline";
        case Stage::S10_MaintenanceProtocol:  return "S10 Maintenance protocol activation";
        case Stage::S11_InvariantGate:        return "S11 Invariant verification gate";
    }
    return "Unknown stage";
}

// ─── Block structures ───────────────────────────────────────────────────────

struct Block1_Identity {
    std::string project_id;
    std::string owner_of_record;
    std::string security_approver;          // must differ from owner
    DataClassification data_classification{};
    std::vector<std::string> applicable_regimes;
};

struct Block2_Model {
    std::string base_model;
    std::string base_licence;
    std::string parameter_count;
    Architecture architecture{};
    FastWeightLayers fast_weight_layers{};
    WeightFormatIn weight_format_in{};
    // weight_format_out is hard-coded to safetensors (Invariant 1)
};

struct Block3_Protection {
    SpectralProtection spectral_protection{};
    // encryption_at_rest fixed: AES-256-GCM + HKDF-SHA256
    KeyCustody key_custody{};
    // signing fixed: OpenSSF model-signing >= 1.1.1
    MerkleAnchoring merkle_anchoring{};
};

struct Block4_Compute {
    DeploymentTarget deployment_target{};
    TeeRequired tee_required{};
    TeeTechnology tee_technology{};
    std::string attestation_service;
    std::string rim_source;
    // key_release_policy fixed: release_iff(attestation_measurement == rim)
};

struct Block5_Runtime {
    FastWeightGuard fast_weight_guard{};
    // mac_algorithm fixed: BLAKE3-keyed
    MacCheckInterval mac_check_interval{};
    // on_mismatch_action fixed: halt_and_attest  (never log_only)
};

struct Block6_Telemetry {
    std::vector<std::string> layer1_infrastructure;
    std::vector<std::string> layer2_behaviour;
    std::vector<std::string> layer3_security;
    // retention.raw_prompts fixed: discard_after_aggregation
    std::string sink;
    std::string quality_gate;
};

struct Block7_Compliance {
    // data_minimisation fixed: enforced at telemetry emitter
    int retention_ceiling_days{0};
    std::string subject_access_path;
    std::vector<std::string> logging_obligations;
    std::vector<std::string> prohibited_telemetry;
};

struct BreakGlassAuthorisers {
    int required{2};
    int of{0};
    std::vector<std::string> named_principals;
};

struct Block8_ServiceSchedule {
    std::string maintenance_windows;        // cron + timezone
    std::vector<std::string> blackout_dates;
    bool break_glass_enabled{true};         // must be true
    BreakGlassAuthorisers break_glass_authorisers;
    int break_glass_max_ttl_minutes{30};    // hard cap 60
    std::vector<std::string> break_glass_scope;  // never "all"
    // break_glass_logging fixed: append_only + off-host mirror
    bool auto_expiry_enforced{true};        // must be true
};

struct Block9_ExitCriteria {
    // invariant_gate fixed: all five must pass
    // evidence_bundle fixed
    std::vector<std::string> re_certification_trigger;
    // rollback_target fixed: last signed receipt
};

// ─── Full MCP-1 instantiation ───────────────────────────────────────────────

struct Mcp1Spec {
    static constexpr std::string_view kVersion = "1.0";

    Block1_Identity        identity;
    Block2_Model           model;
    Block3_Protection      protection;
    Block4_Compute         compute;
    Block5_Runtime         runtime;
    Block6_Telemetry       telemetry;
    Block7_Compliance      compliance;
    Block8_ServiceSchedule schedule;
    Block9_ExitCriteria    exit_criteria;
};

// ─── Validation result ──────────────────────────────────────────────────────

struct ValidationError {
    std::string block;
    std::string message;
};

struct ValidationResult {
    bool ok{false};
    std::vector<ValidationError> errors;

    explicit operator bool() const { return ok; }
};

// ─── Elevation / break-glass request ────────────────────────────────────────

struct BreakGlassRequest {
    std::string incident_ticket_id;
    std::vector<std::string> authoriser_ids;   // must satisfy 2-of-N
    std::vector<std::string> requested_scope;  // must be subset of allowed
    int requested_ttl_minutes{30};
};

struct ElevationRecord {
    std::string ticket_id;
    ElevationState state{ElevationState::Normal};
    std::vector<std::string> actors;
    std::vector<std::string> scope;
    int ttl_minutes{0};
    bool expired{false};
    std::string start_iso;
    std::string end_iso;
};

}  // namespace mcp1
