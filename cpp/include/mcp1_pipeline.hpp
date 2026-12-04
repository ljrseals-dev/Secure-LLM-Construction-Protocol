#pragma once
/**
 * Eleven-stage construction pipeline — Chapter 14.2
 * Sequential S1–S7, then concurrent operational stages, final gate S11.
 */

#include "mcp1_types.hpp"
#include "mcp1_elevation.hpp"
#include <functional>
#include <string>
#include <vector>

namespace mcp1 {

struct StageResult {
    Stage stage;
    bool passed{false};
    std::string message;
    std::string evidence;   // hash, receipt id, etc.
};

struct PipelineReceipt {
    std::string project_id;
    std::string instantiated_at_iso;
    std::vector<StageResult> stages;
    bool all_passed{false};
    std::string receipt_hash;   // simple content hash of the evidence bundle
};

class ConstructionPipeline {
public:
    using StageHandler = std::function<StageResult(const Mcp1Spec&)>;

    explicit ConstructionPipeline(const Mcp1Spec& spec);

    // Register a custom handler for a stage (optional; defaults exist)
    void set_handler(Stage stage, StageHandler handler);

    // Run the full pipeline S1 → S11
    PipelineReceipt run();

    // Re-certification trigger (model change / RIM change / major dep bump)
    PipelineReceipt recertify(const std::string& reason);

private:
    Mcp1Spec spec_;
    std::array<StageHandler, 12> handlers_{};  // index 1..11

    StageResult default_handler(Stage s) const;
    std::string compute_receipt_hash(const std::vector<StageResult>&) const;
};

}  // namespace mcp1
