#pragma once
/**
 * Governed elevation state machine — Chapter 14.4
 *
 * States: NORMAL, SCHEDULED_RELAXED, BREAK_GLASS_ACTIVE,
 *         READ_ONLY_DIAG, QUARANTINE
 *
 * Non-elevatable controls can never be relaxed.
 */

#include "mcp1_types.hpp"
#include <chrono>
#include <functional>
#include <string>

namespace mcp1 {

class ElevationStateMachine {
public:
    using Clock = std::chrono::system_clock;
    using TimePoint = Clock::time_point;
    using LogSink = std::function<void(const std::string&)>;

    explicit ElevationStateMachine(const Block8_ServiceSchedule& schedule,
                                   LogSink off_host_log = nullptr);

    ElevationState current() const { return state_; }

    // Mode A — scheduled window (automatic open/close)
    bool enter_scheduled_relaxed(const std::string& window_id);
    void exit_scheduled_relaxed();   // also called automatically by TTL

    // Mode B — governed break-glass
    // Returns empty optional on rejection (insufficient authorisers, scope
    // escalation, non-elevatable control requested, TTL > max, etc.)
    std::optional<ElevationRecord> request_break_glass(const BreakGlassRequest& req);

    // Forced expiry (TTL or manual)
    void force_expiry();

    // Mode C — permanent read-only diagnostic (never a bypass)
    bool enter_read_only_diag(const std::string& principal);

    // Any invariant violation → QUARANTINE
    void quarantine(const std::string& reason);

    // Query helpers
    bool can_relax(const std::string& control_name) const;
    bool is_elevated() const;

    const ElevationRecord* active_record() const;

private:
    Block8_ServiceSchedule schedule_;
    ElevationState state_{ElevationState::Normal};
    std::optional<ElevationRecord> active_;
    TimePoint expiry_{};
    LogSink off_host_log_;

    void emit_log(const std::string& msg) const;
    bool authorisers_ok(const BreakGlassRequest& req) const;
    bool scope_ok(const BreakGlassRequest& req) const;
};

}  // namespace mcp1
