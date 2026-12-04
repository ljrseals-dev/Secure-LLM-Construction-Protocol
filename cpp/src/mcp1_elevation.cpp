#include "mcp1_elevation.hpp"
#include "mcp1_validate.hpp"
#include <algorithm>
#include <ctime>
#include <iomanip>
#include <sstream>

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

}  // namespace

ElevationStateMachine::ElevationStateMachine(const Block8_ServiceSchedule& schedule,
                                             LogSink off_host_log)
    : schedule_(schedule), off_host_log_(std::move(off_host_log)) {}

void ElevationStateMachine::emit_log(const std::string& msg) const {
    if (off_host_log_) {
        off_host_log_("[OFF-HOST] " + msg);
    }
}

bool ElevationStateMachine::authorisers_ok(const BreakGlassRequest& req) const {
    if (static_cast<int>(req.authoriser_ids.size()) < schedule_.break_glass_authorisers.required) {
        return false;
    }
    // Every supplied authoriser must be in the named-principal list
    for (const auto& id : req.authoriser_ids) {
        const auto& list = schedule_.break_glass_authorisers.named_principals;
        if (std::find(list.begin(), list.end(), id) == list.end()) {
            return false;
        }
    }
    return true;
}

bool ElevationStateMachine::scope_ok(const BreakGlassRequest& req) const {
    if (req.requested_scope.empty()) return false;
    for (const auto& sc : req.requested_scope) {
        // Never allow elevation of non-elevatable controls
        if (is_non_elevatable(sc)) return false;
        // Scope must be a subset of the configured allowed scope
        const auto& allowed = schedule_.break_glass_scope;
        if (std::find(allowed.begin(), allowed.end(), sc) == allowed.end()) {
            return false;
        }
    }
    return true;
}

bool ElevationStateMachine::enter_scheduled_relaxed(const std::string& window_id) {
    if (state_ != ElevationState::Normal) return false;
    state_ = ElevationState::ScheduledRelaxed;
    emit_log("SCHEDULED_RELAXED entered for window " + window_id);
    return true;
}

void ElevationStateMachine::exit_scheduled_relaxed() {
    if (state_ == ElevationState::ScheduledRelaxed) {
        state_ = ElevationState::Normal;
        emit_log("SCHEDULED_RELAXED exited (window closed)");
    }
}

std::optional<ElevationRecord> ElevationStateMachine::request_break_glass(
    const BreakGlassRequest& req)
{
    if (state_ != ElevationState::Normal && state_ != ElevationState::ScheduledRelaxed) {
        emit_log("BREAK_GLASS rejected: invalid current state");
        return std::nullopt;
    }
    if (!schedule_.break_glass_enabled) {
        emit_log("BREAK_GLASS rejected: disabled in schedule");
        return std::nullopt;
    }
    if (!authorisers_ok(req)) {
        emit_log("BREAK_GLASS rejected: authoriser quorum or identity failure");
        return std::nullopt;
    }
    if (!scope_ok(req)) {
        emit_log("BREAK_GLASS rejected: scope escalation or non-elevatable control");
        return std::nullopt;
    }
    if (req.requested_ttl_minutes < 1 ||
        req.requested_ttl_minutes > schedule_.break_glass_max_ttl_minutes) {
        emit_log("BREAK_GLASS rejected: TTL out of bounds");
        return std::nullopt;
    }

    // Issue the elevation
    ElevationRecord rec;
    rec.ticket_id   = req.incident_ticket_id;
    rec.state       = ElevationState::BreakGlassActive;
    rec.actors      = req.authoriser_ids;
    rec.scope       = req.requested_scope;
    rec.ttl_minutes = req.requested_ttl_minutes;
    rec.expired     = false;
    rec.start_iso   = now_iso();

    state_  = ElevationState::BreakGlassActive;
    active_ = rec;
    expiry_ = Clock::now() + std::chrono::minutes(req.requested_ttl_minutes);

    emit_log("BREAK_GLASS_ACTIVE issued ticket=" + rec.ticket_id +
             " ttl=" + std::to_string(rec.ttl_minutes) + "m");

    return rec;
}

void ElevationStateMachine::force_expiry() {
    if (state_ == ElevationState::BreakGlassActive && active_) {
        active_->expired  = true;
        active_->end_iso  = now_iso();
        emit_log("BREAK_GLASS expired ticket=" + active_->ticket_id);
        state_  = ElevationState::Normal;
        active_.reset();
    } else if (state_ == ElevationState::ScheduledRelaxed) {
        exit_scheduled_relaxed();
    }
}

bool ElevationStateMachine::enter_read_only_diag(const std::string& principal) {
    if (state_ != ElevationState::Normal) return false;
    state_ = ElevationState::ReadOnlyDiag;
    emit_log("READ_ONLY_DIAG entered by " + principal);
    return true;
}

void ElevationStateMachine::quarantine(const std::string& reason) {
    state_ = ElevationState::Quarantine;
    if (active_) {
        active_->expired = true;
        active_->end_iso = now_iso();
    }
    active_.reset();
    emit_log("QUARANTINE entered: " + reason);
}

bool ElevationStateMachine::can_relax(const std::string& control_name) const {
    if (is_non_elevatable(control_name)) return false;
    return state_ == ElevationState::ScheduledRelaxed ||
           state_ == ElevationState::BreakGlassActive;
}

bool ElevationStateMachine::is_elevated() const {
    return state_ == ElevationState::ScheduledRelaxed ||
           state_ == ElevationState::BreakGlassActive;
}

const ElevationRecord* ElevationStateMachine::active_record() const {
    return active_ ? &*active_ : nullptr;
}

}  // namespace mcp1
