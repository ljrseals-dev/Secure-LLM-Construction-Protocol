#pragma once
/**
 * MCP-1 validation — Chapter 14 Recipe 14.1 cross-checks
 * Unfilled slots → hard error. Cross-block conflicts → hard error.
 */

#include "mcp1_types.hpp"

namespace mcp1 {

ValidationResult validate(const Mcp1Spec& spec);

bool is_non_elevatable(const std::string& control_name);

}  // namespace mcp1
