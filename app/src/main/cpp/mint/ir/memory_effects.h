#pragma once

#include "mint/ir/memory_analysis.h"

namespace mint {
/// The analysis behind `MemoryAnalysisOptions::convention`. The assumptions are
/// listed there. Fails when the architecture has no described convention, when a
/// callee contradicts it or when a bound is reached; the caller then uses the
/// strict analysis, and `result` stays untouched.
Status analyzeMemoryEffects(const SsaFunction& function, const MemoryAnalysisOptions& options, MemoryAnalysis* result);
}  // namespace mint
