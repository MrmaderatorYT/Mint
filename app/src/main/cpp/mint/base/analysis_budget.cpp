#include "mint/base/analysis_budget.h"

namespace mint::budget {
namespace {
thread_local Limits active;
thread_local Counter* graph = nullptr;
}

const Limits& limits() { return active; }

ElfLimits& elfLimits() {
    thread_local ElfLimits limits;
    return limits;
}

Scope::Scope(const Limits& limits) : previous_(active) { active = limits; }
Scope::~Scope() { active = previous_; }

GraphScope::GraphScope() : edges_("CFG edges", limits().edges), previous_(graph) { graph = &edges_; }
GraphScope::~GraphScope() { graph = previous_; }
void GraphScope::charge(size_t count) {
    if (graph != nullptr) graph->charge(count);
}

}  // namespace mint::budget
