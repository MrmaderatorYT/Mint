#pragma once

#include <functional>
#include <string>

namespace mint::testing {

/// Fault injection for the derived half of an edit transaction.
///
/// The authoritative overlay is already committed when this runs, so a `false`
/// return exercises the only stage a caller can still lose: publication of the
/// image, analysis and cache that the new revision implies. The session must
/// roll the revision back and report the failure; a hook that fired and left the
/// committed annotation live next to the previous analysis would be the mixture
/// the STATE-01 boundary forbids.
struct SessionEditHooks {
    /// Stages are "edit", "edit-batch", "undo" and "redo". An `edit-batch` stage
    /// covers every record of one atomic step, so the hook has to refuse all of
    /// them at once — a batch never publishes record by record.
    std::function<bool(const std::string& stage)> beforeRefresh;
    /// Runs at real cancellation checkpoints in patch discovery and publication.
    std::function<bool()> stopRefresh = {};
};

void setSessionEditHooks(SessionEditHooks hooks);
const SessionEditHooks& sessionEditHooks();

}  // namespace mint::testing
