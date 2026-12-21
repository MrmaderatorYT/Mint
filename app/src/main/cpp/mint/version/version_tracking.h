#pragma once

#include <string>
#include <vector>

#include "mint/version/binary_diff.h"

namespace mint {
class Session;
struct ConfirmedFunctionMatch {
    Address source = 0, target = 0;
    std::string sourceCode, targetCode, sourceTopology, targetTopology;
};
struct TrackingState {
    std::string sourceIdentity, targetIdentity;
    std::vector<ConfirmedFunctionMatch> confirmed;
};
// How the destination was bound. `kProvenIdentity` is an exact decoded
// instruction correspondence: the source address itself proves the target
// address. `kManualCandidate` is the approximate case — a manually confirmed
// function pair with no exact proof at that address — and is offered, not
// applied, until the caller accepts candidates.
enum class TransferBinding : u8 { kProvenIdentity, kManualCandidate };
struct AnnotationTransfer {
    Address source = 0, target = 0;
    std::string kind, value;
    TransferBinding binding = TransferBinding::kProvenIdentity;
    // Identity binding: the confirmed pair that authorizes this row and why that
    // pair proves it. A transfer row is never explainable without both.
    Address sourceMatch = 0, targetMatch = 0;
    std::string evidence;
};
struct TransferIssue {
    Address source = 0, target = kNoAddress;
    std::string kind, reason;
};
enum class TransferConflictKind : u8 {
    kOccupiedTarget,      // target already has that kind at the mapped address
    kAmbiguousMapping,    // two confirmed pairs claim the annotation
    kDuplicateDestination,// two source annotations land on one destination key
    kUnprovenIdentity,    // class needs exact proof the pair does not give
};
struct TransferConflict {
    Address source = 0;
    std::string kind, existing, incoming, reason;
    TransferConflictKind reasonKind = TransferConflictKind::kUnprovenIdentity;
    // Every candidate the conflict has; kAmbiguousMapping lists all of them so
    // the user chooses instead of the code guessing.
    std::vector<Address> candidates;
};
// An automatically detected ambiguity group that has no confirmed pair yet. The
// preview offers it for a manual decision and records both candidate sets.
struct AmbiguousTransfer {
    std::vector<Address> sources, targets;
    std::string reason;
};
struct TransferPlan {
    std::string sourceIdentity, targetIdentity;
    TrackingState authorization;
    // Set before calling planAnnotationTransfer to make manual candidates
    // applicable rows. Off is the preview-only default: offered, never applied.
    bool acceptCandidates = false;
    // Proven rows, plus accepted manual candidates when acceptCandidates is on.
    std::vector<AnnotationTransfer> edits;
    // Manual candidates that stay offers while acceptCandidates is off.
    std::vector<AnnotationTransfer> candidates;
    std::vector<TransferConflict> conflicts;
    std::vector<TransferIssue> skipped;
    std::vector<AmbiguousTransfer> ambiguous;
};
// Exactly the applied rows, so undo restores the pre-apply annotation set
// without re-planning against a target that has since changed.
struct TransferReceipt {
    std::string sourceIdentity, targetIdentity;
    std::vector<AnnotationTransfer> applied;
};
struct TransferResult {
    size_t applied = 0, skipped = 0;
    bool rolledBack = false;
    TransferReceipt receipt;
};

// Manual authorization: an automatic diff candidate is never a transfer grant.
// The caller must obtain this explicit decision from the user. Pairs are checked
// against current native functions and are always one-to-one.
Status confirmFunctionMatch(const Session& source, const Session& target,
                            Address sourceEntry, Address targetEntry, TrackingState* state);
Status validateTracking(const Session& source, const Session& target, const TrackingState& state);

// Portable little-endian, versioned, CRC-checked <=16 MiB file. save is create-only
// and publishes a complete fsync'ed candidate atomically; it never overwrites
// an input, an existing tracking file, a project or any other existing file.
Status saveTracking(const Session& source, const Session& target,
                    const TrackingState& state, const std::string& path);
Status loadTracking(const Session& source, const Session& target,
                    const std::string& path, TrackingState* state);

// Only name/comment/bookmark/prototype/patch and the project-level type library
// are eligible, and every class has its own contract:
//   name              any confirmed pair; exact entry proof makes it applicable,
//                     an approximate pair only offers it (candidate).
//   comment/bookmark  an exact decoded instruction correspondence at the address.
//   prototype         an exact correspondence of both function entries.
//   patch             an exactly corresponded, file-backed target instruction.
//   type-library      project-level (address 0): only when every confirmed entry
//                     is exactly corresponded, because the library is not bound to
//                     one function.
// Types and patches therefore never move on an approximate match. The preview
// names the binding pair and the evidence per row; occupancy, ambiguity and
// duplicate destinations become TransferConflict entries. Data, function seeds,
// source identity, locals and signature libraries stay out of contract.
Status planAnnotationTransfer(const Session& source, const Session& target,
                              const TrackingState& state, TransferPlan* plan,
                              bool acceptCandidates = false);
// Revalidates the whole plan against the current target, then applies every row
// as one transaction: a failure at any row undoes the completed rows and reports
// rolledBack instead of leaving a half transfer. On success the result carries
// the receipt undoAnnotationTransfer needs.
Status applyAnnotationTransfer(const Session& source, Session* target,
                               const TransferPlan& plan, TransferResult* result);
// Restores exactly the pre-apply annotation set. It refuses when the target no
// longer holds the transferred values, and a failed undo redoes the rows it had
// already reverted.
Status undoAnnotationTransfer(Session* target, const TransferReceipt& receipt);
std::string trackingText(const TrackingState& state);
std::string transferPlanText(const TransferPlan& plan);
std::string transferReceiptText(const TransferReceipt& receipt);

}  // namespace mint
