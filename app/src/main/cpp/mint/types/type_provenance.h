#pragma once

#include <string>
#include <vector>

#include "mint/base/status.h"
#include "mint/base/types.h"

namespace mint {

// Ranked provenance for one claimed type fact. The precedence is fixed and
// total: a user declaration beats a supported authoritative debug fact, which
// beats analysis evidence, which beats a heuristic suggestion. Losing facts are
// kept instead of overwritten, so a conflict is visible rather than resolved by
// silence.
//
// A debug fact is metadata, not truth. When the imported metadata is stale or
// names an encoding this build cannot represent, the fact keeps its debug rank
// label and gains a caveat, but ranks below analysis evidence: the caveat is
// part of the ordering, not a comment bolted onto it.
enum class TypeProvenanceRank : u8 {
    kUserDeclaration = 0,
    kDebugFact = 1,
    // Derived from code. Any single pass is a structural argument, so it is
    // proven only for the scope that pass reasoned about.
    kAnalysisEvidence = 2,
    // A value read from a running target. One run is a sample, never an
    // all-path proof: the other branch may hold a different shape.
    kRuntimeObservation = 3,
    kHeuristicSuggestion = 4,
};

enum TypeProvenanceCaveat : u8 {
    kCaveatNone = 0,
    // The imported debug object/section was itself partial or unverified.
    kCaveatStaleImport = 1,
    // The metadata names a type whose storage this build cannot represent; the
    // fact carries no declaration, only the name.
    kCaveatUnsupportedEncoding = 2,
    // The layout holds the fields that code was seen to use. Other fields and the
    // full size are unknown.
    kCaveatObservedFields = 4,
};

// What a consumer may do with the effective fact of one subject. The bound is
// derived from the rank and its caveats, so no factory can hand out a proof.
// A confidence number is stored beside it but never feeds this function: saying
// "95% sure" is not the same as having an argument.
enum class TypeProofBound : u8 {
    kProven,     // An argument covers the recorded scope (decision, metadata, code).
    kSampled,    // True for what was observed or for the metadata as read.
    kSuggestive, // No argument, only a guess.
};

// Why a fact lost. Machine-readable, so a consumer can say what happened
// without parsing the rendered text.
enum class TypeProvenanceReason : u8 {
    kOutranked, // The winner stands at a strictly higher precedence.
    kCaveated,  // Same rank, but the suppressed fact carries a caveat.
    kEqualRank, // Identical precedence and a different value: a recorded tie.
};

const char* typeProvenanceRankName(TypeProvenanceRank rank);
const char* typeProvenanceCaveatName(u8 caveat);
const char* typeProofBoundName(TypeProofBound bound);
const char* typeProvenanceReasonName(TypeProvenanceReason reason);

struct TypeProvenanceFact {
    std::string subject;
    // DataTypeManager DSL. Empty only for an unsupported debug encoding, which
    // has a name and nothing representable behind it.
    std::string expression;
    TypeProvenanceRank rank = TypeProvenanceRank::kUserDeclaration;
    u8 caveats = kCaveatNone;
    // Producer's own 0..100 estimate. Stored, rendered, and deliberately absent
    // from precedence() and bound().
    u8 confidence = 0;
    // What the fact was derived from, e.g. `dwarf:0x1a2b`, `0x401000:ssa`,
    // `run:3@0x7f0012`. Sorted and deduplicated. Empty for a plain user
    // declaration.
    std::vector<std::string> dependencies;
    // Lower wins. A supported fact takes its rank slot; a caveated debug fact
    // slips between analysis evidence and runtime observation, and a caveated
    // fact of any other rank is demoted by one place the same way.
    u32 precedence() const;
    TypeProofBound bound() const;
    bool proven() const { return bound() == TypeProofBound::kProven; }
};

struct TypeProvenanceConflict {
    std::string subject;
    // Index into facts(): the effective fact and every fact it suppresses.
    size_t winner = 0;
    std::vector<size_t> suppressed;
    // Parallel to suppressed: why each of those facts lost.
    std::vector<TypeProvenanceReason> reasons;
    // True when two facts share the winning precedence with different values.
    // The tie-break is insertion order; the caller is meant to show it.
    bool tied = false;
};

// Deliberately dependency-free: the store knows ranks, not where they came
// from. Producers rank their own facts, and the owning DataTypeManager decides
// which fact may materialise into a declaration.
class TypeProvenance {
public:
    static constexpr size_t kMaxFacts = 8192;
    static constexpr size_t kMaxSubjectBytes = 128;
    static constexpr size_t kMaxExpressionBytes = 16384;
    static constexpr size_t kMaxDependencies = 8;
    static constexpr size_t kMaxDependencyBytes = 96;

    // Adds a fact unless an identical one (same subject, rank, caveats and
    // expression) already exists; re-adding it merges dependencies and keeps the
    // higher confidence instead of losing the second piece of evidence. Facts of
    // the same subject and rank with a different expression are both kept: that
    // is a same-rank disagreement.
    Status add(const std::string& subject, const std::string& expression,
               TypeProvenanceRank rank, u8 caveats = kCaveatNone, u8 confidence = 0,
               const std::vector<std::string>& dependencies = {});
    // Drops only the facts of one subject at one rank. Used when a producer
    // replaces its own previous statement instead of adding evidence to it.
    void drop(const std::string& subject, TypeProvenanceRank rank);
    void dropSubject(const std::string& subject);
    // Re-labels every fact, e.g. when an already parsed library turns out to be
    // imported debug metadata. Caveats are preserved; the caller is expected to
    // reconcile the owning library afterwards.
    void restamp(TypeProvenanceRank rank);
    // ORs caveats into every fact of a rank, used when imported metadata turns
    // out to be stale after it was already parsed.
    void caveat(TypeProvenanceRank rank, u8 caveats);

    const std::vector<TypeProvenanceFact>& facts() const { return facts_; }
    bool empty() const { return facts_.empty(); }
    std::vector<std::string> subjects() const;
    const TypeProvenanceFact* effective(const std::string& subject) const;
    std::vector<TypeProvenanceConflict> conflicts() const;
    // Effective proof bound of a subject. An unknown subject is suggestive, not
    // proven: absence is not an argument.
    TypeProofBound bound(const std::string& subject) const;
    // True only when an effective fact is bound-proven and no other fact records
    // a different value at the same precedence. A tie is contested, so it does
    // not count as proof even when both facts are individually proven.
    bool proven(const std::string& subject) const;

    // Text for the type view. Empty when nothing but plain user declarations is
    // recorded, so an ordinary library stays quiet.
    std::string render() const;
    // Stable record format, one fact per line:
    //   <rank letter><caveat digits>[;c<confidence>][;d<dependency>,...] <subject>=<expression>
    // The rank letter is U/D/A/O/H; caveat digits are 1 or 2 and may combine.
    // The optional `c` and `d` segments are written only when the fact has a
    // non-zero confidence or dependencies.
    std::string serialize() const;
    // Merges records into the existing store. Whole-input validation: a broken
    // record leaves the store untouched.
    Status deserialize(const std::string& text);

private:
    Status validate(const TypeProvenanceFact& fact) const;
    std::vector<TypeProvenanceFact> facts_;
};

}  // namespace mint
