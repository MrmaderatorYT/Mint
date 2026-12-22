#include "mint/types/type_provenance.h"

#include <algorithm>
#include <set>
#include <sstream>

namespace mint {
namespace {

Status bad(const std::string& message) {
    return Status::error(ErrorCode::kBadFormat, "type provenance: " + message);
}

char rankLetter(TypeProvenanceRank rank) {
    switch (rank) {
        case TypeProvenanceRank::kUserDeclaration: return 'U';
        case TypeProvenanceRank::kDebugFact: return 'D';
        case TypeProvenanceRank::kAnalysisEvidence: return 'A';
        case TypeProvenanceRank::kRuntimeObservation: return 'O';
        case TypeProvenanceRank::kHeuristicSuggestion: return 'H';
    }
    return 'U';
}

bool parseRank(char letter, TypeProvenanceRank* rank) {
    switch (letter) {
        case 'U': *rank = TypeProvenanceRank::kUserDeclaration; return true;
        case 'D': *rank = TypeProvenanceRank::kDebugFact; return true;
        case 'A': *rank = TypeProvenanceRank::kAnalysisEvidence; return true;
        case 'O': *rank = TypeProvenanceRank::kRuntimeObservation; return true;
        case 'H': *rank = TypeProvenanceRank::kHeuristicSuggestion; return true;
    }
    return false;
}

bool onlyDigits(const std::string& text) {
    return std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

std::string caveatSuffix(u8 caveats) {
    std::string result;
    if (caveats & kCaveatStaleImport) result += ", stale import";
    if (caveats & kCaveatUnsupportedEncoding) result += ", unsupported encoding";
    if (caveats & kCaveatObservedFields) result += ", only the fields in use are known";
    return result;
}

}  // namespace

const char* typeProvenanceRankName(TypeProvenanceRank rank) {
    switch (rank) {
        case TypeProvenanceRank::kUserDeclaration: return "user declaration";
        case TypeProvenanceRank::kDebugFact: return "authoritative debug fact";
        case TypeProvenanceRank::kAnalysisEvidence: return "analysis evidence";
        case TypeProvenanceRank::kRuntimeObservation: return "runtime observation";
        case TypeProvenanceRank::kHeuristicSuggestion: return "heuristic suggestion";
    }
    return "user declaration";
}

const char* typeProvenanceCaveatName(u8 caveat) {
    switch (caveat) {
        case kCaveatStaleImport: return "stale import";
        case kCaveatUnsupportedEncoding: return "unsupported encoding";
        case kCaveatObservedFields: return "only the fields in use are known";
        default: return "none";
    }
}

const char* typeProofBoundName(TypeProofBound bound) {
    switch (bound) {
        case TypeProofBound::kProven: return "proven";
        case TypeProofBound::kSampled: return "sampled";
        case TypeProofBound::kSuggestive: return "suggestive";
    }
    return "suggestive";
}

const char* typeProvenanceReasonName(TypeProvenanceReason reason) {
    switch (reason) {
        case TypeProvenanceReason::kOutranked: return "outranked by a stronger origin";
        case TypeProvenanceReason::kCaveated: return "caveat at an equal rank";
        case TypeProvenanceReason::kEqualRank: return "equal rank and different value";
    }
    return "equal rank and different value";
}

u32 TypeProvenanceFact::precedence() const {
    // Order is user < supported debug < analysis < caveated debug < caveated
    // analysis < observation < caveated observation < heuristic < caveated
    // heuristic. A caveat costs a fact every supported place it cannot back: a
    // caveated debug fact loses to analysis evidence but still outranks a
    // heuristic, and a caveated fact never claims a rank it cannot support.
    // Every observation slot stays above every heuristic slot, because a guess
    // without a caveat is still a guess.
    switch (rank) {
        case TypeProvenanceRank::kUserDeclaration: return 0;
        case TypeProvenanceRank::kDebugFact: return caveats ? 3 : 1;
        case TypeProvenanceRank::kAnalysisEvidence: return caveats ? 4 : 2;
        case TypeProvenanceRank::kRuntimeObservation: return caveats ? 6 : 5;
        case TypeProvenanceRank::kHeuristicSuggestion: return caveats ? 8 : 7;
    }
    return 0;
}

TypeProofBound TypeProvenanceFact::bound() const {
    // Derived, never stored and never a function of confidence. A caveated debug
    // or analysis fact keeps its scope but loses the authority the caveat cannot
    // back, so it is a sample: true for the metadata as read, not for the code.
    switch (rank) {
        case TypeProvenanceRank::kUserDeclaration: return TypeProofBound::kProven;
        case TypeProvenanceRank::kDebugFact:
            return caveats ? TypeProofBound::kSampled : TypeProofBound::kProven;
        case TypeProvenanceRank::kAnalysisEvidence:
            return caveats ? TypeProofBound::kSampled : TypeProofBound::kProven;
        case TypeProvenanceRank::kRuntimeObservation: return TypeProofBound::kSampled;
        case TypeProvenanceRank::kHeuristicSuggestion: return TypeProofBound::kSuggestive;
    }
    return TypeProofBound::kSuggestive;
}

Status TypeProvenance::validate(const TypeProvenanceFact& fact) const {
    if (fact.subject.empty() || fact.subject.size() > kMaxSubjectBytes) return bad("invalid subject length");
    if (fact.subject.find_first_of("=\n\t") != std::string::npos) return bad("subject contains a separator");
    if (fact.expression.size() > kMaxExpressionBytes) return bad("expression exceeds 16 KiB");
    if (fact.expression.find('\n') != std::string::npos) return bad("expression contains a newline");
    if (fact.expression.empty() && !(fact.caveats & kCaveatUnsupportedEncoding) &&
        fact.rank == TypeProvenanceRank::kDebugFact)
        return bad("only an unsupported debug fact may carry no expression");
    if (fact.confidence > 100) return bad("confidence exceeds 100");
    if (fact.dependencies.size() > kMaxDependencies) return bad("more than 8 dependencies");
    for (const auto& dependency : fact.dependencies) {
        if (dependency.empty()) return bad("empty dependency");
        if (dependency.size() > kMaxDependencyBytes) return bad("dependency exceeds 96 bytes");
        // The record separators of the wire format.
        if (dependency.find_first_of(";, =\n\t") != std::string::npos)
            return bad("dependency contains a separator");
    }
    return Status::success();
}

Status TypeProvenance::add(const std::string& subject, const std::string& expression,
                           TypeProvenanceRank rank, u8 caveats, u8 confidence,
                           const std::vector<std::string>& dependencies) {
    TypeProvenanceFact fact{subject, expression, rank, caveats, confidence, dependencies};
    std::sort(fact.dependencies.begin(), fact.dependencies.end());
    fact.dependencies.erase(std::unique(fact.dependencies.begin(), fact.dependencies.end()),
                            fact.dependencies.end());
    auto status = validate(fact);
    if (!status.ok()) return status;
    for (auto& other : facts_) {
        if (other.subject != subject || other.rank != rank || other.caveats != caveats ||
            other.expression != expression)
            continue;
        // The same claim from the same origin twice is one fact. Its evidence is
        // additive, so neither the dependencies nor the higher confidence is
        // dropped just because the line was already present.
        for (const auto& dependency : fact.dependencies) other.dependencies.push_back(dependency);
        std::sort(other.dependencies.begin(), other.dependencies.end());
        other.dependencies.erase(std::unique(other.dependencies.begin(), other.dependencies.end()),
                                 other.dependencies.end());
        if (other.dependencies.size() > kMaxDependencies) return bad("more than 8 dependencies");
        other.confidence = std::max(other.confidence, fact.confidence);
        return Status::success();
    }
    if (facts_.size() >= kMaxFacts) return Status::error(ErrorCode::kTooLarge, "type provenance exceeds 8192 facts");
    facts_.push_back(std::move(fact));
    return Status::success();
}

void TypeProvenance::drop(const std::string& subject, TypeProvenanceRank rank) {
    facts_.erase(std::remove_if(facts_.begin(), facts_.end(), [&](const auto& fact) {
        return fact.subject == subject && fact.rank == rank;
    }), facts_.end());
}

void TypeProvenance::dropSubject(const std::string& subject) {
    facts_.erase(std::remove_if(facts_.begin(), facts_.end(), [&](const auto& fact) {
        return fact.subject == subject;
    }), facts_.end());
}

void TypeProvenance::restamp(TypeProvenanceRank rank) {
    for (auto& fact : facts_) fact.rank = rank;
}

void TypeProvenance::caveat(TypeProvenanceRank rank, u8 caveats) {
    for (auto& fact : facts_) if (fact.rank == rank) fact.caveats |= caveats;
}

std::vector<std::string> TypeProvenance::subjects() const {
    std::set<std::string> ordered;
    for (const auto& fact : facts_) ordered.insert(fact.subject);
    return {ordered.begin(), ordered.end()};
}

const TypeProvenanceFact* TypeProvenance::effective(const std::string& subject) const {
    const TypeProvenanceFact* best = nullptr;
    for (const auto& fact : facts_) {
        if (fact.subject != subject) continue;
        // Stable on insertion order: an exact tie keeps the earlier fact.
        if (!best || fact.precedence() < best->precedence()) best = &fact;
    }
    return best;
}

std::vector<TypeProvenanceConflict> TypeProvenance::conflicts() const {
    std::vector<TypeProvenanceConflict> result;
    for (const auto& subject : subjects()) {
        std::vector<size_t> indices;
        for (size_t i = 0; i < facts_.size(); ++i) if (facts_[i].subject == subject) indices.push_back(i);
        if (indices.size() < 2) continue;
        TypeProvenanceConflict conflict;
        conflict.subject = subject;
        conflict.winner = *std::min_element(indices.begin(), indices.end(), [&](size_t a, size_t b) {
            const u32 left = facts_[a].precedence(), right = facts_[b].precedence();
            return left != right ? left < right : a < b;
        });
        // An identical value at another rank is corroboration, not a conflict.
        for (size_t index : indices) {
            if (index == conflict.winner) continue;
            const auto& fact = facts_[index];
            const auto& winning = facts_[conflict.winner];
            if (fact.expression == winning.expression) continue;
            const u32 left = fact.precedence(), right = winning.precedence();
            if (left == right) conflict.tied = true;
            // Why it lost is part of the record: "outranked" and "the caveat
            // decided it" are different answers for a consumer.
            const auto reason = left == right ? TypeProvenanceReason::kEqualRank
                                : fact.rank == winning.rank ? TypeProvenanceReason::kCaveated
                                                            : TypeProvenanceReason::kOutranked;
            conflict.reasons.push_back(reason);
            conflict.suppressed.push_back(index);
        }
        if (conflict.suppressed.empty()) continue;
        result.push_back(std::move(conflict));
    }
    return result;
}

TypeProofBound TypeProvenance::bound(const std::string& subject) const {
    const auto* fact = effective(subject);
    return fact ? fact->bound() : TypeProofBound::kSuggestive;
}

bool TypeProvenance::proven(const std::string& subject) const {
    const auto* fact = effective(subject);
    if (fact == nullptr || !fact->proven()) return false;
    for (const auto& conflict : conflicts())
        if (conflict.subject == subject && conflict.tied) return false;
    return true;
}

std::string TypeProvenance::render() const {
    bool interesting = false;
    for (const auto& fact : facts_)
        if (fact.rank != TypeProvenanceRank::kUserDeclaration || fact.caveats || fact.confidence ||
            !fact.dependencies.empty())
            interesting = true;
    if (!interesting && conflicts().empty()) return {};
    std::ostringstream out;
    out << "Type provenance (user declaration > supported authoritative debug fact > "
           "analysis evidence > runtime observation > heuristic suggestion; proof bound "
           "proven / sampled / suggestive; confidence never promotes a rank; a "
           "suppressed fact is kept)\n";
    for (const auto& conflict : conflicts()) {
        const auto line = [&](size_t index, const char* marker, const TypeProvenanceReason* reason) {
            const auto& fact = facts_[index];
            out << "  " << marker << "  " << typeProvenanceRankName(fact.rank) << caveatSuffix(fact.caveats)
                << ": " << fact.subject;
            if (fact.expression.empty()) out << "=<unsupported>";
            else out << '=' << fact.expression;
            out << " [" << typeProofBoundName(fact.bound()) << ']';
            if (reason != nullptr) out << " (" << typeProvenanceReasonName(*reason) << ')';
            if (fact.confidence) out << " confidence " << unsigned(fact.confidence) << "/100";
            if (!fact.dependencies.empty()) {
                out << " depends on ";
                for (size_t i = 0; i < fact.dependencies.size(); ++i) {
                    if (i) out << ", ";
                    out << fact.dependencies[i];
                }
            }
            out << '\n';
        };
        line(conflict.winner, conflict.tied ? "tied " : "winner", nullptr);
        for (size_t i = 0; i < conflict.suppressed.size(); ++i)
            line(conflict.suppressed[i], "conflict", &conflict.reasons[i]);
        if (conflict.tied) out << "    equal rank and different value; neither is picked silently\n";
    }
    std::set<std::string> conflicted;
    for (const auto& conflict : conflicts()) conflicted.insert(conflict.subject);
    for (const auto& fact : facts_) {
        if (conflicted.count(fact.subject)) continue;
        if (fact.rank == TypeProvenanceRank::kUserDeclaration && !fact.caveats && !fact.confidence &&
            fact.dependencies.empty())
            continue;
        out << "  " << typeProvenanceRankName(fact.rank) << caveatSuffix(fact.caveats) << ": " << fact.subject;
        if (fact.expression.empty()) out << "=<unsupported>";
        else out << '=' << fact.expression;
        out << " [" << typeProofBoundName(fact.bound()) << ']';
        if (fact.confidence) out << " confidence " << unsigned(fact.confidence) << "/100";
        if (!fact.dependencies.empty()) {
            out << " depends on ";
            for (size_t i = 0; i < fact.dependencies.size(); ++i) {
                if (i) out << ", ";
                out << fact.dependencies[i];
            }
        }
        out << '\n';
    }
    return out.str();
}

std::string TypeProvenance::serialize() const {
    std::string result;
    for (const auto& fact : facts_) {
        result += rankLetter(fact.rank);
        if (fact.caveats & kCaveatStaleImport) result += '1';
        if (fact.caveats & kCaveatUnsupportedEncoding) result += '2';
        if (fact.caveats & kCaveatObservedFields) result += '3';
        if (fact.confidence) result += ";c" + std::to_string(unsigned(fact.confidence));
        if (!fact.dependencies.empty()) {
            result += ";d";
            for (size_t i = 0; i < fact.dependencies.size(); ++i) {
                if (i) result += ',';
                result += fact.dependencies[i];
            }
        }
        result += ' ';
        result += fact.subject;
        if (!fact.expression.empty()) result += '=' + fact.expression;
        result += '\n';
    }
    return result;
}

Status TypeProvenance::deserialize(const std::string& text) {
    TypeProvenance parsed;
    parsed.facts_ = facts_;
    size_t position = 0;
    while (position < text.size()) {
        const auto end = text.find('\n', position);
        if (end == std::string::npos) return bad("record must end in newline");
        const auto line = text.substr(position, end - position);
        position = end + 1;
        if (line.empty()) continue;
        const auto space = line.find(' ');
        if (space == std::string::npos || space == 0) return bad("missing rank header");
        const auto header = line.substr(0, space);
        const auto body = line.substr(space + 1);
        // `<rank><caveats>[;c<confidence>][;d<dependencies>]`; the optional
        // segments are absent in version 1/2 records.
        const auto segment = header.find(';');
        const auto flags = header.substr(0, segment);
        if (flags.empty()) return bad("missing rank letter");
        TypeProvenanceRank rank = TypeProvenanceRank::kUserDeclaration;
        if (!parseRank(flags[0], &rank)) return bad("unknown rank letter");
        u8 caveats = kCaveatNone;
        const auto digits = flags.substr(1);
        if (!digits.empty()) {
            if (!onlyDigits(digits) || digits.size() > 3) return bad("invalid caveat digits");
            for (char digit : digits) {
                const u8 bit = digit == '1' ? kCaveatStaleImport
                              : digit == '2' ? kCaveatUnsupportedEncoding
                              : digit == '3' ? kCaveatObservedFields : kCaveatNone;
                if (!bit) return bad("unknown caveat digit");
                caveats |= bit;
            }
        }
        u8 confidence = 0;
        std::vector<std::string> dependencies;
        size_t cursor = segment;
        while (cursor != std::string::npos && cursor + 1 < header.size()) {
            const auto next = header.find(';', cursor + 1);
            const auto field = header.substr(cursor + 1,
                (next == std::string::npos ? header.size() : next) - cursor - 1);
            if (field.empty()) return bad("empty optional record field");
            if (field[0] == 'c') {
                const auto value = field.substr(1);
                if (value.empty() || value.size() > 3 || !onlyDigits(value)) return bad("invalid confidence");
                const auto number = std::stoul(value);
                if (number > 100) return bad("confidence exceeds 100");
                confidence = static_cast<u8>(number);
            } else if (field[0] == 'd') {
                const auto value = field.substr(1);
                if (value.empty()) return bad("empty dependency list");
                size_t start = 0;
                while (start <= value.size()) {
                    const auto comma = value.find(',', start);
                    dependencies.push_back(value.substr(start,
                        (comma == std::string::npos ? value.size() : comma) - start));
                    if (comma == std::string::npos) break;
                    start = comma + 1;
                }
                std::sort(dependencies.begin(), dependencies.end());
                dependencies.erase(std::unique(dependencies.begin(), dependencies.end()),
                                   dependencies.end());
            } else return bad("unknown optional record field");
            cursor = next;
        }
        const auto equals = body.find('=');
        TypeProvenanceFact fact;
        fact.rank = rank;
        fact.caveats = caveats;
        fact.confidence = confidence;
        fact.dependencies = std::move(dependencies);
        if (equals == std::string::npos) {
            fact.subject = body;
        } else {
            fact.subject = body.substr(0, equals);
            fact.expression = body.substr(equals + 1);
        }
        auto status = parsed.validate(fact);
        if (!status.ok()) return status;
        bool present = false;
        for (auto& other : parsed.facts_) {
            if (other.subject != fact.subject || other.rank != fact.rank ||
                other.caveats != fact.caveats || other.expression != fact.expression)
                continue;
            present = true;
            for (const auto& dependency : fact.dependencies) other.dependencies.push_back(dependency);
            std::sort(other.dependencies.begin(), other.dependencies.end());
            other.dependencies.erase(std::unique(other.dependencies.begin(), other.dependencies.end()),
                                     other.dependencies.end());
            other.confidence = std::max(other.confidence, fact.confidence);
            break;
        }
        if (present) continue;
        if (parsed.facts_.size() >= kMaxFacts)
            return Status::error(ErrorCode::kTooLarge, "type provenance exceeds 8192 facts");
        parsed.facts_.push_back(std::move(fact));
    }
    facts_ = std::move(parsed.facts_);
    return Status::success();
}

}  // namespace mint
