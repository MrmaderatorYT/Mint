#include "mint/base/analysis_budget.h"
#include "mint/session.h"

#include <iostream>
#include <stdexcept>

namespace {
using namespace mint;

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

void ok(const Status& status) { require(status.ok(), status.toString()); }

void capped(const Status& status, const std::string& resource) {
    require(status.code() == ErrorCode::kTooLarge && status.message().find(resource) != std::string::npos,
            "missing " + resource + " diagnostic: " + status.toString());
}

void open(Session& session, const char* raw, const char* project = nullptr) {
    ok(session.openRawPath(raw, Arch::kX86_64, 0x1000, 0x1000));
    if (project) ok(session.attachProject(project));
    ok(session.analyze());
}

void checkElf(const char* path) {
    const auto saved = budget::elfLimits();
    for (unsigned mode = 0; mode < 3; ++mode) {
        budget::elfLimits() = {mode == 1 ? 1u : 2u, mode == 2 ? 0u : 1u};
        Session elf;
        ok(elf.openPath(path));
        ok(elf.analyze());
        require(elf.image().symbols().size() == budget::elfLimits().symbols &&
                elf.image().relocations().size() == budget::elfLimits().relocations,
                std::string(path) + " ELF table counts differ");
        if (mode == 0) {
            require(elf.exportCompleteness().state == DecompileStatus::kComplete, "exact ELF table caps");
            continue;
        }
        require(elf.exportCompleteness().state == DecompileStatus::kBudgetExhausted &&
                elf.analysisStatusText().find(budget::prefix) != std::string::npos, "ELF truncation hidden");
        std::cout << elf.exportJsonText();
    }
    budget::elfLimits() = saved;
}

void check(const char* raw, const char* apk, const char* project) {
    Session fresh;
    open(fresh, raw);
    const auto& stats = fresh.analyzer().stats();
    require(stats.functions == 2 && stats.edges > 0, "fixture requires a call and conditional edges");
    const auto complete = fresh.exportJsonText();
    require(fresh.exportCompleteness().state == DecompileStatus::kComplete, "complete discovery");
    const auto defaults = budget::limits();
    {
        auto limits = defaults;
        limits.mappedBytes = fresh.file().size() - 1;
        budget::Scope cap(limits);
        Session small;
        capped(small.openPath(raw), "mapped bytes");
        require(!small.analyzed(), "oversize map published");
    }
    for (size_t bytes : {111, 112}) {
        auto limits = defaults;
        limits.extractedBytes = bytes;
        budget::Scope cap(limits);
        Session dex;
        const auto status = dex.openPath(apk);
        if (bytes < 112) {
            capped(status, "ZIP extracted bytes");
            require(!dex.analyzed(), "failed extraction published");
        } else {
            ok(status);
            ok(dex.analyze());
            require(dex.analysisStatusText().find("extracted bytes 112/112") != std::string::npos,
                    "missing decompression usage");
        }
    }
    {
        auto limits = defaults;
        limits.functions = stats.functions;
        limits.instructions = stats.instructions;
        limits.edges = stats.edges;
        limits.mappedBytes = fresh.file().size();
        limits.outputBytes = complete.size();
        budget::Scope cap(limits);
        Session exact;
        open(exact, raw);
        require(exact.exportJsonText() == complete, "exact limits changed discovery");
    }
    {
        auto limits = defaults;
        limits.edges = stats.edges - 1;
        budget::Scope cap(limits);
        Session shortGraph;
        ok(shortGraph.openRawPath(raw, Arch::kX86_64, 0x1000, 0x1000));
        capped(shortGraph.analyze(), "CFG edges");
        require(!shortGraph.analyzed(), "partial graph published");
        CodeAnalyzer restored;
        capped(restored.restore(fresh.image(), {}, fresh.analyzer().snapshot()), "CFG edges");
        require(restored.functions().empty(), "partial restored graph published");
    }
    for (unsigned mode = 0; mode < 3; ++mode) {
        auto limits = defaults;
        if (mode == 0) limits.functions = 1;
        if (mode == 1) limits.instructions = 1;
        if (mode == 2) limits.discoveryIterations = 0;
        budget::Scope cap(limits);
        Session partial;
        open(partial, raw, project);
        require(partial.exportCompleteness().state == DecompileStatus::kBudgetExhausted,
                "incomplete discovery looked complete, mode " + std::to_string(mode));
        if (mode == 0)
            require(partial.decompileReportFor(0x100f).status == DecompileStatus::kBudgetExhausted,
                    "a function omitted by the cap was reported as absent");
        std::cout << partial.exportJsonText();
        ok(partial.editAnnotation(0x1000, "comment", "saved-" + std::to_string(mode)));
        Session reopened;
        open(reopened, raw, project);
        require(reopened.exportCompleteness().state == DecompileStatus::kBudgetExhausted,
                "budget state lost on reopen");
    }
    {
        Session retry;
        open(retry, raw, project);
        require(retry.exportCompleteness().state == DecompileStatus::kComplete &&
                retry.program().get(0x1000, "comment") == "saved-2",
                "full retry reused an incomplete snapshot or lost the edit");
    }
    for (unsigned mode = 0; mode < 3; ++mode) {
        auto limits = defaults;
        if (mode == 0) limits.ssaLinks = 0;
        if (mode == 1) limits.livenessBytes = 0;
        if (mode == 2) limits.ssaIterations = 0;
        budget::Scope cap(limits);
        Session limited;
        open(limited, raw);
        const auto report = limited.decompileReportFor(0x100f);
        require(report.status == DecompileStatus::kBudgetExhausted && !report.usable(),
                "SSA budget not surfaced: " + report.text());
        std::cout << limited.completenessJsonText(0x100f);
    }
    {
        auto limits = defaults;
        limits.outputBytes = complete.size() - 1;
        budget::Scope cap(limits);
        Completeness outcome;
        const auto rejected = budget::exportJson(fresh, outcome);
        require(outcome.state == DecompileStatus::kBudgetExhausted && rejected.size() <= limits.outputBytes,
                "output cap failed");
        std::cout << rejected;
    }
    {
        auto limits = defaults;
        limits.outputBytes = 8;
        budget::Scope cap(limits);
        Session tiny;
        open(tiny, raw);
        const auto report = tiny.decompileReportFor(0x100f);
        require(report.status == DecompileStatus::kBudgetExhausted && report.cSource.empty(),
                "partial pseudo-C appeared usable");
        std::cout << tiny.completenessJsonText(0x100f);
    }
    require(fresh.exportJsonText() == complete && fresh.decompileReportFor(0x100f).usable(),
            "a budget failure affected later operations");
}
}

int main(int argc, char** argv) {
    if (argc != 6) return 2;
    try {
        check(argv[1], argv[2], argv[3]);
        checkElf(argv[4]);
        checkElf(argv[5]);
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
