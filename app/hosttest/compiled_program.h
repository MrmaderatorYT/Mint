#pragma once
// A compiled fixture the way the program sees it: every function lifted with the steps of a Session,
// and the options its memory model gets there. The image is only read.
#include <algorithm>
#include <iostream>
#include <map>
#include <memory>
#include <string>

#include "memory_fixture.h"
#include "mint/analysis/callee_cleanup.h"
#include "mint/analysis/code_analyzer.h"
#include "mint/analysis/jump_table_recovery.h"
#include "mint/analysis/library_contracts.h"
#include "mint/analysis/no_return.h"
#include "mint/base/mapped_file.h"
#include "mint/ir/ir_simplify.h"
#include "mint/ir/lifter.h"
#include "mint/ir/memory_analysis.h"
#include "mint/ir/normalize.h"
#include "mint/ir/tail_exits.h"
#include "mint/ssa/ssa_builder.h"

namespace mint::fixture {

struct CompiledBody { std::string name; IrFunction ir; std::shared_ptr<SsaFunction> ssa; };

struct CompiledProgram {
    MappedFile file;
    ElfImage image;
    CodeAnalyzer analyzer;
    Abi abi;
    std::map<Address, CompiledBody> bodies;
    MemoryAnalysisOptions options;  // Session::decompilerMemoryFunctions and decompilerMemoryModel.

    CompiledProgram() = default;
    CompiledProgram(const CompiledProgram&) = delete;  // The options look into this object.

    // The convention is that of the functions with this prefix.
    bool open(const char* path, const std::string& prefix) {
        if (!file.open(path).ok() || !image.load(file.view()).ok() || !analyzer.analyze(image, CodeAnalyzer::Options{}).ok()) { std::cerr << "not loaded\n"; return false; }
        const auto& functions = analyzer.functions();
        const auto one = std::find_if(functions.begin(), functions.end(), [&](const Function& f) { return f.name.compare(0, prefix.size(), prefix) == 0; });
        if (one == functions.end()) { std::cerr << "no cases\n"; return false; }
        const bool windows = image.format() == ImageFormat::kPe64;
        const auto all = abis();
        const auto found = std::find_if(all.begin(), all.end(), [&](const Abi& candidate) { return candidate.arch == one->decodeArch && candidate.windows == windows; });
        if (found == all.end()) { std::cerr << "no such convention\n"; return false; }
        abi = *found;
        return lift();
    }

private:
    bool lift() {
        const auto known = [&](Address at) { return analyzer.functionAt(at); };
        for (const Function& function : analyzer.functions()) {
            CompiledBody body;
            body.name = function.name;
            Lifter lifter;
            if (function.incomplete || !lifter.open(function.decodeArch).ok() || !lifter.liftFunction(function, image.memory(), &body.ir).ok() || !body.ir.verify().empty()) continue;
            JumpTableRecovery recovery;
            recoverJumpTables(image, body.ir, &recovery);
            augmentIrCfg(&body.ir, recovery);
            endBlocksAtNoReturnCalls(&body.ir, [&](Address at, Address) { const auto* callee = known(at); return callee && callee->noReturn; });
            const CalleeStacks callees = [&](Address at) { return calleeStack(image, at, known); };
            addCalleeCleanup(&body.ir, callees, image.format() == ImageFormat::kPe64);
            lowerTailExits(&body.ir, [&](Address at) { return known(at) != nullptr; }, [](Address) { return false; },
                           [&](Address at) { const StackRemoval removal = callees(at).removal; return removal.exact() ? i64{removal.least} : i64{-1}; });
            normalizeRegisterAccesses(&body.ir);
            body.ssa = std::make_shared<SsaFunction>();
            if (!simplifyIr(&body.ir).ok() || !buildSsa(body.ir, body.ssa.get()).ok() || !body.ssa->verify().empty() || body.ssa->insns.size() != body.ir.insns.size()) {
                std::cerr << body.name << ": no SSA with the instructions of its IR\n";
                return false;
            }
            bodies.emplace(function.entry, std::move(body));
        }
        options.functions = [this](Address at) -> std::shared_ptr<const SsaFunction> { const auto found = bodies.find(at); return found == bodies.end() ? nullptr : found->second.ssa; };
        options.contracts = libraryContracts(image);
        options.convention = true;
        options.globalAddress = [this](u64 at) {
            const auto& segments = image.memory().segments();
            return std::any_of(segments.begin(), segments.end(), [&](const MemorySegment& segment) { return segment.writable() && segment.contains(at); });
        };
        return true;
    }
};

}  // namespace mint::fixture
