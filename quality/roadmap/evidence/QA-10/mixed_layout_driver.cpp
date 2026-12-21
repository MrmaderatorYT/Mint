// QA-10 classification driver for the historical CORE-01 `fieldBase` crash.
//
// The driver itself is ordinary, layout-consistent code: it builds a one-block
// AArch64 function that reads two fields of the object in x0 and asks
// recoverTypes() for the layout. recoverTypes() always constructs a local
// MemoryAnalysis (`preparedMemory`) whose end borders `loadSources` in an
// unsanitized -O0 frame; without a supplied sidecar it also analyzes into it.
// Linked against a consistent engine, both modes must print one two-field
// structure and exit 0.
//
// mixed_layout_repro.sh links the same driver against an engine whose
// type_recovery.cpp object was compiled with the pre-MEM-01 memory_analysis.h
// (commit 4dcfdf3), while every other object uses the current header. That
// reproduces the mixed-revision binary produced on 2026-12-14 when a
// `git stash push` of memory_analysis.{h,cpp} landed inside a running build.
// It is evidence for the classification, not a gate test: the mixed binary
// is undefined behaviour by construction (ODR violation).
#include "mint/ir/memory_analysis.h"
#include "mint/ir/registers.h"
#include "mint/ir/type_recovery.h"
#include "mint/ssa/ssa_builder.h"

#include <cstdio>
#include <cstring>

using namespace mint;

int main(int argc, char** argv) {
    IrFunction ir;
    ir.arch = Arch::kAArch64;
    ir.entry = 0x1000;
    ir.name = "qa10_field_layout";
    IrBuilder b{&ir};
    b.setAddress(ir.entry);
    const auto object = Varnode::reg(arm64::kXn(0), 8);
    b.emit(MintOp::kLoad, b.newTemp(8), object);
    b.emit(MintOp::kLoad, b.newTemp(8), b.binary(MintOp::kAdd, object, Varnode::constant(8, 8)));
    b.emit(MintOp::kReturn, {}, Varnode::reg(arm64::kXn(30), 8));
    IrBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1100;
    block.insnCount = static_cast<u32>(ir.insns.size());
    ir.blocks.push_back(block);
    if (!ir.verify().empty()) return 2;
    SsaFunction ssa;
    if (!buildSsa(ir, &ssa).ok()) return 2;

    // "supplied": the decompiler's shape. A matching sidecar is passed, so
    // recoverTypes() only default-constructs its unused local MemoryAnalysis.
    // Default: no sidecar, so recoverTypes() also runs analyzeMemory() into it.
    const bool supplied = argc > 1 && std::strcmp(argv[1], "supplied") == 0;
    MemoryAnalysis memory;
    if (supplied && !analyzeMemory(ssa, &memory).ok()) return 2;
    TypeRecovery types;
    const Status status = recoverTypes(ssa, &types, supplied ? &memory : nullptr);
    const bool layout = status.ok() && types.structs.size() == 1 && types.structs[0].fields.size() == 2 &&
                        types.structs[0].fields[0].offset == 0 && types.structs[0].fields[1].offset == 8;
    std::printf("qa10 mixed-layout driver (%s sidecar): status=%s structs=%zu layout=%s\n",
                supplied ? "supplied" : "prepared", status.ok() ? "ok" : "error", types.structs.size(),
                layout ? "two-fields@0,8" : "unexpected");
    return layout ? 0 : 1;
}
