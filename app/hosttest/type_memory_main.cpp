// TYPE-06: a type says how bytes read, never that two objects differ, that a
// pointee is read-only, or that a memory barrier can be dropped.
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>

#include "mint/analysis/local_variables.h"
#include "mint/decompile/decompiler.h"
#include "mint/ir/registers.h"

using namespace mint;
namespace {
unsigned checks = 0, failures = 0;
std::ostringstream generated, calls;
void require(bool value, const std::string& label, const std::string& detail = {}) {
    ++checks;
    if (!value) { ++failures; std::cerr << "FAIL: " << label << '\n' << detail << '\n'; }
}
IrFunction body(const std::string& name) {
    IrFunction ir; ir.arch = Arch::kAArch64; ir.entry = 0x1000; ir.name = name; ir.tempCount = 12;
    IrBlock block; block.id = 0; block.start = 0x1000; block.end = 0x2000; ir.blocks.push_back(block); return ir;
}
void add(IrFunction& ir, MintOp op, Varnode dest = Varnode::invalid(), Varnode a = Varnode::invalid(), Varnode b = Varnode::invalid()) {
    IrInsn insn; insn.op = op; insn.dest = dest; insn.a = a; insn.b = b; insn.address = 0x1000 + ir.insns.size() * 4;
    ir.insns.push_back(insn); ++ir.blocks[0].insnCount;
}
const Varnode kX0 = Varnode::reg(arm64::kXn(0), 8), kX1 = Varnode::reg(arm64::kXn(1), 8), kLr = Varnode::reg(arm64::kXn(30), 8);
Varnode temp(u32 id, u8 size = 8) { return Varnode::temp(id, size); }
Varnode word(u64 value, u8 size = 8) { return Varnode::constant(value, size); }

DataTypeManager& types() {
    static DataTypeManager manager = [] {
        DataTypeManager value;
        require(value.define("Left=struct{first:u64}").ok() && value.define("Right=struct{head:u64;middle:u64;last:u64}").ok() &&
                value.define("Mode=enum:u8{Off=0;On=1}").ok(), "fixture types");
        return value;
    }();
    return manager;
}
DecompileResult decompile(const IrFunction& ir, const std::string& own, const std::string& callee = {},
                          const std::vector<LocalVariableEdit>& edits = {}) {
    DecompileResult out;
    const auto status = decompileIr(ir, &out, {}, {}, {}, [&](Address target) {
        UserPrototype prototype; const auto& text = target == 0x1000 ? own : target == 0x2000 ? callee : std::string();
        if (!text.empty()) require(parseUserPrototype(text, &prototype).ok(), "prototype " + text);
        return prototype;
    }, [&](const std::string& type, DataTypeLayout* layout) { return types().resolve(type, layout); },
    [&](Address) { return edits; });
    require(status.ok() && out.ssa.verify().empty(), "decompile " + ir.name, status.toString());
    return out;
}
std::string memoryLine(const std::string& text) {
    const auto at = text.find("/* General memory:");
    return at == std::string::npos ? "missing" : text.substr(at, text.find('\n', at) - at);
}
size_t matches(const std::string& text, const std::string& pattern) {
    const std::regex expression(pattern);
    return static_cast<size_t>(std::distance(std::sregex_iterator(text.begin(), text.end(), expression), std::sregex_iterator()));
}

// load a; store b; load a; call; load a. Nothing a declaration says may merge,
// move or drop one of the three loads or change the memory evidence.
void barriers() {
    auto ir = body("typed_barriers");
    add(ir, MintOp::kCopy, temp(0), kX0);
    add(ir, MintOp::kLoad, temp(1), kX0);
    add(ir, MintOp::kAdd, temp(2), kX1, word(16));
    add(ir, MintOp::kStore, {}, temp(2), word(5));
    add(ir, MintOp::kLoad, temp(3), kX0);
    add(ir, MintOp::kCall, {}, word(0x2000));
    add(ir, MintOp::kLoad, temp(4), temp(0));
    add(ir, MintOp::kAdd, temp(5), temp(1), temp(3));
    add(ir, MintOp::kAdd, kX0, temp(5), temp(4));
    add(ir, MintOp::kReturn, {}, kLr);
    const std::string load = R"(= (\*\(uint64_t\*\)|\(\(Left\*\)).*;)", store = R"((\*\(uint64_t\*\).*|->last) = 0x5;)";
    const auto plain = decompile(ir, "");
    const auto evidence = memoryLine(plain.cSource);
    require(evidence.find("1 alias barriers;") != std::string::npos && evidence.find("0 proven read-only calls;") != std::string::npos,
            "the untyped call is one barrier", evidence);
    for (const char* own : {"", "uint64_t(uint64_t a, uint64_t b)", "uint64_t(Left* a, Right* b)",
                            "uint64_t(const Left* a, const Right* b)", "uint64_t(const Left* a, Left* b)"})
        for (const char* callee : {"", "void(void)", "uint64_t(const Left* a)", "void(const uint64_t* a)", "void(Left a)"}) {
            const auto out = decompile(ir, own, callee);
            const std::string label = std::string("[") + own + "] calling [" + callee + "] ";
            require(memoryLine(out.cSource) == evidence, label + "keeps the memory evidence", memoryLine(out.cSource) + "\n" + evidence);
            const auto start = out.cSource.find(") {\n");
            const auto text = out.cSource.substr(start);
            require(matches(text, load) == 3 && matches(text, store) == 1, label + "keeps every memory operation", text);
        }
}

// Two differently typed parameters may still name one object.
void aliasing() {
    auto ir = body("typed_alias");
    add(ir, MintOp::kLoad, temp(0), kX0);
    add(ir, MintOp::kAdd, temp(1), kX1, word(16));
    add(ir, MintOp::kStore, {}, temp(1), word(5));
    add(ir, MintOp::kLoad, temp(2), kX0);
    add(ir, MintOp::kAdd, kX0, temp(0), temp(2));
    add(ir, MintOp::kReturn, {}, kLr);
    const auto out = decompile(ir, "uint64_t(Left* a, Right* b)");
    require(out.cSource.find("->first") != std::string::npos && out.cSource.find("->last") != std::string::npos,
            "fixture binds both declared fields", out.cSource);
    generated << out.cSource;
    calls << "    { uint64_t object[3] = {0, 0, 1};\n"
             "      if (typed_alias((Left*)&object[2], (Right*)object) != 6) { puts(\"distinct struct types were treated as noalias\"); bad = 1; } }\n";
}

// Naming a type for a local keeps the machine bits, in the value and in memory.
void localBits(const std::string& type, unsigned index) {
    auto ir = body("local_bits_" + std::to_string(index));
    add(ir, MintOp::kLoad, temp(0, 1), kX0);
    add(ir, MintOp::kStore, {}, kX1, temp(0, 1));
    add(ir, MintOp::kZeroExt, temp(1), temp(0, 1));
    add(ir, MintOp::kShrU, temp(2, 1), temp(0, 1), word(1, 1));
    add(ir, MintOp::kZeroExt, temp(3), temp(2, 1));
    add(ir, MintOp::kShl, temp(4), temp(3), word(8));
    add(ir, MintOp::kOr, kX0, temp(1), temp(4));
    add(ir, MintOp::kReturn, {}, kLr);
    const std::string own = "uint64_t(uint8_t* a, uint8_t* b)";
    const auto plain = decompile(ir, own);
    std::vector<LocalVariableEdit> edits;
    for (const auto& local : localVariables(plain.ssa))
        if (!local.stack && plain.ssa.values[local.value].def == SsaDef::kInsn &&
            plain.ssa.insns[plain.ssa.values[local.value].defIndex].op == MintOp::kLoad)
            edits.push_back({local.identity, "chosen", type});
    require(edits.size() == 1, "fixture has one loaded local");
    const auto out = decompile(ir, own, {}, edits);
    require(out.cSource.find(" chosen;") != std::string::npos, "the local edit is applied", out.cSource);
    generated << out.cSource;
    for (unsigned value : {2u, 0xffu, 0x80u})
        calls << "    { uint8_t in = " << value << ", out = 0; uint64_t got = local_bits_" << index << "(&in, &out);\n"
              << "      if (out != in || got != ((uint64_t)in | ((uint64_t)(in >> 1) << 8))) { printf(\"" << type
              << " changed %u: stored %u returned %llx\\n\", in, out, (unsigned long long)got); bad = 1; } }\n";
}

void stackBits() {
    auto ir = body("stack_bits");
    const auto sp = Varnode::reg(arm64::kSp, 8);
    add(ir, MintOp::kLoad, temp(0, 1), kX0);
    add(ir, MintOp::kSub, temp(1), sp, word(16));
    add(ir, MintOp::kStore, {}, temp(1), temp(0, 1));
    add(ir, MintOp::kCopy, kX0, temp(1));
    add(ir, MintOp::kCall, {}, word(0x2000));
    add(ir, MintOp::kLoad, temp(2, 1), temp(1));
    add(ir, MintOp::kZeroExt, kX0, temp(2, 1));
    add(ir, MintOp::kReturn, {}, kLr);
    const auto plain = decompile(ir, "uint64_t(uint8_t* a)");
    std::vector<LocalVariableEdit> edits;
    for (const auto& local : localVariables(plain.ssa)) if (local.stack) edits.push_back({local.identity, "flag", "bool"});
    require(edits.size() == 1, "fixture has one escaped stack byte");
    const auto out = decompile(ir, "uint64_t(uint8_t* a)", {}, edits);
    require(out.cSource.find("uint8_t *const flag") != std::string::npos && out.cSource.find("bool *const") == std::string::npos,
            "an escaped byte named bool is still stored as a byte", out.cSource);
    require(memoryLine(out.cSource) == memoryLine(plain.cSource), "a stack type edit keeps the memory evidence");
}
}  // namespace
int main(int argc, char** argv) {
    std::string header; require(types().cHeader(&header).ok(), "C header");
    barriers(); aliasing(); stackBits();
    unsigned index = 0;
    for (const char* type : {"u8", "bool", "i8", "char", "Mode"}) localBits(type, index++);
    if (argc == 3 && std::string(argv[1]) == "--emit-c") {
        std::ofstream out(argv[2], std::ios::binary);
        out << "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdio.h>\n" << header << generated.str()
            << "int main(void) {\n    int bad = 0;\n" << calls.str() << "    return bad;\n}\n";
        require(out.good(), "write generated C");
    }
    std::cout << checks << " type/memory contract checks, " << failures << " failures\n";
    return failures ? 1 : 0;
}
