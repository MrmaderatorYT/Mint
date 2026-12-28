// Runs compiled C in the interpreter and compares what the memory analyses say about the machine code with what the
// run did: the address of every access, the store a load reads from, the value it reads, the bytes a call wrote and
// the object it returned. The strict analysis and the convention model are checked side by side.
//
// usage: mint_memory_trace IMAGE [runs per case]
//   case    name  seed  result
//   wrong   name  seed  what
//   strict  name                          The model does not apply to this function.
//   facts   functions  modelled  loads  exact in the strict analysis  exact in the model  assumed  of these run  checks
// IMAGE is fixtures/memory_trace.c for one target. It is only read. The functions the fixture does not define are
// played here: the C library as its standard describes it, and code that writes to everything it was ever shown.
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>

#include "compiled_program.h"
#include "mint/interp/executor.h"

using namespace mint;
using fixture::Abi;
namespace {
struct Failure { std::string text; };
struct Body {
    explicit Body(const fixture::CompiledBody& body) : name(body.name), ir(body.ir), ssa(body.ssa) {}
    const std::string& name;
    const IrFunction& ir;
    const std::shared_ptr<SsaFunction>& ssa;
    std::vector<u32> position;   // IR instruction to SSA instruction.
    MemoryAnalysis analysis[2];  // Strict, then model.
    std::map<u32, const MemoryCallEffect*> effects[2];
};
struct Program : fixture::CompiledProgram {
    std::map<Address, Body> traced;
    std::map<Address, std::string> slots;  // Import slot to name.
    Address shared = 0;
};
std::string plain(const Program& program, std::string name) {
    name = program.image.sourceName(name);
    const size_t library = name.find('!');
    return library == std::string::npos ? name : name.substr(library + 1);
}
bool analyze(Program* program) {
    for (const auto& item : program->bodies) {
        Body& body = program->traced.emplace(item.first, Body(item.second)).first->second;
        body.position.resize(body.ir.insns.size());
        for (const IrBlock& block : body.ir.blocks) for (u32 n = 0; n < block.insnCount; ++n) body.position[block.firstInsn + n] = body.ssa->blocks[block.id].firstInsn + n;
        if (!analyzeMemory(*body.ssa, &body.analysis[0], program->options.functions).ok() || !analyzeMemory(*body.ssa, &body.analysis[1], program->options).ok()) return false;
        for (size_t n = 0; n < 2; ++n) for (const MemoryCallEffect& effect : body.analysis[n].calls) body.effects[n][effect.instruction] = &effect;
    }
    return true;
}

class Machine {
public:
    Machine(const Program& program, std::set<std::pair<const Body*, u32>>* exercised, size_t* checks)
        : program_(program), abi_(program.abi), w_(abi_.width), exercised_(exercised), checks_(checks), state_(program.image.arch()) {
        state_.memory().map(program.image.memory(), InterpMemory::Outside::Scratch);
        for (u64 at = 0; at < registerFileSize(program.image.arch()); ++at) state_.setRegister(at, (at * 37 + 11) & 0xff, 1);
        if (program.image.arch() == Arch::kRiscV32 || program.image.arch() == Arch::kRiscV64) {
            state_.setRegister(riscv::kXn(0), 0, w_);
            state_.setRegister(riscv::kFrm, 0, 8);  // Round to nearest, as every program starts.
        }
        Address outside = kOutside;
        for (const auto& slot : program.slots) { put(slot.first, outside, w_); outside_[outside] = slot.second; outside += 16; }
        for (const ElfRelocation& relocation : program.image.relocations()) {
            Address value = 0;
            if (!program.slots.count(relocation.offset) && program.image.resolvePointer(relocation.offset, &value)) put(relocation.offset, value, w_);
        }
        for (u64 at = kErrno; at < kErrno + 4; ++at) state_.memory().writeByte(at, 0);
        setSp(kStack);
        one_.arch = program.image.arch(); one_.entry = 16;
        IrBlock block; block.start = 16; block.end = 32; block.insnCount = 1;
        one_.blocks.push_back(block); one_.insns.resize(1);
    }
    // Calls a function the way code outside does.
    u64 invoke(Address target, const std::vector<u64>& arguments) {
        const u64 before = sp();
        const size_t inRegisters = std::min(arguments.size(), abi_.arguments.size());
        setSp((before - 0x100 - abi_.shadow - (arguments.size() - inRegisters) * w_) & ~u64{15});
        // Vector code loads a whole word of the stack for one argument.
        for (u64 at = sp(); at < before; ++at) if (!state_.memory().read(at, 1).concreteLike()) state_.memory().writeByte(at, static_cast<u8>(at * 5 + 3));
        for (size_t n = 0; n < arguments.size(); ++n) {
            if (n < inRegisters) state_.setRegister(abi_.arguments[n], arguments[n], w_);
            else put(sp() + static_cast<u64>(abi_.stackArgument(n)), arguments[n], w_);
        }
        call(target);
        setSp(before);
        if (!state_.registerValue(abi_.result, 4).concreteLike()) throw Failure{"the result is not known"};
        return result();
    }

private:
    static constexpr u64 kStack = 0x60000000, kHeap = 0x50000000, kErrno = 0x51000000, kOutside = 0x7d000000, kReturn = 0x7e000000;
    struct Writer { u32 activation = 0, instruction = 0; };
    struct Activation { u32 id; u64 sp; std::vector<InterpValue> values; };

    const Program& program_; const Abi& abi_; const u8 w_;
    std::set<std::pair<const Body*, u32>>* exercised_; size_t* checks_;
    InterpState state_;
    IrFunction one_;
    std::unordered_map<Address, Writer> writers_;
    std::vector<u64> written_;
    std::map<Address, std::string> outside_;
    std::map<u64, u64> sizes_;
    std::vector<std::pair<u64, u64>> shown_;
    std::vector<u64> followed_;
    u32 activations_ = 0, ticks_ = 0, depth_ = 0; size_t steps_ = 0; u64 heap_ = kHeap;

    u64 mask(u8 width) const { return abi_.mask(width); }
    u64 sp() const { return state_.registerValue(abi_.sp, w_).bits; }
    void setSp(u64 value) { state_.setRegister(abi_.sp, value, w_); }
    u64 result() const { return state_.registerValue(abi_.result, w_).bits; }
    void record(u64 at, u8 width, Writer writer) { for (u8 n = 0; n < width; ++n) { writers_[at + n] = writer; written_.push_back(at + n); } }
    void put(u64 at, u64 value, u8 width) { state_.memory().write(at, InterpValue::concrete(value & mask(width), width), width); record(at, width, {}); }
    u64 get(u64 at, u8 width) const {
        const InterpValue value = state_.memory().read(at, width);
        if (!value.concreteLike()) throw Failure{"library code reads memory nobody wrote"};
        return value.bits;
    }

    // ---- Code outside the image ----

    u64 argument(size_t n) const {
        if (n < abi_.arguments.size()) return state_.registerValue(abi_.arguments[n], w_).bits;
        return get(sp() + static_cast<u64>(abi_.returnSlot() + abi_.stackArgument(n)), w_);
    }
    u32 pattern(u64 n) const { return static_cast<u32>((ticks_ * 0x3d1u ^ n * 17) & 0xffff); }
    void runOutside() {
        ++ticks_;
        for (const auto& object : shown_) for (u64 n = 0; n < object.second; n += 4) put(object.first + n, pattern(n), 4);
        for (u64 slot : followed_) put(get(slot, w_), pattern(64), 4);
        for (u64 n = 0; n < 16; n += 4) put(program_.shared + n, pattern(n + 128), 4);
        put(kErrno, 100, 4);
    }
    u64 allocate(u64 size) {
        const u64 at = heap_;
        heap_ += (size + 31) & ~u64{15};
        sizes_[at] = size;
        for (u64 n = 0; n < size; ++n) put(at + n, 0xa5, 1);
        put(kErrno, 12, 4);
        return at;
    }
    void release(u64 at) {
        if (at == 0) return;
        const auto found = sizes_.find(at);
        if (found == sizes_.end()) throw Failure{"free of something else"};
        for (u64 n = 0; n < found->second; ++n) put(at + n, 0xdd, 1);  // Its owner now.
        sizes_.erase(found);
        put(kErrno, 12, 4);
    }
    u64 length(u64 at) const { u64 n = 0; while (get(at + n, 1)) ++n; return n; }
    void copy(u64 to, u64 from, u64 size) {
        std::vector<u64> bytes;
        for (u64 n = 0; n < size; ++n) { const InterpValue byte = state_.memory().read(from + n, 1); bytes.push_back(byte.concreteLike() ? byte.bits : 0x5a); }
        for (u64 n = 0; n < size; ++n) put(to + n, bytes[n], 1);
    }
    u64 play(const std::string& name, size_t* count) {
        const auto a = [&](size_t n) { *count = std::max(*count, n + 1); return argument(n); };
        if (name == "outside_run") { runOutside(); return 0; }
        if (name == "outside_show") { shown_.push_back({a(0), a(1) & 0xffffffff}); runOutside(); return 0; }
        if (name == "outside_follow") { followed_.push_back(a(0)); runOutside(); return 0; }
        if (name == "outside_forget") { shown_.clear(); followed_.clear(); return 0; }
        if (name == "outside_find") { runOutside(); return shown_.empty() ? program_.shared : shown_.back().first; }
        if (name == "outside_call") { runOutside(); invoke(a(0), {a(1)}); return 0; }
        if (name == "strlen") return length(a(0));
        if (name == "strcpy") { copy(a(0), a(1), length(a(1)) + 1); return a(0); }
        if (name == "strcat") { copy(a(0) + length(a(0)), a(1), length(a(1)) + 1); return a(0); }
        if (name == "strchr") { for (u64 at = a(0);; ++at) { const u64 byte = get(at, 1); if (byte == (a(1) & 0xff)) return at; if (!byte) return 0; } }
        if (name == "strcmp") { for (u64 n = 0;; ++n) { const u64 x = get(a(0) + n, 1), y = get(a(1) + n, 1); if (x != y || !x) return static_cast<u64>(static_cast<i64>(x) - static_cast<i64>(y)); } }
        if (name == "strtol") {
            u64 at = a(0), value = 0; a(2);
            while (get(at, 1) >= '0' && get(at, 1) <= '9') value = value * 10 + get(at++, 1) - '0';
            if (a(1)) put(a(1), at, w_);
            return value;
        }
        if (name == "memcpy" || name == "memmove") { copy(a(0), a(1), a(2)); return a(0); }
        if (name == "memset") { for (u64 n = 0; n < a(2); ++n) put(a(0) + n, a(1), 1); return a(0); }
        if (name == "malloc") return allocate(a(0));
        if (name == "calloc") { const u64 size = a(0) * a(1), at = allocate(size); for (u64 n = 0; n < size; ++n) put(at + n, 0, 1); return at; }
        if (name == "realloc") { const u64 old = a(0), at = allocate(a(1)); if (old) { copy(at, old, std::min(sizes_.at(old), a(1))); release(old); } return at; }
        if (name == "free") { release(a(0)); return 0; }
        if (name == "__errno" || name == "_errno" || name == "__errno_location") return kErrno;
        if (name == "qsort") {
            const u64 base = a(0), items = a(1), size = a(2), compare = a(3);
            for (u64 i = 1; i < items; ++i) for (u64 k = i; k > 0; --k) {
                const u64 left = base + (k - 1) * size, right = base + k * size;
                if (static_cast<i32>(invoke(compare, {left, right})) <= 0) break;
                for (u64 n = 0; n < size; ++n) { const u64 byte = get(left + n, 1); put(left + n, get(right + n, 1), 1); put(right + n, byte, 1); }
            }
            return 0;
        }
        throw Failure{"nobody plays " + name};
    }
    std::string imported(Address target) const {
        const auto slot = outside_.find(target);
        if (slot != outside_.end()) return slot->second;
        ImportBinding binding;
        if (program_.image.importedCallee(target, &binding)) return plain(program_, binding.name);
        const auto stub = program_.image.pltStubs().find(target);
        return stub == program_.image.pltStubs().end() ? std::string() : plain(program_, stub->second);
    }
    // Everything the convention gives to a callee is garbage afterwards: scratch registers, its frame, its argument words.
    void external(const std::string& name) {
        size_t count = 0;
        const u64 base = sp(), value = play(name, &count);
        if (sp() != base) throw Failure{"unbalanced stack in " + name};
        for (u64 at = base - 8 * w_; at < base; at += w_) put(at, 0xbadbad, w_);
        const u64 words = base + static_cast<u64>(abi_.returnSlot());
        for (u64 n = 0; n < abi_.shadow / w_; ++n) put(words + n * w_, 0xbadbad, w_);
        for (size_t n = abi_.arguments.size(); n < count; ++n) put(words + static_cast<u64>(abi_.stackArgument(n)), 0xbadbad, w_);
        for (u64 name : abi_.scratch) state_.setRegister(name, 0xbadbad ^ name, w_);
        state_.setRegister(abi_.result, value & mask(w_), w_);
        setSp(base + static_cast<u64>(abi_.returnSlot()));
    }
    // The callee pops the return address, as `ret` does.
    void jump(Address target) {
        const std::string name = imported(target);
        if (!name.empty()) { external(name); return; }
        const auto body = program_.traced.find(program_.image.canonicalAddress(target));
        if (body == program_.traced.end()) { std::ostringstream text; text << "call of 0x" << std::hex << target; throw Failure{text.str()}; }
        execute(body->second);
    }
    void call(Address target) {
        if (abi_.x86) { setSp(sp() - w_); put(sp(), kReturn, w_); }
        jump(target);
    }

    // ---- Code of the image ----

    [[noreturn]] void refute(const Body& body, size_t analysis, u32 instruction, const std::string& claim) const {
        std::string text = std::string(analysis ? "model" : "strict") + ": " + claim + " at SSA instruction " + std::to_string(instruction) + " of " + body.name;
        if (std::getenv("MINT_TRACE_TEXT")) text += "\n" + body.ssa->toText() + body.analysis[analysis].toText(*body.ssa);
        throw Failure{text};
    }
    bool locate(const MemoryAddress& fact, const Activation& a, u64* out) const {
        if (fact.kind == MemoryBaseKind::kAbsolute) *out = fact.absolute;
        else if (fact.kind == MemoryBaseKind::kEntryStack) *out = a.sp + static_cast<u64>(fact.offset);
        else if (fact.kind == MemoryBaseKind::kSymbolic && fact.base < a.values.size() && a.values[fact.base].concreteLike()) *out = a.values[fact.base].bits + static_cast<u64>(fact.offset);
        else return false;
        *out &= mask(w_);
        return true;
    }
    void checkValue(const Body& body, u32 instruction, SsaId id, const Activation& a) {
        if (id >= a.values.size() || body.ssa->values[id].storage.size != w_ || !a.values[id].concreteLike()) return;
        for (size_t n = 0; n < 2; ++n) {
            u64 expected = 0;
            if (id < body.analysis[n].values.size() && locate(body.analysis[n].values[id], a, &expected) && expected != (a.values[id].bits & mask(w_))) refute(body, n, instruction, "wrong address fact of v" + std::to_string(id));
        }
    }
    void checkAccess(const Body& body, u32 instruction, u64 address, u8 width, bool load, const Activation& a) {
        for (size_t n = 0; n < 2; ++n) {
            const MemoryAnalysis& m = body.analysis[n];
            const u32 index = m.accessByInstruction[instruction];
            if (index >= m.accesses.size()) continue;
            const MemoryAccess& access = m.accesses[index];
            u64 expected = 0;
            if (locate(access.address, a, &expected) && expected != address) refute(body, n, instruction, "wrong access address");
            if (!load) continue;
            const auto from = [&](const std::vector<u32>& stores) {
                for (u8 byte = 0; byte < width; ++byte) {
                    const auto writer = writers_.find(address + byte);
                    if (writer == writers_.end() || writer->second.activation != a.id || std::find(stores.begin(), stores.end(), writer->second.instruction) == stores.end()) return false;
                }
                return true;
            };
            if (access.reachingStore != kNoValue && !from({access.reachingStore})) refute(body, n, instruction, "the load does not read from store " + std::to_string(access.reachingStore));
            if (access.reachingPhi < m.phis.size() && !from(m.phis[access.reachingPhi].stores)) refute(body, n, instruction, "the load reads from a store outside its merge");
            if (width <= 8 && access.reachingValue < a.values.size() && a.values[access.reachingValue].concreteLike()) {
                const InterpValue loaded = state_.memory().read(address, width);
                if (loaded.concreteLike() && (a.values[access.reachingValue].bits & mask(width)) != loaded.bits) refute(body, n, instruction, "wrong agreed value");
            }
            if (n && (access.reachingStore != kNoValue || access.reachingPhi != kNoValue)) exercised_->insert({&body, instruction});
            ++*checks_;
        }
    }
    void checkCall(const Body& body, u32 instruction, const Activation& a, u64 before, size_t mark, u64 heap, const std::vector<InterpValue>& arguments) {
        for (size_t n = 0; n < 2; ++n) {
            const auto found = body.effects[n].find(instruction);
            if (found == body.effects[n].end()) continue;
            const MemoryCallEffect& effect = *found->second;
            if (effect.complete()) {
                bool everything = false;
                std::vector<std::pair<u64, u64>> ranges;
                for (const MemoryWriteEffect& write : effect.writes) { u64 at = 0; if (write.width && locate(write.address, a, &at)) ranges.push_back({at, write.width}); else everything = true; }
                for (size_t i = mark; i < written_.size() && !everything; ++i) {
                    const u64 at = written_[i];
                    // The callee's own frame, and objects that did not exist before.
                    if ((at >= kStack - 0x100000 && at < before) || (at >= heap && at < heap_)) continue;
                    if (at >= kErrno && at < kErrno + 4 && effect.contract) continue;  // Not a range: every contract says so itself.
                    if (std::none_of(ranges.begin(), ranges.end(), [&](const auto& range) { return at - range.first < range.second; })) refute(body, n, instruction, "the call wrote outside its stated ranges");
                }
            }
            if (effect.result.kind == MemoryCallResult::Kind::kArgument && arguments.at(effect.result.argument).concreteLike() &&
                ((arguments[effect.result.argument].bits + static_cast<u64>(effect.result.offset)) & mask(w_)) != result()) refute(body, n, instruction, "the call does not return that argument");
            if (effect.result.kind == MemoryCallResult::Kind::kFresh && result() && (result() < heap || result() >= heap_)) refute(body, n, instruction, "the call does not return a new object");
            if (effect.result.sized && result() && sizes_.count(result()) && sizes_[result()] != effect.result.size) refute(body, n, instruction, "wrong size of the new object");
            ++*checks_;
        }
    }
    void execute(const Body& body) {
        const SsaFunction& ssa = *body.ssa;
        if (++depth_ > 64) throw Failure{"recursion without end"};
        std::vector<InterpValue> temporaries(body.ir.tempCount, InterpValue::unknown());
        std::swap(state_.temporaries(), temporaries);
        Activation a{++activations_, sp(), std::vector<InterpValue>(ssa.values.size(), InterpValue::unknown())};
        const auto shadow = [&](SsaId id) { if (id < ssa.values.size() && !ssa.values[id].storage.isConstant() && ssa.values[id].storage.size <= 8) a.values[id] = state_.read(ssa.values[id].storage); };
        for (SsaId id = 0; id < ssa.values.size(); ++id) {
            if (ssa.values[id].storage.isConstant()) a.values[id] = InterpValue::concrete(ssa.values[id].storage.offset, ssa.values[id].storage.size);
            else if (ssa.values[id].def == SsaDef::kEntry) shadow(id);
        }
        const auto leave = [&] { std::swap(state_.temporaries(), temporaries); --depth_; };
        const auto blockAt = [&](Address at) -> const IrBlock* { for (const IrBlock& block : body.ir.blocks) if (block.start == at) return &block; return nullptr; };
        const auto operand = [&](const Varnode& node, u32 at) {
            const InterpValue value = state_.read(node);
            if (!value.concreteLike()) throw Failure{"unknown address or condition at SSA instruction " + std::to_string(at) + " of " + body.name};
            return value.bits;
        };
        const IrBlock* block = blockAt(body.ir.entry);
        while (block != nullptr) {
            for (u32 phi : ssa.blocks[block->id].phis) shadow(ssa.phis[phi].dest);
            const IrBlock* next = block->successors.empty() ? nullptr : &body.ir.blocks[block->successors.back()];
            for (u32 i = block->firstInsn; i < block->firstInsn + block->insnCount; ++i) {
                if (++steps_ > 400000) throw Failure{"too many steps"};
                const IrInsn& insn = body.ir.insns[i];
                const u32 at = body.position[i];
                switch (insn.op) {
                    case MintOp::kReturn: leave(); return;
                    case MintOp::kIntrinsic: throw Failure{"unmodelled instruction in " + body.name};
                    case MintOp::kTrap: throw Failure{"trap in " + body.name};
                    case MintOp::kBranch: case MintOp::kTailCall: case MintOp::kBranchInd: {
                        const u64 target = operand(insn.a, at);
                        next = blockAt(target);
                        if (next == nullptr) { jump(target); leave(); return; }  // To another function, which returns for this one.
                        break;
                    }
                    case MintOp::kCondBranch:
                        if (operand(insn.a, at)) next = blockAt(insn.b.offset);
                        break;
                    case MintOp::kCall: case MintOp::kCallInd: {
                        const u64 target = operand(insn.a, at), before = sp(), heap = heap_;
                        const size_t mark = written_.size();
                        std::vector<InterpValue> arguments;
                        for (u64 name : abi_.arguments) arguments.push_back(state_.registerValue(name, w_));
                        if (abi_.arguments.empty()) for (unsigned n = 0; n < 8; ++n) arguments.push_back(state_.memory().read(before + n * w_, w_));
                        for (u64 name : abi_.further) arguments.push_back(state_.registerValue(name, w_));
                        call(target);
                        // A 32-bit x86 callee can remove its arguments. The caller has an instruction for that.
                        const Function* callee = program_.analyzer.functionAt(target);
                        if (sp() != before + (callee ? callee->removedArguments : 0)) throw Failure{"unbalanced stack after a call in " + body.name};
                        setSp(before);
                        checkCall(body, at, a, before, mark, heap, arguments);
                        for (SsaId id : ssa.insns[at].clobbers) { shadow(id); checkValue(body, at, id, a); }
                        break;
                    }
                    default: {
                        const bool load = insn.op == MintOp::kLoad, store = insn.op == MintOp::kStore;
                        const u64 address = load || store ? operand(insn.a, at) : 0;
                        if (load || store) checkAccess(body, at, address, load ? insn.dest.size : insn.b.size, load, a);
                        one_.insns[0] = insn; one_.byteOrder = body.ir.byteOrder;
                        InterpOptions options; options.assumeDefaultFloatingPoint = true;
                        options.preserveTemporaries = true; // One IR operation in the current activation.
                        InterpResult ignored;
                        if (!executeIr(one_, &state_, options, &ignored).ok() || ignored.stopReason != "block exit")
                            throw Failure{"not executed in " + body.name + ": " + ignored.stopReason};
                        if (store) record(address, insn.b.size, {a.id, at});
                        if (insn.dest.valid() && ssa.insns[at].dest != kNoValue) { shadow(ssa.insns[at].dest); checkValue(body, at, ssa.insns[at].dest, a); }
                    }
                }
                if (next != nullptr && (insn.op == MintOp::kBranch || insn.op == MintOp::kBranchInd)) break;
            }
            block = next;
        }
        throw Failure{"no way on in " + body.name};
    }
};
}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { std::cerr << "usage: mint_memory_trace IMAGE [runs per case]\n"; return 2; }
    const unsigned runs = argc > 2 ? static_cast<unsigned>(std::strtoul(argv[2], nullptr, 0)) : 6;
    Program program;
    if (!program.open(argv[1], "run_")) return 2;
    std::map<std::string, Address> cases;
    for (const Function& function : program.analyzer.functions()) if (function.name.compare(0, 4, "run_") == 0) cases[function.name] = function.entry;
    for (const ElfRelocation& relocation : program.image.relocations()) {
        const bool own = std::any_of(program.image.symbols().begin(), program.image.symbols().end(), [&](const ElfSymbol& symbol) { return !symbol.undefined && symbol.name == relocation.symbolName; });
        if (!relocation.symbolName.empty() && !own) program.slots[relocation.offset] = plain(program, relocation.symbolName);
    }
    for (const ElfSymbol& symbol : program.image.symbols()) if (!symbol.undefined && symbol.name == "shared_words") program.shared = symbol.value;
    if (program.shared == 0 || !analyze(&program)) { std::cerr << "not prepared\n"; return 2; }

    std::set<std::pair<const Body*, u32>> exercised;
    size_t checks = 0; int status = 0;
    for (const auto& item : cases) for (u64 seed = 0; seed < runs; ++seed) {
        try {
            const u64 value = Machine(program, &exercised, &checks).invoke(item.second, {seed});
            std::cout << "case\t" << item.first << '\t' << seed << '\t' << (value & 0xffffffff) << '\n';
        } catch (const Failure& failure) {
            std::cout << "wrong\t" << item.first << '\t' << seed << '\t' << failure.text << '\n';
            status = 1;
        }
    }
    size_t modelled = 0, loads = 0, exact[2] = {0, 0}, assumed = 0;
    for (const auto& item : program.traced) {
        modelled += item.second.analysis[1].convention;
        if (!item.second.analysis[1].convention) std::cout << "strict\t" << item.second.name << '\n';
        for (size_t n = 0; n < 2; ++n) for (const MemoryAccess& access : item.second.analysis[n].accesses) if (!access.store) {
            const bool known = access.reachingStore != kNoValue || access.reachingPhi != kNoValue;
            loads += n; exact[n] += known; assumed += n && known && access.assumed;
        }
    }
    std::cout << "facts\t" << program.traced.size() << '\t' << modelled << '\t' << loads << '\t' << exact[0] << '\t' << exact[1] << '\t' << assumed << '\t' << exercised.size() << '\t' << checks << '\n';
    return status;
}
