#include "mint/ir/lifter.h"
#include "mint/ir/registers.h"

#include <algorithm>
#include <map>

#include "mint/disasm/riscv_mode.h"
#include "mint/base/cancellation.h"
#include "mint/base/log.h"
#include "mint/ir/lifter_x86_internal.h"
#include "mint/plugin/architecture_bridge.h"
#include "mint/disasm/disassembler.h"

namespace mint {
namespace {

/// Longest instruction either architecture can produce. x86-64 tops out at 15
/// bytes; AArch64 is always 4.
constexpr size_t kMaxInstructionBytes = 16;

/// The x64 CFG dispatcher checks the pointer in RAX and transfers control to
/// it with the original arguments. Clang either calls through the slot itself
/// or first loads it into a scratch register. Only follow whole copies within
/// one basic block, never across a clobber or another call.
void bindGuardDispatch(IrFunction* function, Address slot) {
    const Varnode target = Varnode::reg(x86::kRax, 8);
    for (const IrBlock& block : function->blocks) {
        for (u32 i = block.firstInsn; i < block.firstInsn + block.insnCount; ++i) {
            IrInsn& transfer = function->insns[i];
            if (transfer.op != MintOp::kCallInd && transfer.op != MintOp::kBranchInd) continue;
            Varnode from = transfer.a;
            if (from == target || from.size != 8) continue;
            for (u32 j = i; j > block.firstInsn;) {
                const IrInsn& insn = function->insns[--j];
                if (insn.op == MintOp::kCall || insn.op == MintOp::kCallInd || insn.op == MintOp::kIntrinsic || isTerminator(insn.op)) break;
                if (insn.dest != from) {
                    if (from.isRegister() && insn.dest.overlaps(from)) break;
                    continue;
                }
                if (insn.op == MintOp::kCopy && insn.a.size == 8) {
                    from = insn.a;
                    continue;
                }
                if (insn.op == MintOp::kLoad && insn.a == Varnode::constant(slot, 8)) {
                    // The scratch register can also be an argument register.
                    // Keep its machine use so it never becomes an extra argument.
                    function->computedTargets.emplace(transfer.address, IrFunction::ComputedTarget{transfer.a, false});
                    transfer.a = target;
                }
                break;
            }
        }
    }
}

/// An unmodelled instruction can still be a branch the disassembler classified
/// (`loop`, `jrcxz`, `tbb`). Without a terminator op the block would read as plain
/// fall-through, so the CFG's own edges supply the transfer with an unknown operand.
void closeUnmodelledTransfer(const ControlFlowGraph& cfg, const BasicBlock& block, u32 first, IrBuilder* builder) {
    const auto& insns = builder->function()->insns;
    if (insns.size() <= first || opInfo(insns.back().op).terminator) return;
    const auto edge = [&](EdgeKind kind) {
        return std::find_if(block.successors.begin(), block.successors.end(),
                            [&](const CfgEdge& item) { return item.kind == kind; });
    };
    const auto none = block.successors.end();
    const Arch arch = builder->function()->arch;
    MintArchitectureSemanticsV2 custom{};
    const u8 width = architecturePluginAbi(arch, &custom) ? custom.pointer_size
        : arch == Arch::kArm32 || arch == Arch::kThumb || arch == Arch::kX86_32 || arch == Arch::kRiscV32 ? 4 : 8;
    const auto unknown = [&](u8 size) {
        const auto value = builder->newTemp(size);
        builder->emit(MintOp::kUndefined, value);
        return value;
    };
    const auto known = [&](u32 target) { return Varnode::constant(cfg.blocks()[target].start, width); };
    const auto taken = edge(EdgeKind::kTaken), jump = edge(EdgeKind::kJump);
    if (taken != none || edge(EdgeKind::kNotTaken) != none) {
        const auto condition = unknown(1);
        const auto target = taken != none ? known(taken->target) : unknown(width);
        builder->emit(MintOp::kCondBranch, {}, condition, target);
    } else if (edge(EdgeKind::kResolvedIndirect) != none) {
        builder->emit(MintOp::kBranchInd, {}, unknown(width));
    } else if (jump != none) {
        builder->emit(MintOp::kBranch, {}, known(jump->target));
    }
}

}  // namespace

Lifter::~Lifter() {
    if (handle_ != 0) {
        csh handle = static_cast<csh>(handle_);
        cs_close(&handle);
        handle_ = 0;
    }
}

Status Lifter::open(Arch arch) {
    if(static_cast<u8>(arch)>=128&&architecturePluginHasLifter(arch)){if(handle_){csh previous=static_cast<csh>(handle_);cs_close(&previous);handle_=0;}arch_=arch;customReady_=true;thumbItRemaining_=0;thumbItNextAddress_=kNoAddress;return Status::success();}
    static_assert(sizeof(csh) <= sizeof(size_t),
                  "the opaque handle must be able to hold a csh");

    cs_arch capstoneArch;
    cs_mode mode;
    switch (arch) {
        case Arch::kAArch64:
            capstoneArch = CS_ARCH_AARCH64;
            mode = CS_MODE_LITTLE_ENDIAN;
            break;
        case Arch::kX86_64:
            capstoneArch = CS_ARCH_X86;
            mode = CS_MODE_64;
            break;
        case Arch::kX86_32:capstoneArch=CS_ARCH_X86;mode=CS_MODE_32;break;
        case Arch::kArm32:capstoneArch=CS_ARCH_ARM;mode=CS_MODE_ARM;break;
        case Arch::kThumb:capstoneArch=CS_ARCH_ARM;mode=CS_MODE_THUMB;break;
        case Arch::kRiscV32:capstoneArch=CS_ARCH_RISCV;mode=static_cast<cs_mode>(CS_MODE_RISCV32|kRiscVExtensions);break;
        case Arch::kRiscV64:capstoneArch=CS_ARCH_RISCV;mode=static_cast<cs_mode>(CS_MODE_RISCV64|kRiscVExtensions);break;
        default:
            return Status::error(ErrorCode::kUnsupported,
                                 "no lifter for this architecture");
    }

    csh handle = 0;
    if (cs_open(capstoneArch, mode, &handle) != CS_ERR_OK) {
        return Status::error(ErrorCode::kInternalError, "cs_open failed");
    }
    // Operand detail is not optional here: without it there is nothing to lift
    // from, only mnemonic text.
    // Capstone 6 keeps the real opcode id for ARM aliases such as push/pop,
    // while alias-detail operands omit the base register. Mixing those two
    // views would interpret the first saved register as the stack pointer.
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON |
        ((arch == Arch::kArm32 || arch == Arch::kThumb) ? CS_OPT_DETAIL_REAL : 0));

    if(handle_!=0) {csh previous=static_cast<csh>(handle_);cs_close(&previous);}
    handle_ = static_cast<size_t>(handle);
    arch_ = arch;
    customReady_ = false;
    thumbItRemaining_ = 0;
    thumbItState_ = 0;
    thumbItNextAddress_ = kNoAddress;
    return Status::success();
}

namespace {

/// An ARM constant whose rotation is not the shortest one, as in `add r12, pc, #0, #12`, comes as two operands.
void joinRotatedConstant(cs_insn* insn) {
    if (insn->detail == nullptr || (insn->bytes[3] & 0x0e) != 0x02 || insn->detail->arm.op_count < 2) return;
    cs_arm& arm = insn->detail->arm;
    cs_arm_op& bits = arm.operands[arm.op_count - 2];
    const cs_arm_op& rotation = arm.operands[arm.op_count - 1];
    if (bits.type != ARM_OP_IMM || rotation.type != ARM_OP_IMM) return;
    const u32 value = static_cast<u32>(bits.imm), by = static_cast<u32>(rotation.imm) & 31;
    bits.imm = static_cast<i32>(by != 0 ? value >> by | value << (32 - by) : value);
    --arm.op_count;
}

}  // namespace

u32 Lifter::liftInstruction(Address address, ByteView bytes, IrBuilder* builder) {
    if (!ready() || builder == nullptr || bytes.empty()) return 0;
    if(customReady_)return liftArchitecturePlugin(arch_,address,bytes,builder);

    const csh handle = static_cast<csh>(handle_);
    cs_insn* insn = nullptr;
    const size_t count = cs_disasm(handle, bytes.data(), bytes.size(), address, 1, &insn);
    if (count == 0 || insn == nullptr) return 0;

    const u32 size = insn->size;
    if (arch_ == Arch::kThumb) {
        if (address != thumbItNextAddress_) {thumbItRemaining_ = 0;thumbItState_=0;}
        if (thumbItRemaining_) {
            const auto currentCondition=static_cast<ARMCC_CondCodes>(thumbItState_>>4);
            --thumbItRemaining_;
            thumbItNextAddress_ = address + size;
            thumbItState_=(thumbItState_&7)==0 ? 0 : static_cast<u8>((thumbItState_&0xe0)|((thumbItState_<<1)&0x1f));
            if(insn->detail) {
                insn->detail->arm.cc=currentCondition;
                // Narrow Thumb opcodes with implicit S suppress flag writes in
                // IT blocks. CMP/CMN/TST and explicit 32-bit S preserve theirs.
                if(size==2 && insn->id!=ARM_INS_CMP && insn->id!=ARM_INS_CMN && insn->id!=ARM_INS_TST)
                    insn->detail->arm.update_flags=false;
            }
        }
        if (insn->id == ARM_INS_IT && size == 2) {
            const unsigned mask = bytes.data()[0] & 15;
            unsigned trailing = 0;
            while (trailing < 4 && ((mask >> trailing) & 1) == 0) ++trailing;
            thumbItRemaining_ = static_cast<u8>(4 - trailing);
            thumbItState_=bytes.data()[0];
            thumbItNextAddress_ = address + size;
            builder->setAddress(address);
            // It does nothing itself, so the same condition can go on behind it.
            if(auto& run=builder->conditionalRun();run && run->next==address)run->next=address+size;
            if(mask && (thumbItState_>>4)<14) {cs_free(insn,count);return size;}
            thumbItRemaining_=0;thumbItState_=0;
        }
    }
    switch (arch_) {
        case Arch::kAArch64:
            liftAArch64(*insn, *builder);
            break;
        case Arch::kX86_64:
        case Arch::kX86_32:
            liftX86(*insn, *builder);
            break;
        case Arch::kArm32:
            if (!builder->asRelease09()) joinRotatedConstant(insn);
            [[fallthrough]];
        case Arch::kThumb:
            liftArm32(*insn, *builder, arch_ == Arch::kThumb);
            break;
        case Arch::kRiscV32:
        case Arch::kRiscV64:
            liftRiscV(*insn, *builder, arch_ == Arch::kRiscV64);
            break;
        default:
            builder->setAddress(address);
            builder->emitIntrinsic(static_cast<u16>(insn->id));
            break;
    }
    cs_free(insn, count);
    return size;
}

const char* Lifter::instructionName(u16 id) const {
    if (!ready() || id == 0) return "(undecodable)";
    if(customReady_)return "(architecture plugin)";
    const char* name = cs_insn_name(static_cast<csh>(handle_), id);
    return name != nullptr ? name : "(unknown)";
}

bool Lifter::liftProgramCounterPush(Address address, ByteView bytes, IrBuilder* builder) {
    if (arch_ != Arch::kX86_32 || !pushesProgramCounter(bytes)) return false;
    builder->setAddress(address);
    const Varnode stack = Varnode::reg(x86::kRsp, 4);
    const Varnode slot = builder->binary(MintOp::kSub, stack, Varnode::constant(4, 4));
    builder->assign(stack, slot);
    builder->emit(MintOp::kStore, Varnode::invalid(), slot, Varnode::constant(static_cast<u32>(address + 5), 4));
    return true;
}

bool Lifter::liftProgramCounterPop(Address address, ByteView bytes, IrBuilder* builder) {
    // The stack slot is written one instruction earlier in the same block, so its value is known.
    if (arch_ != Arch::kX86_32) return false;
    const u8 opcode = bytes.data()[0];
    if (opcode < 0x58 || opcode > 0x5f || opcode == 0x5c) return false;
    const IrInsn& pushed = builder->last();
    if (pushed.op != MintOp::kStore || !pushed.b.isConstant() || pushed.b.size != 4 ||
        pushed.b.offset != address || pushed.address + 5 != address) return false;
    builder->setAddress(address);
    const Varnode stack = Varnode::reg(x86::kRsp, 4);
    builder->assign(Varnode::reg(x86::kGpr(opcode - 0x58), 4), Varnode::constant(address, 4));
    builder->assign(stack, builder->binary(MintOp::kAdd, stack, Varnode::constant(4, 4)));
    return true;
}

bool Lifter::liftProgramCounterThunk(Address address, ByteView bytes, const MemoryMap& memory, IrBuilder* builder) {
    // GCC shares `mov (%esp),%reg; ret` between functions as __x86.get_pc_thunk.
    if (arch_ != Arch::kX86_32 || bytes.size() < 5 || bytes.data()[0] != 0xe8) return false;
    u32 displacement = 0;
    for (unsigned n = 0; n < 4; ++n) displacement |= u32{bytes.data()[n + 1]} << (n * 8);
    const u32 next = static_cast<u32>(address) + 5, target = next + displacement;
    const MemorySegment* segment = memory.segmentAt(target);
    const ByteView body = memory.viewAt(target, 4);
    if (!segment || segment->writable() || body.size() != 4 || body.data()[0] != 0x8b ||
        (body.data()[1] & 0xc7) != 0x04 || body.data()[2] != 0x24 || body.data()[3] != 0xc3) return false;
    const unsigned reg = (body.data()[1] >> 3) & 7;
    if (reg == 4) return false;
    builder->setAddress(address);
    builder->assign(Varnode::reg(x86::kGpr(reg), 4), Varnode::constant(next, 4));
    return true;
}

Status Lifter::liftFunction(const Function& function, const MemoryMap& memory,
                            IrFunction* out, LiftForm form) {
    if(function.decodeArch!=Arch::kUnknown && function.decodeArch!=arch_) {
        const auto status=open(function.decodeArch);if(!status.ok())return status;
    }
    if (!ready()) {
        return Status::error(ErrorCode::kInternalError, "lifter is not open");
    }
    if (out == nullptr) {
        return Status::error(ErrorCode::kInternalError, "no output function");
    }

    *out = IrFunction();
    out->entry = function.entry;
    out->name = function.name;
    out->arch = arch_;
    out->byteOrder = memory.byteOrder();
    out->form = form;
    const bool current = form == LiftForm::kCurrent;
    out->windowsAbi = current && memory.windowsAbi() && out->arch == Arch::kX86_64;
    out->exceptionSupport = function.exceptionSupport;
    out->exceptionDiagnostic = function.exceptionDiagnostic;

    std::map<Address,std::vector<const ResolvedIndirectJump*>> captures;
    std::map<Address,const ResolvedIndirectJump*> switches;
    std::map<Address,Varnode> selectors;
    std::map<Address,Address> tailCalls;
    if(arch_==Arch::kX86_64 && function.tailCalls.size()<=64)
        for(const auto& tail:function.tailCalls)tailCalls.emplace(tail.branch,tail.target);
    for(const auto& jump:function.resolvedIndirectJumps) {
        if(jump.switchCases.empty() || jump.switchCases.size()>256 || jump.selectorAddress==kNoAddress ||
            jump.selectorAddress>jump.branch || (jump.selectorWidth!=1&&jump.selectorWidth!=2&&jump.selectorWidth!=4&&jump.selectorWidth!=8))continue;
        if(!switches.emplace(jump.branch,&jump).second)continue;
        captures[jump.selectorAddress].push_back(&jump);
    }

    IrBuilder builder(out);
    if (current) builder.allowGuards();
    thumbItRemaining_ = 0;
    thumbItState_ = 0;
    thumbItNextAddress_ = kNoAddress;

    // IR blocks follow the machine blocks in address order. A guarded instruction adds two,
    // and separateEntryBlock() may put an empty block in front, so match blocks by address,
    // not by index. Edges are machine block numbers until the renumbering below, except the
    // ones inside a split block, which carry kLocal.
    constexpr u32 kLocal = 0x80000000;
    std::vector<u32> firstPiece;
    for (const BasicBlock& machineBlock : function.cfg.blocks()) {
        IrBlock block;
        block.id = machineBlock.id;
        block.start = machineBlock.start;
        block.end = machineBlock.end;
        block.firstInsn = builder.insnCount();
        builder.openBlock();
        builder.conditionalRun().reset();
        // The part that a guard ends with can stand in front of the other one.
        const auto transfer = [&]() -> IrInsn* {
            if (out->insns.empty()) return nullptr;
            if (!builder.guards().empty()) {
                const IrBuilder::Guard& guard = builder.guards().back();
                if (guard.end == builder.insnCount() && guard.otherwise > guard.body && opInfo(out->insns[guard.otherwise - 1].op).terminator)
                    return &out->insns[guard.otherwise - 1];
            }
            return &out->insns.back();
        };

        Address cursor = machineBlock.start;
        while (cursor < machineBlock.end) {
            cancellation::poll(out->machineInsnCount);
            const size_t want = std::min<size_t>(
                kMaxInstructionBytes, static_cast<size_t>(machineBlock.end - cursor));
            const ByteView view = memory.viewAt(cursor, want);
            if (view.empty()) break;

            // A rel32 load commonly overwrites the same register that indexed
            // the table. Retain its exact pre-load value as a normal IR use.
            const auto capture=captures.find(cursor);
            if(capture!=captures.end())for(const auto* jump:capture->second) {
                const auto selector=builder.newTemp(jump->selectorWidth);
                builder.setAddress(cursor);
                builder.emit(MintOp::kCopy,selector,Varnode::reg(jump->selectorRegister,jump->selectorWidth));
                selectors.emplace(jump->branch,selector);
            }

            if (function.cfg.decidedJumpAt(cursor) != nullptr) builder.conditionalRun().reset();
            const u32 consumed = !current ? liftInstruction(cursor, view, &builder)
                : builder.insnCount() > block.firstInsn && liftProgramCounterPop(cursor, view, &builder)
                ? 1 : liftProgramCounterPush(cursor, view, &builder) || liftProgramCounterThunk(cursor, view, memory, &builder)
                ? 5 : liftInstruction(cursor, view, &builder);
            if (consumed == 0) {
                // Bytes that will not decode still get an op, so the IR admits the
                // gap instead of silently skipping over it.
                builder.setAddress(cursor);
                builder.emitIntrinsic(0);
                ++out->machineInsnCount;
                break;
            }
            // The decoder alone cannot distinguish a breakpoint from a terminal trap.
            if (current && machineBlock.terminator == FlowKind::kBreakpoint && cursor + consumed == machineBlock.end &&
                !machineBlock.successors.empty() && !out->insns.empty() && out->insns.back().address == cursor &&
                out->insns.back().op == MintOp::kTrap)
                out->insns.back().op = MintOp::kBreakpoint;
            // A decided jump has one edge, and what it tests has no effect.
            if (!out->insns.empty() && out->insns.back().op == MintOp::kCondBranch && out->insns.back().address == cursor)
                if (const DecidedJump* jump = function.cfg.decidedJumpAt(cursor)) {
                    IrInsn& branch = out->insns.back();
                    if (jump->taken) { branch.op = MintOp::kBranch; branch.a = branch.b; branch.b = Varnode::invalid(); }
                    else out->insns.pop_back();
                }
            const auto resolved=switches.find(cursor);
            const auto selector=selectors.find(cursor);
            if(resolved!=switches.end() && selector!=selectors.end() && !out->insns.empty()) {
                auto& branch=*transfer();
                if(branch.op==MintOp::kBranchInd && branch.address==cursor) {
                    const auto leads=[&](Address target) {
                        return std::any_of(machineBlock.successors.begin(),machineBlock.successors.end(),
                            [&](const CfgEdge& edge) { return function.cfg.blocks()[edge.target].start==target; });
                    };
                    // Nothing says that every label of an open table is code that the graph has.
                    for(const auto& arm:resolved->second->switchCases)
                        if(!resolved->second->openEnded || leads(arm.target))branch.switchCases.push_back({arm.value,arm.target});
                    if(!branch.switchCases.empty()) {
                        branch.b=selector->second;
                        branch.openEnded=resolved->second->openEnded;
                    }
                }
            }
            // A default is unreachable only when every proved target is an edge here
            // and nothing else about the function's flow is open.
            if(!function.incomplete && !out->insns.empty() && transfer()->op==MintOp::kBranchInd && transfer()->address==cursor)
                for(const auto& jump:function.resolvedIndirectJumps) {
                    if(jump.branch!=cursor)continue;
                    transfer()->targetsProven=jump.targetsProven && !jump.targets.empty() &&
                        std::all_of(jump.targets.begin(),jump.targets.end(),[&](Address target) {
                            return std::any_of(machineBlock.successors.begin(),machineBlock.successors.end(),[&](const CfgEdge& edge) {
                                return function.cfg.blocks()[edge.target].start==target;
                            });
                        });
                    break;
                }
            const auto tail=tailCalls.find(cursor);
            if(tail!=tailCalls.end() && !out->insns.empty() && machineBlock.successors.empty()) {
                auto& branch=out->insns.back();
                if(branch.op==MintOp::kBranch && branch.address==cursor && branch.a.isConstant() && branch.a.offset==tail->second)
                    branch.op=MintOp::kTailCall;
            }
            u32 hash = 2166136261u;  // FNV-1a.
            for (u32 n = 0; n < consumed && n < view.size(); ++n) hash = (hash ^ view.data()[n]) * 16777619u;
            out->machineCode.push_back({cursor, hash});
            cursor += consumed;
            ++out->machineInsnCount;
        }

        if (current && !out->insns.empty() && !opInfo(transfer()->op).terminator) closeUnmodelledTransfer(function.cfg, machineBlock, block.firstInsn, &builder);
        block.insnCount = builder.insnCount() - block.firstInsn;
        firstPiece.push_back(static_cast<u32>(out->blocks.size()));
        for (const IrBuilder::Guard& guard : builder.guards()) {
            // [test] -> [body] -> [rest], and [test] -> [the other part] -> [rest] or [test] -> [rest].
            // A body that repeats has itself as its first successor.
            const u32 test = static_cast<u32>(out->blocks.size());
            const u32 end = block.firstInsn + block.insnCount;
            const bool last = guard.next >= machineBlock.end, both = guard.otherwise < guard.end;
            IrBlock head = block;
            head.end = guard.next;
            head.insnCount = guard.body - block.firstInsn;
            head.successors.clear();  // Taken side first, as in every conditional block.
            const u32 rest = kLocal | (test + (both ? 3 : 2));
            // Only the part with a transfer owns its edges; the fall-through is the rest.
            const auto edges = [&](bool leaves, std::vector<u32>* successors) {
                if (!last && !leaves) successors->push_back(rest);
                if (last) for (const CfgEdge& edge : machineBlock.successors) {
                    // The next instruction can be a label of a table, too.
                    const bool next = function.cfg.blocks()[edge.target].start == guard.next;
                    if (leaves ? !next || edge.kind == EdgeKind::kResolvedIndirect : next) successors->push_back(edge.target);
                }
            };
            if (both) head.successors.push_back(kLocal | (test + 2)); else if (!guard.always) edges(false, &head.successors);
            head.successors.push_back(kLocal | (test + 1));
            out->blocks.push_back(std::move(head));
            const auto part = [&](u32 first, u32 behind, Address start) {
                IrBlock body;
                body.start = body.end = start;
                body.firstInsn = first;
                body.insnCount = behind - first;
                body.exceptionSuccessors = machineBlock.exceptionSuccessors;
                if (guard.repeats) body.successors.push_back(kLocal | (test + 1));
                edges(!guard.repeats && opInfo(out->insns[behind - 1].op).terminator, &body.successors);
                out->blocks.push_back(std::move(body));
            };
            part(guard.body, guard.otherwise, out->insns[guard.body].address);
            if (both) part(guard.otherwise, guard.end, out->insns[guard.otherwise].address);
            block.start = guard.next;
            block.firstInsn = guard.end;
            block.insnCount = end - guard.end;
            if (last) { block.start = kNoAddress; break; }
        }
        builder.guards().clear();
        if (block.start == kNoAddress) continue;
        for (const CfgEdge& edge : machineBlock.successors) {
            block.successors.push_back(edge.target);
        }
        block.exceptionSuccessors = machineBlock.exceptionSuccessors;
        out->blocks.push_back(std::move(block));
    }

    const auto renumber = [&](u32 target) {
        return (target & kLocal) != 0 ? target & ~kLocal : target < firstPiece.size() ? firstPiece[target] : target;
    };
    for (u32 index = 0; index < out->blocks.size(); ++index) {
        IrBlock& block = out->blocks[index];
        block.id = index;
        for (u32& successor : block.successors) successor = renumber(successor);
        for (ExceptionCfgEdge& edge : block.exceptionSuccessors) if (edge.target != kNoBlock) edge.target = renumber(edge.target);
    }
    // Instructions of overlapping x86 blocks interleave.
    std::sort(out->machineCode.begin(), out->machineCode.end(),
              [](const IrFunction::MachineCode& a, const IrFunction::MachineCode& b) { return a.address < b.address; });
    if (current) separateEntryBlock(out, separateProtectedCalls(out, renumber(function.cfg.entry())));
    for (IrBlock& block : out->blocks) {
        for (u32 successor : block.successors) {
            if (successor < out->blocks.size()) {
                out->blocks[successor].predecessors.push_back(block.id);
            }
        }
    }
    if (out->windowsAbi && memory.guardDispatchSlot() != kNoAddress) bindGuardDispatch(out, memory.guardDispatchSlot());
    if (current && (arch_ == Arch::kX86_32 || arch_ == Arch::kX86_64)) settleDirection(out);
    if (out->intrinsicCount != 0) {
        for (const auto& instruction : out->insns) {
            if (instruction.op == MintOp::kIntrinsic && instruction.intrinsicId != 0 &&
                out->intrinsicNames.count(instruction.intrinsicId) == 0) {
                out->intrinsicNames.emplace(instruction.intrinsicId, instructionName(instruction.intrinsicId));
            }
        }
    }

    return Status::success();
}

}  // namespace mint
