#pragma once

#include "mint/ir/ir_op.h"
#include "mint/ssa/ssa_function.h"

namespace mint {

/// Which bits of its operands an instruction reads for the wanted bits of its result.
class OperandBits {
public:
    using Bits=unsigned __int128;
    explicit OperandBits(const SsaFunction& function):f(function){}
    Bits full(SsaId id) const {const unsigned bits=f.values[id].storage.size*8u;return bits>=128 ? ~Bits{0} : (Bits{1}<<bits)-1;}
    bool literal(SsaId id,Bits* value) const {
        if(id>=f.values.size() || f.values[id].def!=SsaDef::kConstant || f.values[id].storage.size>8)return false;
        *value=Bits{f.values[id].storage.offset}&full(id);return true;
    }
    /// The value behind copies and truncations.
    SsaId source(SsaId id) const {
        for(unsigned step=0;step<8 && id<f.values.size() && f.values[id].def==SsaDef::kInsn && f.values[id].defIndex<f.insns.size();++step) {
            const auto& insn=f.insns[f.values[id].defIndex];if(insn.dest!=id || (insn.op!=MintOp::kCopy && insn.op!=MintOp::kTrunc))break;id=insn.use[0];
        }
        return id;
    }
    /// RISC-V reads a `float` with a look at the upper half of its register. That does not make it a `double`.
    bool looksAtFloat(const SsaInsn& select) const {
        if(f.arch!=Arch::kRiscV64 && f.arch!=Arch::kRiscV32)return false;
        const auto made=[&](SsaId id,MintOp op)->const SsaInsn* {
            if(id>=f.values.size() || f.values[id].def!=SsaDef::kInsn || f.values[id].defIndex>=f.insns.size())return nullptr;
            const auto& insn=f.insns[f.values[id].defIndex];return insn.dest==id && insn.op==op ? &insn : nullptr;
        };
        Bits ones=0,count=0;
        const SsaInsn* equal=made(select.use[0],MintOp::kEqual);
        const SsaInsn* upper=equal && literal(equal->use[1],&ones) && ones==0xffffffff ? made(equal->use[0],MintOp::kShrU) : nullptr;
        return upper && literal(upper->use[1],&count) && count==32 && source(select.use[1])==source(upper->use[0]);
    }
    /// Calls `need` with an operand and its bits. Not for an instruction that calls or uses memory.
    template<typename Need> void read(const SsaInsn& insn,Bits result,const Need& need) const {
        const SsaId a=insn.use[0],b=insn.use[1];Bits value=0;
        const auto same=[](unsigned n){return static_cast<int>(n);};
        if(fillsRegister(insn.op) && source(a)==source(b) && a<f.values.size() && b<f.values.size() && f.values[a].storage.size==f.values[b].storage.size)return;
        switch(insn.op) {
            case MintOp::kCopy: case MintOp::kNot: need(a,result);break;
            case MintOp::kTrunc: case MintOp::kZeroExt: need(a,result);break;
            case MintOp::kSignExt: if(a<f.values.size())need(a,result&~full(a) ? ~Bits{0} : result);break;
            case MintOp::kAnd: if(literal(b,&value))need(a,result&value);else if(literal(a,&value))need(b,result&value);else {need(a,result);need(b,result);}break;
            case MintOp::kOr: if(literal(b,&value))need(a,result&~value);else if(literal(a,&value))need(b,result&~value);else {need(a,result);need(b,result);}break;
            case MintOp::kXor: need(a,result);need(b,result);break;
            case MintOp::kAdd: case MintOp::kSub: case MintOp::kMul: need(a,low(result));need(b,low(result));break;
            case MintOp::kVectorInsert: {
                // The lane comes from the second operand, everything around it from the first.
                if(b>=f.values.size() || !literal(insn.use[2],&value) || value*f.values[b].storage.size>=16){for(SsaId id:insn.use)need(id,result?~Bits{0}:0);break;}
                const unsigned shift=static_cast<unsigned>(value)*f.values[b].storage.size*8u;
                need(a,result&~(full(b)<<shift));need(b,result>>shift);break;
            }
            case MintOp::kVectorExtract: {
                const unsigned lane=insn.dest<f.values.size() ? f.values[insn.dest].storage.size : 0;
                if(!lane || !literal(b,&value) || value*lane>=16){if(result)for(SsaId id:insn.use)need(id,~Bits{0});break;}
                need(a,result<<(static_cast<unsigned>(value)*lane*8u));break;
            }
            case MintOp::kNeg: need(a,low(result));break;
            case MintOp::kShl: if(literal(b,&value)){if(value<128)need(a,result>>static_cast<unsigned>(value));}else {need(a,low(result));if(result)need(b,~Bits{0});}break;
            case MintOp::kShrU: if(literal(b,&value)){if(value<128)need(a,result<<static_cast<unsigned>(value));}else if(result){need(a,~Bits{0});need(b,~Bits{0});}break;
            case MintOp::kSelect: if(result && !looksAtFloat(insn))need(a,~Bits{0});need(b,result);need(insn.use[2],result);break;
            case MintOp::kVectorAdd: case MintOp::kVectorSub: case MintOp::kVectorMul: case MintOp::kVectorCmpEq: case MintOp::kVectorCmpGtS:
            case MintOp::kVectorMinU: case MintOp::kVectorMinS: case MintOp::kVectorMaxU: case MintOp::kVectorMaxS: {
                const Bits read=insn.laneWidth ? lanes(result,insn.laneWidth,insn.laneWidth,same) : result ? ~Bits{0} : 0;
                need(a,read);need(b,read);break;
            }
            case MintOp::kVectorSelect: // Each lane is one of two. The mask has a lane for it.
                need(a,result);need(b,result);need(insn.use[2],insn.laneWidth ? lanes(result,insn.laneWidth,insn.laneWidth,same) : result ? ~Bits{0} : 0);break;
            case MintOp::kVectorShl: case MintOp::kVectorShrU: case MintOp::kVectorShrS:
                need(a,insn.laneWidth ? lanes(result,insn.laneWidth,insn.laneWidth,same) : result ? ~Bits{0} : 0);if(result)need(b,~Bits{0});break;
            case MintOp::kVectorPermute: {
                const bool fixed=insn.laneWidth && literal(b,&value);
                need(a,fixed ? lanes(result,insn.laneWidth,insn.laneWidth,[&](unsigned lane){return static_cast<int>(value>>(lane*2)&3);}) : result ? ~Bits{0} : 0);
                if(result)need(b,~Bits{0});break;
            }
            case MintOp::kVectorShuffle: {
                if(!constantBits(f,insn.use[2],&value)){if(result)for(SsaId id:insn.use)need(id,~Bits{0});break;}
                const auto from=[&](unsigned first){return [&value,first](unsigned byte){const int index=static_cast<int>(value>>(byte*8)&0xff)-static_cast<int>(first);return index<16 ? index : -1;};};
                need(a,lanes(result,1,1,from(0)));need(b,lanes(result,1,1,from(16)));break;
            }
            default:
                // Without a result nothing but the effect needs the operands.
                if(insn.dest>=f.values.size() || result)for(SsaId id:insn.use)need(id,~Bits{0});
        }
    }
private:
    const SsaFunction& f;
    /// The value of a constant. One with an upper half is put together from two narrow ones.
    static bool constantBits(const SsaFunction& f,SsaId id,unsigned __int128* out,unsigned depth=0) {
        using Bits=unsigned __int128;if(id>=f.values.size() || depth>4)return false;
        const auto mask=[](unsigned bytes){return bytes>=16 ? ~Bits{0} : (Bits{1}<<(bytes*8))-1;};
        const auto& value=f.values[id];
        if(value.def==SsaDef::kConstant){*out=Bits{value.storage.offset}&mask(value.storage.size);return true;}
        if(value.def!=SsaDef::kInsn || value.defIndex>=f.insns.size() || f.insns[value.defIndex].dest!=id)return false;
        const auto& insn=f.insns[value.defIndex];const unsigned lane=insn.laneWidth;Bits a=0,b=0,index=0;
        if(!constantBits(f,insn.use[0],&a,depth+1))return false;
        if(insn.op==MintOp::kCopy || insn.op==MintOp::kTrunc || insn.op==MintOp::kZeroExt){*out=a&mask(value.storage.size);return true;}
        if(insn.op!=MintOp::kVectorInsert || !lane || !constantBits(f,insn.use[1],&b,depth+1) || !constantBits(f,insn.use[2],&index,depth+1) || index*lane>=16)return false;
        const unsigned shift=static_cast<unsigned>(index)*lane*8;
        *out=(a&~(mask(lane)<<shift))|((b&mask(lane))<<shift);return true;
    }
    static Bits low(Bits bits){for(unsigned step=1;step<128;step*=2)bits|=bits>>step;return bits;}
    static Bits laneBits(unsigned lane,unsigned bytes){return ((Bits{1}<<(bytes*8))-1)<<(lane*bytes*8);}
    /// What a vector operation reads of an operand for `result`: `from` names the lane that lane n of the result comes from.
    template<typename From> static Bits lanes(Bits result,unsigned to,unsigned bytes,const From& from) {
        Bits all=0;for(unsigned n=0;n*to<16;++n)if(result&laneBits(n,to)){const int lane=from(n);if(lane>=0 && lane*bytes<16)all|=laneBits(static_cast<unsigned>(lane),bytes);}
        return all;
    }
};

}  // namespace mint
