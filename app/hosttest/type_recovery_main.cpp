#include "mint/ir/type_recovery.h"
#include "mint/ir/registers.h"
#include "mint/ssa/ssa_builder.h"
#include <iostream>

using namespace mint;
namespace {
int checks=0,failures=0;
void expect(bool value,const char* label){++checks;if(!value){++failures;std::cerr<<"FAIL "<<label<<'\n';}}
struct Fixture {
    IrFunction ir;IrBuilder b{&ir};SsaFunction ssa;TypeRecovery types;
    Fixture(){ir.arch=Arch::kAArch64;ir.entry=0x1000;ir.name="layout";b.setAddress(ir.entry);}
    void finish(){
        b.emit(MintOp::kReturn,{},Varnode::reg(arm64::kXn(30),8));
        IrBlock block;block.id=0;block.start=0x1000;block.end=0x1100;block.insnCount=ir.insns.size();ir.blocks.push_back(block);
        expect(ir.verify().empty(),"valid fixture IR");expect(buildSsa(ir,&ssa).ok(),"build fixture SSA");
        expect(recoverTypes(ssa,&types).ok(),"recover fixture types");
    }
    RecoveredTypeKind kind(const Varnode& storage){
        for(SsaId id=0;id<ssa.values.size();++id){const auto& value=ssa.values[id];
            if(value.storage.space==storage.space&&value.storage.offset==storage.offset&&value.storage.size==storage.size)return types.values[id].kind;}
        return RecoveredTypeKind::kUnknown;
    }
};
void storesAndAliases(){
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),data=Varnode::reg(arm64::kXn(1),8);
    f.b.emit(MintOp::kStore,{},base,data);
    auto alias=f.b.unary(MintOp::kCopy,base,8);
    for(unsigned n=0;n<32;++n)alias=f.b.binary(MintOp::kAdd,alias,Varnode::constant(0,8));
    const auto middle=f.b.binary(MintOp::kAdd,alias,Varnode::constant(24,8));
    const auto tail=f.b.binary(MintOp::kSub,middle,Varnode::constant(16,8));
    f.b.emit(MintOp::kStore,{},tail,data);f.finish();
    expect(f.types.structs.size()==1,"store-only output parameter has layout");
    if(f.types.structs.size()==1){const auto& fields=f.types.structs[0].fields;
        expect(fields.size()==2&&fields[0].offset==0&&fields[1].offset==8,"nested copy/add/sub addresses share object identity");
        expect(fields.size()==2&&fields[0].width==8&&fields[1].width==8,"store value determines field width");}
    expect(f.kind(alias)==RecoveredTypeKind::kPointer,"pointer evidence crosses more than four arithmetic operations");
    expect(!f.types.parameters.empty()&&f.types.parameters[0].type.kind==RecoveredTypeKind::kPointer,"output argument is a pointer");
}
void rejectedLayouts(){
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),index=Varnode::reg(arm64::kXn(1),8),stack=Varnode::reg(arm64::kSp,8),data=Varnode::constant(7,8);
    for(u64 offset:{8u,16u}){
        f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kSub,stack,Varnode::constant(offset,8)),data);
        f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kMul,f.b.binary(MintOp::kAdd,index,Varnode::constant(offset,8)),Varnode::constant(8,8)),data);
        const auto number=f.b.binary(MintOp::kShl,index,Varnode::constant(3,8)),small=f.b.binary(MintOp::kAnd,index,Varnode::constant(0xff8,8));
        for(const auto& value:{number,small})f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,value,Varnode::constant(offset,8)),data);
        auto absolute=f.b.unary(MintOp::kCopy,Varnode::constant(0x3000+offset,8),8);
        f.b.emit(MintOp::kStore,{},absolute,data);
        auto indexed=f.b.binary(MintOp::kAdd,base,index);
        f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,indexed,Varnode::constant(offset,8)),data);
        f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,base,Varnode::constant(0x8000000000000000ull+offset,8)),data);
    }
    f.finish();expect(f.types.structs.empty(),"stack/scaled/masked/indexed/absolute/wrapped addresses do not invent layouts");
}
void shiftedPointer(){
    // A pointer into the middle of an object has fields on both sides.
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),data=Varnode::constant(7,8);
    f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kSub,base,Varnode::constant(16,8)),data);
    f.b.emit(MintOp::kLoad,f.b.newTemp(4),f.b.binary(MintOp::kAdd,base,Varnode::constant(static_cast<u64>(-4),8)));
    f.b.emit(MintOp::kLoad,f.b.newTemp(8),base);f.finish();
    expect(f.types.structs.size()==1,"a pointer into an object has one layout");
    if(f.types.structs.size()==1){const auto& fields=f.types.structs[0].fields;
        expect(fields.size()==3&&fields[0].offset==-16&&fields[1].offset==-4&&fields[2].offset==0,"fields in front of the pointer keep their distance and order");}
}
void constantsHaveNoSign(){
    // Every zero of a function is one value. A signed comparison says nothing about the stored one.
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),zero=Varnode::constant(0,8);
    f.b.emit(MintOp::kStore,{},base,zero);f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,base,Varnode::constant(8,8)),zero);
    f.b.emit(MintOp::kStore,{},Varnode::reg(arm64::kXn(2),8),f.b.binary(MintOp::kLessS,Varnode::reg(arm64::kXn(1),8),zero));f.finish();
    expect(f.types.structs.size()==1,"cleared fields have a layout");
    for(const auto& layout:f.types.structs)for(const auto& field:layout.fields)expect(field.type.kind==RecoveredTypeKind::kUnknown,"a cleared field is not a signed number");
    expect(f.kind(Varnode::reg(arm64::kXn(1),8))==RecoveredTypeKind::kSignedInteger,"the compared value is one");
}
void unreadFlagsSayNothing(){
    // `adds` and `subs` compare their result with zero on the way, whatever the number is.
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),left=Varnode::reg(arm64::kXn(1),8),right=Varnode::reg(arm64::kXn(2),8),zero=Varnode::constant(0,8);
    const auto unread=f.b.binary(MintOp::kSub,left,right),read=f.b.binary(MintOp::kAdd,left,right);
    f.b.binary(MintOp::kLessS,unread,zero);const auto sign=f.b.binary(MintOp::kLessS,read,zero);
    f.b.emit(MintOp::kStore,{},base,unread);f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,base,Varnode::constant(8,8)),read);
    f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,base,Varnode::constant(16,8)),sign);f.finish();
    expect(f.kind(unread)!=RecoveredTypeKind::kSignedInteger,"a sign nobody looks at says nothing");
    expect(f.kind(read)==RecoveredTypeKind::kSignedInteger,"a sign the code looks at says something");
}
void choicesAreObjects(){
    // Without the calling convention nothing says that null came from no other object.
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8),data=Varnode::constant(7,8),chosen=f.b.newTemp(8);
    const auto bit=f.b.binary(MintOp::kNotEqual,Varnode::reg(arm64::kXn(1),8),Varnode::constant(0,8));
    f.b.emit(MintOp::kSelect,chosen,bit,base,Varnode::constant(0,8));
    for(const auto& pointer:{base,chosen})for(u64 offset:{pointer==base?0u:16u,pointer==base?8u:24u})f.b.emit(MintOp::kStore,{},f.b.binary(MintOp::kAdd,pointer,Varnode::constant(offset,8)),data);
    f.finish();
    expect(f.types.structs.size()==2&&f.types.structs[0].fields.size()==2&&f.types.structs[1].fields.size()==2,"a pointer or null is an object of its own");
}
void widthOfPointers(){
    Fixture f;const auto whole=f.b.newTemp(8),part=f.b.newTemp(4),base=Varnode::reg(arm64::kXn(0),8);
    f.b.emit(MintOp::kLoad,whole,base);f.b.emit(MintOp::kLoad,part,base);
    const auto small=f.b.binary(MintOp::kAnd,whole,Varnode::constant(0xff,8)),aligned=f.b.binary(MintOp::kAnd,whole,Varnode::constant(~u64{15},8)),product=f.b.binary(MintOp::kMul,whole,Varnode::constant(3,8));
    f.b.emit(MintOp::kStore,{},base,f.b.binary(MintOp::kAdd,f.b.binary(MintOp::kAdd,small,aligned),product));f.finish();
    const auto may=[&](const Varnode& storage){for(SsaId id=0;id<f.ssa.values.size();++id)if(f.ssa.values[id].storage==storage)return mayHoldPointer(f.ssa,id);return false;};
    expect(may(base)&&may(whole)&&may(aligned),"a whole register can hold a pointer");
    expect(!may(part)&&!may(small)&&!may(product),"a half, a small mask and a product cannot");
    expect(!mayHoldPointer(f.ssa,kNoValue)&&!may(Varnode::constant(3,8)),"nothing and a constant are no pointers");
}
void withoutMemoryAnalysis(){
    // A function can be too large for that analysis. Then nothing says that a pointer keeps its place.
    Fixture f;const auto base=Varnode::reg(arm64::kXn(0),8);
    const auto ahead=f.b.binary(MintOp::kSub,base,Varnode::constant(16,8)),behind=f.b.binary(MintOp::kAdd,base,Varnode::constant(16,8));
    f.b.emit(MintOp::kStore,{},ahead,Varnode::constant(7,8));f.b.emit(MintOp::kStore,{},behind,Varnode::constant(7,8));f.finish();
    const PointerBases bases(f.ssa,nullptr);
    const auto find=[&](const Varnode& storage){for(SsaId id=0;id<f.ssa.values.size();++id)if(f.ssa.values[id].storage==storage){SsaId from=kNoValue;i64 offset=0;return bases.find(id,&from,&offset)?offset:i64{0};}return i64{0};};
    expect(find(behind)==16&&find(ahead)==0,"only what lies behind the pointer belongs to its object");
}
void pointerArithmetic(){
    Fixture f;const auto left=Varnode::reg(arm64::kXn(0),8),right=Varnode::reg(arm64::kXn(1),8);
    f.b.emit(MintOp::kLoad,f.b.newTemp(8),left);f.b.emit(MintOp::kLoad,f.b.newTemp(8),right);
    auto difference=f.b.binary(MintOp::kSub,left,right),sum=f.b.binary(MintOp::kAdd,left,right);
    auto offset=f.b.binary(MintOp::kAdd,left,Varnode::constant(8,8));f.finish();
    expect(f.kind(difference)!=RecoveredTypeKind::kPointer,"pointer difference is not a pointer");
    expect(f.kind(sum)!=RecoveredTypeKind::kPointer,"sum of pointers has no pointer evidence");
    expect(f.kind(offset)==RecoveredTypeKind::kPointer,"constant offset preserves pointer evidence");
}
}
int main(){storesAndAliases();rejectedLayouts();shiftedPointer();constantsHaveNoSign();unreadFlagsSayNothing();choicesAreObjects();widthOfPointers();withoutMemoryAnalysis();pointerArithmetic();std::cout<<checks<<" checks, "<<failures<<" failures\n";return failures?1:0;}
