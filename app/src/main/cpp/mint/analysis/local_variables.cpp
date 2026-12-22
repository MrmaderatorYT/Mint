#include "mint/analysis/local_variables.h"

#include <cstdio>
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include "mint/analysis/user_prototype.h"
#include "mint/ir/registers.h"
#include "mint/ir/stack_analysis.h"
#include "mint/ir/type_recovery.h"
#include "mint/ssa/ssa_reduce.h"

namespace mint {
namespace {
void mix(u64* hash, u64 value) {
    for(unsigned i=0;i<8;++i) { *hash ^= static_cast<u8>(value >> (i*8)); *hash *= 1099511628211ULL; }
}
std::string hex(u64 value) { char bytes[24];std::snprintf(bytes,sizeof(bytes),"%llx",static_cast<unsigned long long>(value));return bytes; }
/// The code that defines the values: operations, storage and constants, without SSA numbers,
/// uses or phis, which change when a callee is declared.
u64 codeFingerprint(const SsaFunction& function) {
    u64 hash=1469598103934665603ULL;
    mix(&hash,2);mix(&hash,function.entry);mix(&hash,static_cast<u8>(function.arch));
    const auto place=[&](SsaId id,bool constant) {
        if(id>=function.values.size()){mix(&hash,~u64{0});return;}
        const auto& at=function.values[id].storage;
        if(constant && !at.isConstant())return;
        mix(&hash,static_cast<u8>(at.space));mix(&hash,at.size);if(!at.isTemp())mix(&hash,at.offset);
    };
    for(const auto& insn:function.insns) {
        mix(&hash,static_cast<u8>(insn.op));mix(&hash,insn.address);mix(&hash,insn.block);mix(&hash,insn.laneWidth);
        place(insn.dest,false);for(auto use:insn.use)if(use!=kNoValue)place(use,true);
        mix(&hash,insn.switchCases.size());for(const auto& arm:insn.switchCases){mix(&hash,arm.value);mix(&hash,arm.target);}
    }
    for(const auto& block:function.blocks) {mix(&hash,block.start);mix(&hash,block.end);for(auto next:block.successors)mix(&hash,next);}
    return hash;
}
/// Where the machine code defines each value. Empty for constants.
std::vector<std::string> definitions(const SsaFunction& function) {
    std::vector<std::string> result(function.values.size());
    std::map<std::string,u32> seen;
    const auto name=[&](SsaId id,std::string place) {
        if(id>=result.size() || !result[id].empty())return;
        const auto& at=function.values[id].storage;
        place+=(at.isTemp() ? "-t" : "-"+hex(at.offset))+"-"+hex(at.size);
        const u32 repeated=seen[place]++;
        result[id]=repeated ? place+"-"+hex(repeated) : place;
    };
    for(SsaId id=0;id<function.values.size();++id)if(function.values[id].def==SsaDef::kEntry)name(id,"entry");
    for(const auto& phi:function.phis)if(phi.block<function.blocks.size())name(phi.dest,"join"+hex(phi.block));
    for(const auto& insn:function.insns) {name(insn.dest,"at"+hex(insn.address));for(auto id:insn.clobbers)name(id,"after"+hex(insn.address));}
    return result;
}
/// The guard of identities written by earlier versions.
u64 formerFingerprint(const SsaFunction& function) {
    u64 hash=1469598103934665603ULL;
    mix(&hash,1);mix(&hash,function.entry);mix(&hash,static_cast<u8>(function.arch));
    for(const auto& v:function.values) {
        mix(&hash,static_cast<u8>(v.def));mix(&hash,v.defIndex);mix(&hash,static_cast<u8>(v.storage.space));mix(&hash,v.storage.offset);mix(&hash,v.storage.size);
    }
    for(const auto& insn:function.insns) {
        mix(&hash,static_cast<u8>(insn.op));mix(&hash,insn.address);mix(&hash,insn.dest);mix(&hash,insn.block);mix(&hash,insn.dead);mix(&hash,insn.laneWidth);
        for(auto use:insn.use)mix(&hash,use);
        for(auto def:insn.clobbers)mix(&hash,def);
        if(insn.op==MintOp::kTailCall && !insn.callInputs.empty()) {
            mix(&hash,0x7461696cULL);mix(&hash,insn.callInputs.size());
            for(auto input:insn.callInputs)mix(&hash,input);
        }
        if(!insn.switchCases.empty()) {
            mix(&hash,0x737769746368ULL);mix(&hash,insn.switchCases.size());
            for(const auto& arm:insn.switchCases){mix(&hash,arm.value);mix(&hash,arm.target);}
        }
    }
    for(const auto& phi:function.phis) {mix(&hash,phi.dest);mix(&hash,phi.block);mix(&hash,phi.dead);for(auto arg:phi.args)mix(&hash,arg);}
    for(const auto& block:function.blocks) {mix(&hash,block.start);mix(&hash,block.end);for(auto next:block.successors)mix(&hash,next);}
    for(const auto& returned:function.abiReturnValues){mix(&hash,returned.instruction);mix(&hash,returned.storage.offset);mix(&hash,returned.storage.size);mix(&hash,returned.value);}
    return hash;
}
bool validIdentity(const std::string& text) {
    if(text.empty() || text.size()>160 || (text.compare(0,4,"ssa:") && text.compare(0,6,"stack:")))return false;
    for(unsigned char c:text)if(!(c>='0'&&c<='9') && !(c>='a'&&c<='z') && c!=':' && c!='-' && c!='_')return false;
    return true;
}
}
std::vector<std::string> valueNames(const SsaFunction& function) {
    std::vector<std::string> names(function.values.size());
    std::map<std::string,u32> seen;
    const auto offset=[&](Address at) { return at<function.entry ? "m"+hex(function.entry-at) : hex(at-function.entry); };
    const auto name=[&](SsaId id,std::string text) {
        if(id>=names.size() || !names[id].empty())return;
        const auto& at=function.values[id].storage;
        if(at.isRegister()) {
            text+='_';
            for(unsigned char c:registerName(function.arch,at.offset,at.size))text+=(c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z') ? static_cast<char>(c) : '_';
        }
        const u32 repeated=++seen[text];
        names[id]=repeated==1 ? text : text+"_"+std::to_string(repeated);
    };
    for(const auto& phi:function.phis)if(phi.block<function.blocks.size())name(phi.dest,"j"+offset(function.blocks[phi.block].start));
    for(const auto& insn:function.insns) {name(insn.dest,"v"+offset(insn.address));for(auto id:insn.clobbers)name(id,"v"+offset(insn.address));}
    for(SsaId id=0;id<names.size();++id)if(names[id].empty())names[id]="value"+std::to_string(id);
    return names;
}
void nameDebugSlots(const SsaFunction& function,const std::vector<DebugLocal>& debug,StackAnalysis* stack) {
    if(!stack || debug.empty() || stack->values.size()!=function.values.size())return;
    const bool x86=function.arch==Arch::kX86_64 || function.arch==Arch::kX86_32;
    // The frame register holds one value between the prologue and the epilogue. The stack
    // pointer does too, except on x86, where it also moves for calls.
    const bool calls=std::any_of(function.insns.begin(),function.insns.end(),[](const SsaInsn& insn) {
        return insn.op==MintOp::kCall || insn.op==MintOp::kCallInd || insn.op==MintOp::kTailCall;
    });
    std::map<u64,std::pair<bool,i64>> frames;
    const auto frame=[&](const Varnode& at,i64* offset) {
        if(!at.valid()){*offset=function.arch==Arch::kX86_64 ? 8 : function.arch==Arch::kX86_32 ? 4 : 0;return true;}
        const bool pointer=at.offset==(function.arch==Arch::kAArch64 ? arm64::kSp : x86 ? x86::kRsp : function.arch==Arch::kArm32 || function.arch==Arch::kThumb ? arm32::kSp : riscv::kSp);
        if(x86 && pointer && calls)return false;
        auto found=frames.find(at.offset);
        if(found==frames.end()) {
            std::set<i64> offsets;bool exact=true;
            for(SsaId id=0;id<function.values.size();++id) {
                const auto& value=function.values[id];
                if(value.def!=SsaDef::kInsn && value.def!=SsaDef::kPhi)continue;
                if(!value.storage.isRegister() || value.storage.offset!=at.offset || value.storage.size!=at.size)continue;
                // Copies are propagated, so the fact belongs to the value they copy.
                static const std::vector<bool> none;
                const auto& fact=stack->values[copySource(function,id,none)];
                if(fact.exact())offsets.insert(fact.offset);
                // The epilogue reloads the caller's frame register from the stack.
                else if(pointer || fact.mayBeStack)exact=false;
            }
            // A prologue may lower the stack pointer in steps, or not at all; a return raises it.
            if(pointer)offsets.insert(0);
            exact&=pointer ? !offsets.empty() : offsets.size()==1;
            found=frames.emplace(at.offset,std::make_pair(exact,exact ? *offsets.begin() : 0)).first;
        }
        *offset=found->second.second;return found->second.first;
    };
    struct Placed { i64 offset;const DebugLocal* local; };
    std::vector<Placed> placed;
    for(const auto& local:debug) {
        i64 base=0;
        if(!userIdentifier(local.name) || !local.width || local.width>1024*1024*1024 || !frame(local.frame,&base) ||
           local.offset>1024*1024*1024 || local.offset<-1024*1024*1024)continue;
        placed.push_back({base+local.offset,&local});
    }
    std::map<std::string,unsigned> uses;
    for(const auto& item:placed)++uses[item.local->name];
    for(auto& slot:stack->slots) {
        const DebugLocal* only=nullptr;unsigned owners=0;
        for(const auto& item:placed)if(item.offset<slot.offset+slot.width && slot.offset<item.offset+static_cast<i64>(item.local->width)) {
            ++owners;
            if(item.offset==slot.offset && item.local->width==slot.width)only=item.local;
        }
        if(only && owners==1 && uses[only->name]==1 && !slot.overlaps)slot.name=only->name;
    }
}
std::vector<LocalVariable> localVariables(const SsaFunction& function,const std::vector<DebugLocal>& debug) {
    std::vector<LocalVariable> result;
    if(function.values.size()>2000000 || function.insns.size()>2000000)return result;
    const std::string guard=hex(codeFingerprint(function)),former=hex(formerFingerprint(function));
    const auto places=definitions(function),names=valueNames(function);
    for(SsaId id=0;id<function.values.size();++id) {
        const auto& value=function.values[id];
        if(!value.uses || value.def==SsaDef::kConstant)continue;
        if(value.def==SsaDef::kInsn && (value.defIndex>=function.insns.size() || function.insns[value.defIndex].dead))continue;
        if(value.def==SsaDef::kPhi && (value.defIndex>=function.phis.size() || function.phis[value.defIndex].dead))continue;
        result.push_back({"ssa:"+guard+":"+places[id],"ssa:"+former+":"+hex(id),value.def==SsaDef::kEntry ? "in_"+registerName(function.arch,value.storage.offset,value.storage.size) : names[id],value.storage.size,id,false,0});
    }
    StackAnalysis stack;
    const bool analyzed=analyzeStackMemory(function,&stack).ok();
    if(analyzed)nameDebugSlots(function,debug,&stack);
    if(analyzed)for(const auto& slot:stack.slots) {
        if(slot.overlaps)continue;
        const u64 magnitude=slot.offset<0 ? static_cast<u64>(-(slot.offset+1))+1 : static_cast<u64>(slot.offset);
        const std::string place=(slot.offset<0 ? ":m" : ":p")+hex(magnitude)+":"+hex(slot.width);
        result.push_back({"stack:"+guard+place,"stack:"+former+place,slot.name,slot.width,kNoValue,true,slot.offset});
    }
    return result;
}
Status parseLocalVariableEdits(const std::string& text,std::vector<LocalVariableEdit>* out) {
    if(!out)return Status::error(ErrorCode::kInternalError,"null local edit output");
    if(text.size()>1024*1024)return Status::error(ErrorCode::kTooLarge,"local edits exceed 1 MiB");
    std::vector<LocalVariableEdit> parsed;std::set<std::string> identities,names;
    if(text.empty()){out->clear();return Status::success();}
    std::istringstream input(text);std::string line;
    if(!std::getline(input,line) || line!="MINTLOC1")return Status::error(ErrorCode::kBadFormat,"unsupported local edit format");
    while(std::getline(input,line)) {
        const auto first=line.find('\t'),second=first==std::string::npos ? first : line.find('\t',first+1);
        if(first==std::string::npos || second==std::string::npos || line.find('\t',second+1)!=std::string::npos || parsed.size()>=4096)
            return Status::error(ErrorCode::kBadFormat,"invalid local edit record");
        LocalVariableEdit edit{line.substr(0,first),line.substr(first+1,second-first-1),line.substr(second+1)};
        if(!validIdentity(edit.identity) || (!edit.name.empty()&&!userIdentifier(edit.name)) || edit.type.size()>256 || edit.type.find_first_of("\r\n;{}()")!=std::string::npos || edit.type.find('\0')!=std::string::npos ||
           (edit.name.empty()&&edit.type.empty()) || !identities.insert(edit.identity).second || (!edit.name.empty()&&!names.insert(edit.name).second))
            return Status::error(ErrorCode::kBadFormat,"invalid/duplicate local identity, name or type");
        parsed.push_back(std::move(edit));
    }
    *out=std::move(parsed);return Status::success();
}
std::string serializeLocalVariableEdits(const std::vector<LocalVariableEdit>& edits) {
    if(edits.empty())return {};
    auto ordered=edits;std::sort(ordered.begin(),ordered.end(),[](const auto& a,const auto& b){return a.identity<b.identity;});
    std::string result="MINTLOC1\n";
    for(const auto& edit:ordered)result+=edit.identity+'\t'+edit.name+'\t'+edit.type+'\n';
    return result;
}
std::string localTypeExpression(const std::string& type) {
    static const std::map<std::string,std::string> mappings={{"uint8_t","u8"},{"uint16_t","u16"},{"uint32_t","u32"},{"uint64_t","u64"},{"int8_t","i8"},{"int16_t","i16"},{"int32_t","i32"},{"int64_t","i64"},{"float","f32"},{"double","f64"}};
    std::string result=type;if(result.compare(0,6,"const ")==0)result.erase(0,6);result.erase(std::remove_if(result.begin(),result.end(),[](char c){return c==' '||c=='\t';}),result.end());
    size_t stars=result.find('*');std::string base=result.substr(0,stars);auto mapped=mappings.find(base);
    return (mapped==mappings.end()?base:mapped->second)+(stars==std::string::npos ? "" : result.substr(stars));
}
std::string localCType(const std::string& type) {
    static const std::map<std::string,std::string> mappings={{"u8","uint8_t"},{"u16","uint16_t"},{"u32","uint32_t"},{"u64","uint64_t"},{"i8","int8_t"},{"i16","int16_t"},{"i32","int32_t"},{"i64","int64_t"},{"f32","float"},{"f64","double"}};
    const auto expression=localTypeExpression(type);size_t stars=expression.find('*');const auto base=expression.substr(0,stars);auto mapped=mappings.find(base);
    return (type.compare(0,6,"const ")==0 ? "const " : "")+(mapped==mappings.end()?base:mapped->second)+(stars==std::string::npos ? "" : expression.substr(stars));
}
std::string localStorageCType(const std::string& type) {
    return localTypeExpression(type)=="bool" ? "uint8_t" : localCType(type);
}
Status validateLocalVariableEdit(const SsaFunction& function,const LocalVariable& variable,const DataTypeManager& types,const std::string& name,const std::string& type,bool inferredParameter) {
    const auto candidates=localVariables(function);
    if(std::none_of(candidates.begin(),candidates.end(),[&](const auto& local){return local.is(variable.identity);}))
        return Status::error(ErrorCode::kNotFound,"local identity is stale; rediscover current function variables");
    if(!name.empty()&&!userIdentifier(name))return Status::error(ErrorCode::kBadFormat,"local name must be a non-keyword C identifier");
    TypeRecovery recovered;auto status=recoverTypes(function,&recovered);if(!status.ok())return status;
    if(!variable.stack && !inferredParameter)for(const auto& parameter:recovered.parameters)if(parameter.value==variable.value)
        return Status::error(ErrorCode::kUnsupported,"parameter names/types are edited through the function prototype");
    if(type.empty())return Status::success();
    const auto expression=localTypeExpression(type);DataTypeLayout layout;status=types.resolve(expression,&layout);if(!status.ok())return status;
    if(layout.size!=variable.width)return Status::error(ErrorCode::kBadFormat,"local type width differs from machine storage; use a cast instead");
    if(layout.kind!=DataTypeKind::kPrimitive && layout.kind!=DataTypeKind::kPointer && layout.kind!=DataTypeKind::kEnum)
        return Status::error(ErrorCode::kUnsupported,"aggregate/array local reinterpretation requires composite storage");
    const bool floating=layout.isFloating;
    if(variable.stack && (floating || layout.kind==DataTypeKind::kPointer))
        return Status::error(ErrorCode::kUnsupported,"stack pointer/floating reinterpretation is not modeled; integer/enum stack types supported");
    if(!variable.stack && variable.value<recovered.values.size()) {
        if(floating && recovered.values[variable.value].kind!=RecoveredTypeKind::kFloat)
            return Status::error(ErrorCode::kUnsupported,"floating type on integer bits would change semantics");
    }
    return Status::success();
}
} // namespace mint
