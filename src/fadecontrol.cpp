#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <d3dcompiler.h>
#include <array>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <string>
using namespace reshade::api;
extern "C" __declspec(dllexport) const char* NAME="Odyssey Fade Control";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v1.2 independent experimental dither and proximity fade switches";
struct Target {uint64_t hash;size_t size;size_t dither,distance,alpha;uint32_t alpha_operand;};
static constexpr Target targets[]={
 {0xd590b1fe89a6867dull,12804,0x2310,0x24a8,0x2568,0x10003a},
 {0x232ea1789fb4b36bull,12860,0x2320,0x24b8,0x2578,0x10003a},
 {0xe316afb0b3f108cdull,12876,0x2120,0x22b8,0x2690,0x10002a}
};
static std::mutex mx;
struct Entry {device* owner=nullptr;std::array<pipeline,4> variant{};unsigned target=0;};
static std::unordered_map<uint64_t,Entry> entries;
static std::atomic<unsigned> mode{0},created{0},failed{0};
static std::atomic<bool> target_on[3]={true,true,true};
static std::atomic<unsigned long long> hits[3]{},replaced[3]{};
static thread_local bool internal=false;
struct Guard {bool old=internal;Guard(){internal=true;}~Guard(){internal=old;}};
static uint64_t fnv(const void* data,size_t n){uint64_t h=14695981039346656037ull;auto p=(const unsigned char*)data;for(size_t i=0;i<n;++i){h^=p[i];h*=1099511628211ull;}return h;}
static uint32_t read32(const unsigned char* p){uint32_t v;memcpy(&v,p,4);return v;}
static void put32(unsigned char* p,uint32_t v){memcpy(p,&v,4);}
// DXBC uses the MD5 compression function with a different final block layout.
// Independently implemented; layout cross-checked against GPUOpen DXBCChecksum
// and all three captured original shader digests before this source was added.
static void block(uint32_t st[4],const unsigned char* p){
    uint32_t m[16];memcpy(m,p,64);
    static const auto k=[](){std::array<uint32_t,64> a{};for(unsigned i=0;i<64;++i)a[i]=uint32_t(std::abs(std::sin(double(i+1)))*4294967296.0);return a;}();
    constexpr int shift[4][4]={{7,12,17,22},{5,9,14,20},{4,11,16,23},{6,10,15,21}};
    uint32_t a=st[0],b=st[1],c=st[2],d=st[3];
    for(unsigned i=0;i<64;++i){
        uint32_t f,g;
        if(i<16){f=(b&c)|(~b&d);g=i;}
        else if(i<32){f=(d&b)|(~d&c);g=(5*i+1)%16;}
        else if(i<48){f=b^c^d;g=(3*i+5)%16;}
        else{f=c^(b|~d);g=(7*i)%16;}
        uint32_t next=b+std::rotl(a+f+k[i]+m[g],shift[i/16][i%4]);
        a=d;d=c;c=b;b=next;
    }
    st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;
}
static void digest(const std::vector<unsigned char>& bytes,unsigned char out[16]){
    auto p=bytes.data()+20;size_t n=bytes.size()-20;
    uint32_t bits=uint32_t(n*8),st[]={0x67452301,0xefcdab89,0x98badcfe,0x10325476};
    while(n>=64){block(st,p);p+=64;n-=64;}
    unsigned char tail[64]{};
    if(n>=56){memcpy(tail,p,n);tail[n]=0x80;block(st,tail);memset(tail,0,64);put32(tail,bits);}
    else{put32(tail,bits);memcpy(tail+4,p,n);tail[4+n]=0x80;}
    put32(tail+60,(bits>>2)|1);block(st,tail);memcpy(out,st,16);
}
static bool validate_site(const std::vector<unsigned char>& b,size_t pos,uint32_t op){
    return pos+12<=b.size()&&read32(b.data()+pos)==0x0304000d&&read32(b.data()+pos+4)==op&&read32(b.data()+pos+8)==0;
}
static bool build_variant(const shader_desc& src,const Target& t,unsigned mask,std::vector<unsigned char>& b){
    auto p=static_cast<const unsigned char*>(src.code);b.assign(p,p+src.code_size);
    if(b.size()!=t.size||memcmp(b.data(),"DXBC",4)||read32(b.data()+24)!=b.size())return false;
    if(!validate_site(b,t.dither,0x10000a)||!validate_site(b,t.distance,0x10000a)||!validate_site(b,t.alpha,t.alpha_operand))return false;
    unsigned char check[16];digest(b,check);
    if(memcmp(check,b.data()+4,16))return false;
    // Three one-DWORD NOPs replace each three-DWORD discard; same offsets and
    // container lengths, no changes to subsequent instructions or signatures.
    auto nop=[&](size_t pos){for(unsigned i=0;i<3;++i)put32(b.data()+pos+i*4,0x0100003a);};
    if(mask&1)nop(t.dither);if(mask&2)nop(t.distance);
    digest(b,check);memcpy(b.data()+4,check,16);
    // Verify the modified stream is accepted by the Windows disassembler,
    // and exactly the expected number of discard instructions remain.
    ID3DBlob* blob=nullptr;
    if(FAILED(D3DDisassemble(b.data(),b.size(),0,nullptr,&blob))||!blob){if(blob)blob->Release();return false;}
    std::string a(static_cast<const char*>(blob->GetBufferPointer()),blob->GetBufferSize());blob->Release();
    unsigned discards=0;for(size_t i=0;(i=a.find("discard_",i))!=std::string::npos;i+=8)++discards;
    return discards==3-std::popcount(mask)&&validate_site(b,t.alpha,t.alpha_operand);
}
static void init_pipeline(device* dev,pipeline_layout layout,uint32_t n,const pipeline_subobject* subs,pipeline original){
    if(internal||dev->get_api()!=device_api::d3d11||n!=1||!subs||subs[0].type!=pipeline_subobject_type::pixel_shader||subs[0].count!=1||!subs[0].data)return;
    const auto& src=*static_cast<const shader_desc*>(subs[0].data);
    if(!src.code)return;
    bool candidate=false;for(auto& t:targets)if(src.code_size==t.size)candidate=true;if(!candidate)return;
    auto h=fnv(src.code,src.code_size);unsigned index=0;while(index<3&&targets[index].hash!=h)++index;if(index==3)return;
    Entry entry{};entry.owner=dev;entry.target=index;Guard guard;
    for(unsigned m=1;m<4;++m){
        std::vector<unsigned char> bytes;
        if(!build_variant(src,targets[index],m,bytes)){++failed;continue;}
        shader_desc desc=src;desc.code=bytes.data();desc.code_size=bytes.size();
        pipeline_subobject sub=subs[0];sub.data=&desc;
        if(dev->create_pipeline(layout,1,&sub,&entry.variant[m]))++created;
        else{entry.variant[m]={};++failed;}
    }
    std::lock_guard lock(mx);entries.emplace(original.handle,entry);
    char msg[160];sprintf_s(msg,"[OdysseyFadeControl] target %016llX variants: %d %d %d",(unsigned long long)h,int(entry.variant[1].handle!=0),int(entry.variant[2].handle!=0),int(entry.variant[3].handle!=0));
    reshade::log::message(reshade::log::level::info,msg);
}
static void destroy_pipeline(device* dev,pipeline original){
    if(internal)return;
    Entry e{};{std::lock_guard lock(mx);auto it=entries.find(original.handle);if(it==entries.end())return;e=it->second;entries.erase(it);}
    Guard g;for(unsigned m=1;m<4;++m)if(e.variant[m].handle)dev->destroy_pipeline(e.variant[m]);
}
static void bind_pipeline(command_list* cmd,pipeline_stage stages,pipeline original){
    if(internal||stages!=pipeline_stage::pixel_shader||cmd->get_device()->get_api()!=device_api::d3d11)return;
    const unsigned m=mode.load(std::memory_order_relaxed);
    std::lock_guard lock(mx);auto it=entries.find(original.handle);if(it==entries.end())return;
    auto& e=it->second;++hits[e.target];
    if(!m||!target_on[e.target].load()||!e.variant[m].handle)return;
    Guard g;cmd->bind_pipeline(pipeline_stage::pixel_shader,e.variant[m]);++replaced[e.target];
}
static void overlay(effect_runtime*){
    unsigned m=mode.load();bool a=(m&1)!=0,b=(m&2)!=0;
    ImGui::TextUnformatted("Odyssey Fade Control v1.2 - experimental");
    ImGui::Checkbox("Disable dither fade",&a);
    ImGui::Checkbox("Disable distance fade",&b);
    mode.store(unsigned(a)|(unsigned(b)<<1));
    ImGui::TextDisabled("Both OFF = native on subsequent shader binds.");
    ImGui::Text("Variants created: %u | failures: %u",created.load(),failed.load());
    for(unsigned i=0;i<3;++i){
        ImGui::PushID(int(i));bool on=target_on[i].load();
        char label[40];sprintf_s(label,"%016llX",(unsigned long long)targets[i].hash);
        if(ImGui::Checkbox(label,&on))target_on[i].store(on);
        ImGui::Text("Binds %llu | replacements %llu",hits[i].load(),replaced[i].load());ImGui::PopID();
    }
    ImGui::TextDisabled("Material alpha discard retained. Other effects of dither changes are unverified.");
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        reshade::register_event<reshade::addon_event::init_pipeline>(init_pipeline);
        reshade::register_event<reshade::addon_event::destroy_pipeline>(destroy_pipeline);
        reshade::register_event<reshade::addon_event::bind_pipeline>(bind_pipeline);
        reshade::register_overlay("Odyssey Fade Control",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){mode=0;reshade::unregister_addon(self);}
    return TRUE;
}
