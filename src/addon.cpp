#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <safetyhook.hpp>
#include <atomic>
#include <mutex>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cmath>
#include <cstdint>
#include <algorithm>
#include <vector>
#include <array>
#include <limits>

extern "C" __declspec(dllexport) const char* NAME="Odyssey Camera Control";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v0.7 upstream camera research and relative camera adjustments";
static FILE* log_file=nullptr;
static std::mutex log_mutex, sample_mutex;
static safetyhook::MidHook* hook=nullptr;
static std::atomic<bool> capture{false};
static std::atomic<unsigned long long> hits{0},invalid{0};
static uintptr_t candidate=0;
static bool scanned=false;
static char status[160]="Not scanned";
static const unsigned char signature[]={0x66,0x0f,0x7f,0x86,0x90,0,0,0,0x66,0x0f,0x7f,0x0f,0x89,0x86,0xb0,0,0,0};
struct Sample{uintptr_t camera;float xyz[4],q[4],fov;DWORD tid;};
static Sample latest{};
struct Controls {bool enabled=false;float horizontal=0,vertical=0,distance=0,fov=100;bool reverse=false;};
static Controls controls;
static uintptr_t selected=0;
static std::atomic<unsigned long long> applied{0},other_camera{0};
static float effective_xyz[3]{},effective_fov=0;
static constexpr float pi=3.14159265358979323846f;

static unsigned long long last_logged=0;
static const unsigned char pos_sig[]={0x0f,0x29,0x02,0x0f,0x28,0x71,0x20,0x41,0x0f,0x28,0x10,0x41,0x0f,0x28,0x38,0x0f,0x28,0xe2};
static const unsigned char rot_sig[]={0x41,0x0f,0x29,0x38,0xf3,0x0f,0x10,0x41,0x30,0xf3,0x41,0x0f,0x58,0x01,0x0f,0x28,0x3c,0x24,0xf3,0x41,0x0f,0x11,0x01};
static uintptr_t upstream_addr[2]{},game_base=0;
static size_t game_size=0;
static safetyhook::MidHook* upstream_hook[2]{};
static std::atomic<bool> trace_on{false};
static std::atomic<unsigned long long> upstream_count[2]{},trace_dropped{0};
static std::mutex trace_mutex;
static constexpr size_t ring_size=8192;
struct Trace {
    unsigned long long tick;
    unsigned kind;
    DWORD tid;
    uintptr_t regs[7]; // rcx,rdx,r8,r9,rsi,rdi,rsp
    float xmm[4][4]; // xmm0,1,6,7
    uintptr_t stack[12]; // candidate executable return addresses, not verified stack frames
};
static std::array<Trace,ring_size> trace_ring{};
static size_t trace_used=0;
static char phase[64]="idle";
static unsigned phase_id=0;
static ULONGLONG trace_start=0;
static void record(unsigned kind,safetyhook::Context& ctx){
    if(!trace_on.load(std::memory_order_relaxed))return;
    if(kind<2)upstream_count[kind].fetch_add(1,std::memory_order_relaxed);
    // Bounded capture, no heap allocation or file I/O on the game workers.
    if(!trace_mutex.try_lock()){trace_dropped.fetch_add(1,std::memory_order_relaxed);return;}
    std::lock_guard lock(trace_mutex,std::adopt_lock);
    if(!trace_on.load(std::memory_order_relaxed))return;
    if(trace_used>=ring_size){trace_dropped.fetch_add(1,std::memory_order_relaxed);return;}
    auto& t=trace_ring[trace_used++];t={};
    LARGE_INTEGER qpc{};QueryPerformanceCounter(&qpc);t.tick=qpc.QuadPart;
    t.kind=kind;t.tid=GetCurrentThreadId();
    t.regs[0]=ctx.rcx;t.regs[1]=ctx.rdx;t.regs[2]=ctx.r8;t.regs[3]=ctx.r9;t.regs[4]=ctx.rsi;t.regs[5]=ctx.rdi;t.regs[6]=ctx.rsp;
    memcpy(t.xmm[0],ctx.xmm0.f32,16);memcpy(t.xmm[1],ctx.xmm1.f32,16);memcpy(t.xmm[2],ctx.xmm6.f32,16);memcpy(t.xmm[3],ctx.xmm7.f32,16);
    // Inspect a bounded portion of the current stack using ReadProcessMemory.
    // Values inside the image are hypotheses, not proof of call ancestry.
    uintptr_t words[64]{};SIZE_T got=0;
    if(ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(ctx.rsp),words,sizeof(words),&got)){
        size_t n=0;
        for(size_t i=0;i<got/sizeof(uintptr_t)&&n<12;++i)
            if(words[i]>=game_base&&words[i]-game_base<game_size)t.stack[n++]=words[i]-game_base;
    }
}
static void pos_observe(safetyhook::Context& ctx){record(0,ctx);}
static void rot_observe(safetyhook::Context& ctx){record(1,ctx);}

static void log(const char* fmt,...){
    std::lock_guard lock(log_mutex);if(!log_file)return;
    va_list args;va_start(args,fmt);vfprintf(log_file,fmt,args);va_end(args);fputc('\n',log_file);fflush(log_file);
}
static void open_log(HMODULE self){
    wchar_t path[MAX_PATH]{};DWORD n=GetModuleFileNameW(self,path,MAX_PATH);
    if(!n||n>=MAX_PATH)return;
    auto dot=wcsrchr(path,L'.');if(dot)*dot=0;
    if(wcslen(path)+5>=MAX_PATH)return;
    wcscat_s(path,L".log");_wfopen_s(&log_file,path,L"w");
}
static void scan(){
    scanned=true;candidate=0;
    const auto base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if(!base||dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0){strcpy_s(status,"Invalid executable");return;}
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC){strcpy_s(status,"Invalid PE64");return;}
    const size_t image=nt->OptionalHeader.SizeOfImage;
    game_base=base;game_size=image;
    std::vector<uintptr_t> upstream_matches[2];
    log("PE timestamp=%08lX image=%zu",nt->FileHeader.TimeDateStamp,image);
    auto sec=IMAGE_FIRST_SECTION(nt);std::vector<uintptr_t> matches;unsigned skipped=0;
    // Query each readable committed executable region; read only bounded ranges.
    for(unsigned i=0;i<nt->FileHeader.NumberOfSections;++i){
        if(!(sec[i].Characteristics&IMAGE_SCN_MEM_EXECUTE)||sec[i].VirtualAddress>=image)continue;
        uintptr_t p=base+sec[i].VirtualAddress,end=p+std::min<size_t>(sec[i].Misc.VirtualSize,image-sec[i].VirtualAddress);
        while(p<end){
            MEMORY_BASIC_INFORMATION mbi{};if(!VirtualQuery(reinterpret_cast<void*>(p),&mbi,sizeof(mbi))){++skipped;break;}
            uintptr_t next=std::min(end,reinterpret_cast<uintptr_t>(mbi.BaseAddress)+mbi.RegionSize);
            if(next<=p){++skipped;break;}
            DWORD prot=mbi.Protect&0xff;
            bool readable=mbi.State==MEM_COMMIT&&!(mbi.Protect&PAGE_GUARD)&&(prot==PAGE_EXECUTE_READ||prot==PAGE_EXECUTE_READWRITE||prot==PAGE_EXECUTE_WRITECOPY||prot==PAGE_READONLY||prot==PAGE_READWRITE||prot==PAGE_WRITECOPY);
            if(readable){
                constexpr size_t chunk=65536;
                std::vector<unsigned char> bytes(chunk+sizeof(rot_sig));
                for(uintptr_t q=p;q<next;){
                    size_t count=std::min<size_t>(chunk,next-q),take=std::min<size_t>(count+sizeof(rot_sig)-1,next-q);
                    SIZE_T got=0;
                    if(ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(q),bytes.data(),take,&got)&&got==take){
                        for(size_t j=0;j<count;++j){
                            if(j+sizeof(signature)<=take&&bytes[j]==signature[0]&&!memcmp(bytes.data()+j,signature,sizeof(signature)))matches.push_back(q+j);
                            if(j+sizeof(pos_sig)<=take&&bytes[j]==pos_sig[0]&&!memcmp(bytes.data()+j,pos_sig,sizeof(pos_sig)))upstream_matches[0].push_back(q+j);
                            if(j+sizeof(rot_sig)<=take&&bytes[j]==rot_sig[0]&&!memcmp(bytes.data()+j,rot_sig,sizeof(rot_sig)))upstream_matches[1].push_back(q+j);
                        }
                    }else ++skipped;
                    q+=count;
                }
            }else ++skipped;
            p=next;
        }
    }
    log("Publication matches=%zu unreadable ranges=%u",matches.size(),skipped);
    for(auto m:matches)log("Candidate RVA=%llX",static_cast<unsigned long long>(m-base));
    if(matches.size()!=1||skipped){strcpy_s(status,"Signature not uniquely verified; hook unavailable");return;}
    candidate=matches.front();strcpy_s(status,"Unique signature; ready for manual capture");
    for(unsigned k=0;k<2;++k){
        log("Upstream %u matches=%zu",k,upstream_matches[k].size());
        if(upstream_matches[k].size()==1){upstream_addr[k]=upstream_matches[k][0];log("Upstream %u RVA=%llX",k,static_cast<unsigned long long>(upstream_addr[k]-base));}
    }
}
// Preserve native computation and original writes; adjust only incoming register
// values at publication. No cached camera pointer is dereferenced. A single
// mutex protects settings and telemetry across game worker threads.
static std::atomic<bool> early_active{false};
static void early_record(unsigned kind,safetyhook::Context& ctx);
static void observe(safetyhook::Context& ctx){
    if(!capture.load(std::memory_order_relaxed))return;
    hits.fetch_add(1,std::memory_order_relaxed);
    record(2,ctx);
    early_record(3,ctx);
    Sample s{};s.camera=ctx.rsi;s.tid=GetCurrentThreadId();
    memcpy(s.xyz,ctx.xmm0.f32,16);memcpy(s.q,ctx.xmm1.f32,16);
    uint32_t raw=static_cast<uint32_t>(ctx.rax);memcpy(&s.fov,&raw,4);
    float norm=0;bool valid=s.camera&&ctx.rdi==s.camera+0xa0&&std::isfinite(s.fov)&&s.fov>0&&s.fov<180;
    for(int i=0;i<4;++i){valid=valid&&std::isfinite(s.xyz[i])&&std::isfinite(s.q[i]);norm+=s.q[i]*s.q[i];}
    if(!valid||norm<.5f||norm>1.5f){invalid.fetch_add(1,std::memory_order_relaxed);return;}
    std::lock_guard lock(sample_mutex);
    latest=s;
    for(int i=0;i<3;++i)effective_xyz[i]=s.xyz[i];
    effective_fov=s.fov;
    if(trace_on.load(std::memory_order_relaxed)||early_active.load(std::memory_order_relaxed)||!controls.enabled)return;
    if(s.camera!=selected){other_camera.fetch_add(1,std::memory_order_relaxed);return;}
    // Odyssey is Z-up. Assume local +X right, +Y forward (verify in game).
    // Rotate local right/forward by the normalized native xyzw quaternion.
    float inv=1.0f/std::sqrt(norm);
    float x=s.q[0]*inv,y=s.q[1]*inv,z=s.q[2]*inv,w=s.q[3]*inv;
    float right[3]={1-2*(y*y+z*z),2*(x*y+z*w),2*(x*z-y*w)};
    float forward[3]={2*(x*y-z*w),1-2*(x*x+z*z),2*(y*z+x*w)};
    float sign=controls.reverse?-1.0f:1.0f;
    float output[3];
    for(int i=0;i<3;++i){
        output[i]=s.xyz[i]+sign*(right[i]*controls.horizontal-forward[i]*controls.distance)+(i==2?controls.vertical:0.0f);
        if(!std::isfinite(output[i]))return;
    }
    float fov=std::clamp(s.fov*controls.fov*.01f,15.0f*pi/180.0f,120.0f*pi/180.0f);
    if(!std::isfinite(fov))return;
    // Leave quaternion, fourth position component and upper RAX bits intact.
    for(int i=0;i<3;++i){ctx.xmm0.f32[i]=output[i];effective_xyz[i]=output[i];}
    if(controls.fov!=100.0f){uint32_t bits;memcpy(&bits,&fov,4);ctx.rax=(ctx.rax&~uintptr_t(0xffffffffu))|bits;effective_fov=fov;}
    applied.fetch_add(1,std::memory_order_relaxed);
}
static void finish_trace(){
    trace_on=false;
    std::lock_guard lock(trace_mutex);
    log("TRACE END phase=%u label=%s samples=%zu dropped=%llu pos_hits=%llu rot_hits=%llu",phase_id,phase,trace_used,trace_dropped.load(),upstream_count[0].load(),upstream_count[1].load());
    for(size_t i=0;i<trace_used;++i){
        const auto& t=trace_ring[i];
        char buf[1500]{};int n=sprintf_s(buf,"TRACE phase=%u qpc=%llu kind=%u tid=%lu rcx=%llX rdx=%llX r8=%llX r9=%llX rsi=%llX rdi=%llX rsp=%llX",phase_id,t.tick,t.kind,t.tid,(unsigned long long)t.regs[0],(unsigned long long)t.regs[1],(unsigned long long)t.regs[2],(unsigned long long)t.regs[3],(unsigned long long)t.regs[4],(unsigned long long)t.regs[5],(unsigned long long)t.regs[6]);
        for(unsigned j=0;j<4&&n>0&&n<int(sizeof(buf));++j)n+=sprintf_s(buf+n,sizeof(buf)-n," xmm%u=%.6g,%.6g,%.6g,%.6g",j<2?j:j+4,t.xmm[j][0],t.xmm[j][1],t.xmm[j][2],t.xmm[j][3]);
        for(auto v:t.stack)if(v&&n>0&&n<int(sizeof(buf)))n+=sprintf_s(buf+n,sizeof(buf)-n," stackRVA=%llX",(unsigned long long)v);
        log("%s",buf);
    }
    trace_used=0;
}
static void start_trace(){
    {std::lock_guard lock(sample_mutex);controls.enabled=false;}
    std::lock_guard lock(trace_mutex);
    trace_used=0;trace_dropped=0;upstream_count[0]=0;upstream_count[1]=0;
    ++phase_id;trace_start=GetTickCount64();LARGE_INTEGER freq{};QueryPerformanceFrequency(&freq);
    log("TRACE BEGIN phase=%u label=%s qpc_frequency=%lld",phase_id,phase,freq.QuadPart);
    trace_on=true;
}
static void upstream_panel(){
    ImGui::Separator();ImGui::TextUnformatted("Upstream camera research (observation only)");
    if(!hook)return;
    for(unsigned k=0;k<2;++k){
        ImGui::PushID(int(k));
        ImGui::Text("%s: %s",k==0?"Position candidate":"Rotation/FOV candidate",upstream_hook[k]?"installed":upstream_addr[k]?"ready":"not verified");
        if(upstream_addr[k]&&!upstream_hook[k]&&!trace_on.load()&&ImGui::Button("Install diagnostic")){
            {std::lock_guard lock(sample_mutex);controls.enabled=false;}
            log("Installing upstream candidate %u",k);
            auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(upstream_addr[k]),k==0?pos_observe:rot_observe);
            if(result){upstream_hook[k]=new safetyhook::MidHook(std::move(*result));log("Upstream %u installed",k);}
            else log("Upstream %u creation failed: %u",k,unsigned(result.error().type));
        }
        ImGui::PopID();
    }
    if(!trace_on.load()){
        ImGui::InputText("Test label",phase,sizeof(phase));
        if((upstream_hook[0]||upstream_hook[1])&&ImGui::Button("Start 8 second trace"))start_trace();
    }else{
        ImGui::Text("Tracing: %s (native position only)",phase);
        if(ImGui::Button("Stop and save trace"))finish_trace();
    }
    ImGui::Text("Position hits %llu | rotation hits %llu | dropped %llu",upstream_count[0].load(),upstream_count[1].load(),trace_dropped.load());
}

// Code extraction is strictly read-only; use PE unwind metadata to locate
// function ranges instead of assuming sampled stack words are return addresses.
static bool dump_code(){
    const auto base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    if(!base||!candidate||hook||upstream_hook[0]||upstream_hook[1])return false;
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(base+reinterpret_cast<const IMAGE_DOS_HEADER*>(base)->e_lfanew);
    if(nt->FileHeader.TimeDateStamp!=0x6198213B||nt->OptionalHeader.SizeOfImage!=0x11BDF000||candidate-base!=0xF675CE5){
        log("Code dump refused: unexpected executable build");return false;
    }
    // Limit collection to camera-related executable functions in this exact build.
    constexpr DWORD leads[]={0xF675CE5,0xF6762CA,0xF66E891,0xF66F6E6,0xF8C5C8F,0xF43022E,0xF4302DF};
    wchar_t path[MAX_PATH]{};
    DWORD n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if(!n||n>=MAX_PATH)return false;
    auto slash=wcsrchr(path,L'\\');if(!slash)return false;
    *++slash=0;
    if(wcslen(path)+32>=MAX_PATH)return false;
    wcscat_s(path,L"OdysseyCameraCode.txt");
    FILE* out=nullptr;if(_wfopen_s(&out,path,L"w")||!out)return false;
    fprintf(out,"Odyssey camera code diagnostic v0.7\nPE timestamp=%08lX image=%08lX\nAll addresses are image-relative. Stack candidates are unverified.\n",nt->FileHeader.TimeDateStamp,nt->OptionalHeader.SizeOfImage);
    auto secs=IMAGE_FIRST_SECTION(nt);
    std::vector<std::pair<DWORD,DWORD>> ranges;
    unsigned count=0;
    for(DWORD lead:leads){
        DWORD64 imageBase=0;
        PRUNTIME_FUNCTION rf=RtlLookupFunctionEntry(base+lead,&imageBase,nullptr);
        DWORD lo=lead>512?lead-512:0,hi=lead+512;
        if(rf&&imageBase==base&&rf->BeginAddress<=lead&&rf->EndAddress>lead&&rf->EndAddress<=game_size){
            fprintf(out,"LEAD %08lX unwind begin=%08lX end=%08lX unwind=%08lX\n",lead,rf->BeginAddress,rf->EndAddress,rf->UnwindData);
            if(rf->EndAddress-rf->BeginAddress<=65536){lo=rf->BeginAddress;hi=rf->EndAddress;}
            else {lo=std::max(rf->BeginAddress,lead-4096);hi=std::min(rf->EndAddress,lead+4096);fprintf(out,"Large function: bounded local window only\n");}
        }else fprintf(out,"LEAD %08lX no matching unwind entry; raw window, not a function boundary\n",lead);
        bool executable=false;
        for(unsigned i=0;i<nt->FileHeader.NumberOfSections;++i){
            auto& s=secs[i];if(!(s.Characteristics&IMAGE_SCN_MEM_EXECUTE))continue;
            uint64_t end=uint64_t(s.VirtualAddress)+s.Misc.VirtualSize;
            if(lead>=s.VirtualAddress&&lead<end){
                lo=std::max(lo,s.VirtualAddress);hi=DWORD(std::min<uint64_t>(hi,std::min<uint64_t>(end,game_size)));
                executable=lo<hi;break;
            }
        }
        if(!executable){fprintf(out,"SKIPPED non-executable or invalid region\n");continue;}
        if(std::find(ranges.begin(),ranges.end(),std::make_pair(lo,hi))!=ranges.end()){fprintf(out,"Already dumped %08lX-%08lX\n",lo,hi);continue;}
        ranges.emplace_back(lo,hi);
        std::vector<unsigned char> bytes(hi-lo);SIZE_T got=0;
        if(!ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(base+lo),bytes.data(),bytes.size(),&got)||got!=bytes.size()){
            fprintf(out,"READ FAILED %08lX-%08lX error=%lu\n",lo,hi,GetLastError());continue;
        }
        fprintf(out,"BEGIN CODE %08lX %08lX size=%zu\n",lo,hi,bytes.size());
        for(size_t off=0;off<bytes.size();off+=16){
            fprintf(out,"%08lX:",lo+DWORD(off));
            for(size_t j=off;j<std::min(off+16,bytes.size());++j)fprintf(out," %02X",unsigned(bytes[j]));
            fputc('\n',out);
        }
        fprintf(out,"END CODE\n");++count;
    }
    fprintf(out,"DONE regions=%u\n",count);
    bool ok=ferror(out)==0;
    if(fclose(out)!=0)ok=false;
    log("Code dump completed: regions=%u success=%d",count,int(ok));
    return ok&&count>0;
}


static safetyhook::MidHook* early_hooks[3]{};
static std::mutex early_mutex;
struct EarlySample {
    unsigned kind;
    unsigned long long qpc;
    DWORD tid;
    uintptr_t object,target,vtable;
    float p[4],q[4],next[4];
    bool p_ok,q_ok;
};
static std::array<EarlySample,4096> early_samples{};
static size_t early_used=0;
static std::atomic<unsigned long long> early_drops{0};
static ULONGLONG early_start=0;
static char early_label[64]="open";
static unsigned early_phase=0;
static bool read_local(uintptr_t addr,void* out,size_t size){
    SIZE_T got=0;
    return addr&&ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(addr),out,size,&got)&&got==size;
}
static void early_record(unsigned kind,safetyhook::Context& ctx){
    if(!early_active.load(std::memory_order_relaxed))return;
    if(!early_mutex.try_lock()){early_drops++;return;}
    std::lock_guard lock(early_mutex,std::adopt_lock);
    if(!early_active.load(std::memory_order_relaxed))return;
    if(early_used>=early_samples.size()){early_drops++;return;}
    auto& s=early_samples[early_used++];s={};s.kind=kind;s.tid=GetCurrentThreadId();
    LARGE_INTEGER t{};QueryPerformanceCounter(&t);s.qpc=t.QuadPart;
    // 0: position just before store to [rbx+20]; 1: virtual call on RBX;
    // 2: virtual call immediately preceding publication, using actual RCX.
    // 3: published position/rotation registers.
    s.object=kind<2?ctx.rbx:kind==2?ctx.rcx:ctx.rsi;
    if(kind==3){
        memcpy(s.p,ctx.xmm0.f32,16);memcpy(s.q,ctx.xmm1.f32,16);
        s.p_ok=s.q_ok=true;return;
    }
    if(kind<2){
        s.p_ok=read_local(s.object+0x20,s.p,16);
        s.q_ok=read_local(s.object+0x30,s.q,16);
        if(kind==0)memcpy(s.next,ctx.xmm3.f32,16);
    }else{
        // RSI is the camera owner in the subsequent native loads.
        s.p_ok=read_local(ctx.rsi+0x60,s.p,16);
        s.q_ok=read_local(ctx.rsi+0x70,s.q,16);
        s.next[0]=0;
    }
    if(kind==1||kind==2){
        s.vtable=ctx.rax;
        read_local(ctx.rax+(kind==1?0x140:0x2c0),&s.target,sizeof(s.target));
    }
}
static void early_pos(safetyhook::Context& c){early_record(0,c);}
static void early_call(safetyhook::Context& c){early_record(1,c);}
static void camera_call(safetyhook::Context& c){early_record(2,c);}
static void finish_early(){
    early_active=false;
    std::lock_guard lock(early_mutex);
    log("EARLY END phase=%u label=%s samples=%zu dropped=%llu",early_phase,early_label,early_used,early_drops.load());
    for(size_t i=0;i<early_used;++i){
        auto& s=early_samples[i];
        const auto target=s.target>=game_base&&s.target-game_base<game_size?s.target-game_base:0;
        log("EARLY phase=%u qpc=%llu kind=%u tid=%lu object=%p vtable=%p target=%p targetRVA=%llX p_ok=%d q_ok=%d p=%.7g,%.7g,%.7g,%.7g q=%.7g,%.7g,%.7g,%.7g next=%.7g,%.7g,%.7g,%.7g",early_phase,s.qpc,s.kind,s.tid,(void*)s.object,(void*)s.vtable,(void*)s.target,(unsigned long long)target,int(s.p_ok),int(s.q_ok),s.p[0],s.p[1],s.p[2],s.p[3],s.q[0],s.q[1],s.q[2],s.q[3],s.next[0],s.next[1],s.next[2],s.next[3]);
    }
    early_used=0;
}
static void start_early(){
    {std::lock_guard lock(sample_mutex);controls.enabled=false;}
    std::lock_guard lock(early_mutex);
    early_used=0;early_drops=0;++early_phase;early_start=GetTickCount64();
    LARGE_INTEGER freq{};QueryPerformanceFrequency(&freq);
    log("EARLY BEGIN phase=%u label=%s qpc_frequency=%lld",early_phase,early_label,freq.QuadPart);
    early_active=true;
}
static void early_panel(){
    if(!hook)return;
    ImGui::Separator();ImGui::TextUnformatted("Earlier camera calculation (v0.7 diagnostic)");
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(game_base+reinterpret_cast<const IMAGE_DOS_HEADER*>(game_base)->e_lfanew);
    if(nt->FileHeader.TimeDateStamp!=0x6198213B||game_size!=0x11BDF000||candidate-game_base!=0xF675CE5){ImGui::TextDisabled("Unsupported executable build");return;}
    constexpr uintptr_t rv[3]={0xF66E821,0xF66E83C,0xF675CC6};
    constexpr unsigned char expected[3][8]={{0x0f,0x29,0x5b,0x20,0x0f,0x28,0x05,0xa4},{0xff,0x90,0x40,0x01,0x00,0x00,0x85,0xf6},{0xff,0x90,0xc0,0x02,0x00,0x00,0x0f,0x28}};
    const char* names[]={"Earlier position store","Virtual call +0x140","Camera virtual call +0x2C0"};
    safetyhook::MidHookFn callbacks[]={early_pos,early_call,camera_call};
    for(unsigned i=0;i<3;++i){
        ImGui::PushID(int(i)+100);
        ImGui::Text("%s: %s",names[i],early_hooks[i]?"installed":"not installed");
        if(!early_hooks[i]&&!early_active.load()&&!trace_on.load()&&ImGui::Button("Install diagnostic")){
            unsigned char actual[8]{};
            if(!read_local(game_base+rv[i],actual,8)||memcmp(actual,expected[i],8)){
                log("EARLY site %u refused: bytes mismatch",i);
            }else{
                {std::lock_guard lock(sample_mutex);controls.enabled=false;}
                log("EARLY installing site %u RVA=%llX",i,(unsigned long long)rv[i]);
                auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(game_base+rv[i]),callbacks[i]);
                if(result){early_hooks[i]=new safetyhook::MidHook(std::move(*result));log("EARLY site %u installed",i);}
                else log("EARLY site %u failed: %u",i,unsigned(result.error().type));
            }
        }
        ImGui::PopID();
    }
    if(!early_active.load()){
        ImGui::InputText("Scenario",early_label,sizeof(early_label));
        if(!trace_on.load()&&(early_hooks[0]||early_hooks[1]||early_hooks[2])&&ImGui::Button("Capture 8 seconds"))start_early();
    }else{
        ImGui::Text("Capturing %s; camera overrides disabled",early_label);
        if(ImGui::Button("Stop early capture"))finish_early();
    }
}
static void overlay(reshade::api::effect_runtime*){
    ImGui::TextUnformatted("Odyssey Camera Control v0.7 - experimental live controls");
    ImGui::TextWrapped("%s",status);
    if(!scanned&&ImGui::Button("Scan camera signature"))scan();
    static bool dumped=false;
    if(candidate&&!hook&&!upstream_hook[0]&&!upstream_hook[1]&&ImGui::Button("Dump camera code (read-only)")){dumped=dump_code();}
    if(dumped)ImGui::TextWrapped("Saved OdysseyCameraCode.txt in game directory.");
    if(hook&&!dumped)ImGui::TextDisabled("Code dump requires a fresh launch before installing hooks.");
    if(candidate&&!hook&&ImGui::Button("Install camera hook")){
        log("Installing observation hook; original camera writes retained");
        auto result=safetyhook::MidHook::create(reinterpret_cast<void*>(candidate),observe);
        if(result){hook=new safetyhook::MidHook(std::move(*result));capture=true;strcpy_s(status,"Camera hook active; adjustments disabled");log("Hook installed");}
        else{log("Hook creation failed: %u",unsigned(result.error().type));strcpy_s(status,"Hook creation failed");}
    }
    if(hook){
        std::lock_guard lock(sample_mutex);
        if(!selected&&latest.camera)selected=latest.camera;
        ImGui::Text("Selected camera: %p",reinterpret_cast<void*>(selected));
        if(ImGui::Button("Select current camera")){selected=latest.camera;controls.enabled=false;}
        if(selected&&!trace_on.load()&&!early_active.load())ImGui::Checkbox("Enable camera adjustments",&controls.enabled);
        ImGui::SliderFloat("Horizontal offset",&controls.horizontal,-2.0f,2.0f,"%.2f");
        ImGui::SliderFloat("Vertical offset",&controls.vertical,-1.5f,1.5f,"%.2f");
        ImGui::SliderFloat("Distance offset",&controls.distance,-3.0f,3.0f,"%.2f");
        ImGui::SliderFloat("FOV multiplier",&controls.fov,60.0f,160.0f,"%.0f%%");
        ImGui::Checkbox("Reverse horizontal / distance axes",&controls.reverse);
        if(ImGui::Button("Restore defaults"))controls=Controls{};
        ImGui::TextDisabled("Offsets are world units; positive distance moves backward (assumed axis).");
        ImGui::Text("Adjusted %llu | other camera %llu",applied.load(),other_camera.load());
        ImGui::Text("Output XYZ %.3f %.3f %.3f | FOV %.2f deg",effective_xyz[0],effective_xyz[1],effective_xyz[2],effective_fov*180.0f/pi);
    }
    early_panel();
    // Previous upstream trace is retained in source but hidden to simplify testing.
    ImGui::Text("Hits %llu | invalid %llu",hits.load(),invalid.load());
    Sample s{};{std::lock_guard lock(sample_mutex);s=latest;}
    if(s.camera){ImGui::Text("Camera: %p",reinterpret_cast<void*>(s.camera));ImGui::Text("XYZ: %.3f %.3f %.3f",s.xyz[0],s.xyz[1],s.xyz[2]);ImGui::Text("Q: %.4f %.4f %.4f %.4f",s.q[0],s.q[1],s.q[2],s.q[3]);ImGui::Text("FOV (native): %.2f deg",s.fov*180.0f/pi);}
}
static void present(reshade::api::effect_runtime*){
    if(early_active.load()&&GetTickCount64()-early_start>=8000)finish_early();
    if(trace_on.load()&&GetTickCount64()-trace_start>=8000)finish_trace();
    if(!capture.load())return;
    static ULONGLONG last=0;auto now=GetTickCount64();if(now-last<500)return;last=now;
    auto n=hits.load();if(n==last_logged)return;last_logged=n;
    Sample s{};Controls cfg{};float out[3]{},of=0;{std::lock_guard lock(sample_mutex);s=latest;cfg=controls;memcpy(out,effective_xyz,sizeof(out));of=effective_fov;}
    log("adjusted=%llu other=%llu enabled=%d horizontal=%.3f vertical=%.3f distance=%.3f fov_multiplier=%.1f reverse=%d output=%.6f %.6f %.6f output_fov=%.6f",applied.load(),other_camera.load(),int(cfg.enabled),cfg.horizontal,cfg.vertical,cfg.distance,cfg.fov,int(cfg.reverse),out[0],out[1],out[2],of);
    log("hits=%llu invalid=%llu ptr=%p tid=%lu XYZ=%.6f %.6f %.6f Q=%.6f %.6f %.6f %.6f FOV=%.6f",n,invalid.load(),reinterpret_cast<void*>(s.camera),s.tid,s.xyz[0],s.xyz[1],s.xyz[2],s.q[0],s.q[1],s.q[2],s.q[3],s.fov);
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){
        wchar_t path[MAX_PATH]{};GetModuleFileNameW(nullptr,path,MAX_PATH);
        auto name=wcsrchr(path,L'\\');if(!name||_wcsicmp(name+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;
        open_log(self);log("v0.7 loaded; no hook installed until manual activation");
        reshade::register_overlay("Odyssey Camera Control",overlay);
        reshade::register_event<reshade::addon_event::reshade_present>(present);
    }else if(reason==DLL_PROCESS_DETACH){
        capture=false;trace_on=false;early_active=false;
        // Do not dynamically unload this experimental add-on during play.
        // Normal process termination does not require a hook reset.
        if(!reserved){for(auto& h:early_hooks)if(h){h->reset();delete h;h=nullptr;}for(auto& h:upstream_hook)if(h){h->reset();delete h;h=nullptr;}if(hook){hook->reset();delete hook;hook=nullptr;}reshade::unregister_addon(self);}
        if(log_file){fclose(log_file);log_file=nullptr;}
    }
    return TRUE;
}
