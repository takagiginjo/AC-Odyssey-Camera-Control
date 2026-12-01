#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#define ImTextureID ImU64
#include <imgui.h>
#include <reshade.hpp>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <cmath>
#include <atomic>
#include <mutex>
#include <thread>
#include <tlhelp32.h>
extern "C" __declspec(dllexport) const char* NAME="Odyssey Collision Probe";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v2.1 read-only hardware access trace";
struct Hit {uintptr_t addr,allocation; bool strong; float original; uintptr_t type=0,nextType=0;};
static std::mutex mx;
static std::vector<Hit> hits;
static std::atomic<bool> busy{false};
static std::atomic<unsigned long long> scanned{0};
static std::atomic<unsigned> found{0};
static int selected=0;
static float desired=0.5f;
static std::vector<Hit> modified; static std::vector<size_t> pairs; static int pairIndex=0, batch=1, familyMode=0;
static float lastWritten=100;
static bool armed=false;
static char status[160]="Scan in active gameplay. Read-only until explicitly applied.";
static uint32_t bits(float x){uint32_t v;memcpy(&v,&x,4);return v;}
static bool readmem(uintptr_t p,void* b,size_t n){SIZE_T got=0;return ReadProcessMemory(GetCurrentProcess(),(void*)p,b,n,&got)&&got==n;}
static bool writable(const MEMORY_BASIC_INFORMATION& m){return m.State==MEM_COMMIT&&m.Type==MEM_PRIVATE&&!(m.Protect&PAGE_GUARD)&&(m.Protect&0xff)==PAGE_READWRITE;}
static uintptr_t ptr_at(const unsigned char* p){uintptr_t v;memcpy(&v,p,sizeof(v));return v;}
static bool image_pointer(uintptr_t p){
    MEMORY_BASIC_INFORMATION m{};
    return p&&VirtualQuery((void*)p,&m,sizeof(m))&&m.State==MEM_COMMIT&&m.Type==MEM_IMAGE&&
        m.AllocationBase==GetModuleHandleW(nullptr)&&!(m.Protect&PAGE_GUARD)&&
        ((m.Protect&0xff)==PAGE_READONLY||(m.Protect&0xff)==PAGE_EXECUTE_READ);
}
static bool runtime_family(const unsigned char* p,uintptr_t& type,uintptr_t& nextType){
    // p points to MaxDitheringDistance. Observed shared pointer at -44,
    // next class pointer at +12; both must belong to the executable image.
    type=ptr_at(p-44);nextType=ptr_at(p+12);
    if(!image_pointer(type)||!image_pointer(nextType))return false;
    if(nextType!=type+0x358&&nextType!=type+0x540)return false;
    uint32_t z[3];memcpy(z,p-36,12);
    return z[0]==0&&z[1]==0&&z[2]==0;
}
static bool validate(const Hit& h,float expected){
    MEMORY_BASIC_INFORMATION m{};
    if(!VirtualQuery((void*)h.addr,&m,sizeof(m))||!writable(m)||reinterpret_cast<uintptr_t>(m.AllocationBase)!=h.allocation)return false;
    unsigned char b[96]{};if(!readmem(h.addr-64,b,96))return false;
    uint32_t v[4];memcpy(v,b+52,16); uintptr_t type=0,nextType=0;
    return v[0]==bits(1.f)&&v[1]==8&&v[2]==bits(.001f)&&v[3]==bits(expected)&&runtime_family(b+64,type,nextType)&&type==h.type&&nextType==h.nextType;
}
static void scan(){
    scanned=0;found=0;std::vector<Hit> local;
    SYSTEM_INFO si{};GetSystemInfo(&si);
    uintptr_t p=(uintptr_t)si.lpMinimumApplicationAddress,end=(uintptr_t)si.lpMaximumApplicationAddress;
    const uint32_t sig[]={bits(1.f),8,bits(.001f),bits(100.f)};
    constexpr size_t chunk=1024*1024;std::vector<unsigned char> b(chunk+64);
    while(p<end){
        MEMORY_BASIC_INFORMATION m{};if(!VirtualQuery((void*)p,&m,sizeof(m)))break;
        uintptr_t next=(uintptr_t)m.BaseAddress+m.RegionSize;if(next<=p)break;
        if(writable(m)){
            for(uintptr_t q=p;q<next;){
                size_t n=std::min<size_t>(chunk,next-q),take=std::min<size_t>(n+64,next-q);
                if(readmem(q,b.data(),take)){
                    scanned+=n;
                    for(size_t i=52;i<n&&i+32<=take;++i){
                        if(b[i]!=0||b[i+1]!=0||b[i+2]!=0x80||b[i+3]!=0x3f)continue;
                        if(memcmp(b.data()+i,sig,16))continue;
                        uintptr_t addr=q+i+12;
                        uintptr_t type=0,nextType=0;bool strong=(addr%4==0)&&runtime_family(b.data()+i+12,type,nextType);
                        if(local.size()<4096)local.push_back({addr,(uintptr_t)m.AllocationBase,strong,100.f,type,nextType});
                        ++found;
                    }
                }
                if(n<chunk)break;
                q+=n-64;
            }
        }
        p=next;
    }
    std::sort(local.begin(),local.end(),[](auto a,auto b){if(a.strong!=b.strong)return a.strong>b.strong;return a.addr<b.addr;});
    local.erase(std::unique(local.begin(),local.end(),[](auto a,auto b){return a.addr==b.addr;}),local.end());
    {std::lock_guard lock(mx);hits=std::move(local);selected=0;pairIndex=0;pairs.clear();
    // Only pair adjacent validated entries with matching shared type,
    // expected class ordering and same allocation.
    for(size_t j=0;j+1<hits.size();++j){
        auto& a=hits[j];auto& b=hits[j+1];
        if(a.strong&&b.strong&&b.addr-a.addr==0xa0&&a.allocation==b.allocation&&a.type==b.type&&a.nextType==a.type+0x358&&b.nextType==b.type+0x540)pairs.push_back(j);
    }
    sprintf_s(status,"Scan complete: %zu candidates, %zu validated pairs.",hits.size(),pairs.size()); 
    FILE* f=nullptr;if(!fopen_s(&f,"OdysseyCollisionProbe-v2.log","w")&&f){fprintf(f,"address,allocation,strong,context_hex\n");for(auto h:hits){unsigned char x[96]{};fprintf(f,"%llX,%llX,%d,",(unsigned long long)h.addr,(unsigned long long)h.allocation,int(h.strong));if(readmem(h.addr-64,x,sizeof(x)))for(auto c:x)fprintf(f,"%02X",c);fprintf(f,"\n");}fclose(f);}}
    busy=false;
}
// Hardware data breakpoints: four aligned floats per thread, no game-data writes.
struct TraceSlot { std::atomic<uintptr_t> addr{0}, rip{0}; std::atomic<unsigned long long> count{0}; };
static TraceSlot slots[4];
static std::atomic<bool> tracing{false};
static std::atomic<unsigned> watched{0};
static std::atomic<unsigned> traceErrors{0};
static std::atomic<unsigned> elapsed{0};
static PVOID veh=nullptr;
static constexpr DWORD64 mask=0xffff00ffull;
struct ThreadWatch {HANDLE h; DWORD64 old7; DWORD64 old[4];};
static LONG CALLBACK trace_exception(EXCEPTION_POINTERS* e){
    if(e->ExceptionRecord->ExceptionCode!=EXCEPTION_SINGLE_STEP)return EXCEPTION_CONTINUE_SEARCH;
    auto c=e->ContextRecord;
    DWORD64 ours=0;
    const DWORD64 dr[4]={c->Dr0,c->Dr1,c->Dr2,c->Dr3};
    for(unsigned i=0;i<4;++i){
        auto a=slots[i].addr.load(std::memory_order_relaxed);
        if(a&&dr[i]==a&&(c->Dr6&(1ull<<i))&&(c->Dr7&(1ull<<(2*i)))&&((c->Dr7>>(16+4*i))&15)==15){
            slots[i].rip.store(c->Rip,std::memory_order_relaxed);
            slots[i].count.fetch_add(1,std::memory_order_relaxed);
            ours|=1ull<<i;
        }
    }
    if(!ours)return EXCEPTION_CONTINUE_SEARCH;
    c->Dr6&=~ours;
    if(c->Dr6&15)return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static bool arm_thread(HANDLE h,ThreadWatch& saved){
    if(SuspendThread(h)==DWORD(-1))return false;
    CONTEXT c{};c.ContextFlags=CONTEXT_DEBUG_REGISTERS;
    bool ok=false;
    if(GetThreadContext(h,&c)&&!(c.Dr7&0xff)&&!(c.Dr7&(1ull<<13))){
        saved={h,c.Dr7,{c.Dr0,c.Dr1,c.Dr2,c.Dr3}};
        c.Dr0=slots[0].addr.load();c.Dr1=slots[1].addr.load();c.Dr2=slots[2].addr.load();c.Dr3=slots[3].addr.load();
        c.Dr7&=~mask;
        for(unsigned i=0;i<4;++i)if(slots[i].addr.load())c.Dr7|=(1ull<<(2*i))|(15ull<<(16+4*i));
        c.Dr6&=~15ull;
        ok=SetThreadContext(h,&c)!=FALSE;
    }
    ResumeThread(h);return ok;
}
static bool disarm_thread(ThreadWatch& t){
    if(WaitForSingleObject(t.h,0)==WAIT_OBJECT_0)return true;
    if(SuspendThread(t.h)==DWORD(-1))return false;
    CONTEXT c{};c.ContextFlags=CONTEXT_DEBUG_REGISTERS;
    bool ok=false;
    if(GetThreadContext(t.h,&c)){
        const DWORD64 dr[4]={c.Dr0,c.Dr1,c.Dr2,c.Dr3};
        bool same=true;
        for(unsigned i=0;i<4;++i)if(dr[i]!=slots[i].addr.load())same=false;
        if(same){
            c.Dr0=t.old[0];c.Dr1=t.old[1];c.Dr2=t.old[2];c.Dr3=t.old[3];c.Dr7=t.old7;c.Dr6&=~15ull;
            ok=SetThreadContext(t.h,&c)!=FALSE;
        }
    }
    ResumeThread(t.h);return ok;
}
static void run_trace(std::vector<Hit> targets){
    watched=0;traceErrors=0;elapsed=0;
    for(unsigned i=0;i<4;++i){slots[i].addr=0;slots[i].rip=0;slots[i].count=0;}
    for(unsigned i=0;i<targets.size();++i)if(validate(targets[i],100.f))slots[i].addr=targets[i].addr;
    std::vector<ThreadWatch> threads;threads.reserve(512);
    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
    if(snap!=INVALID_HANDLE_VALUE){
        THREADENTRY32 e{};e.dwSize=sizeof(e);
        if(Thread32First(snap,&e))do{
            if(e.th32OwnerProcessID!=GetCurrentProcessId()||e.th32ThreadID==GetCurrentThreadId())continue;
            if(threads.size()>=512)break;
            HANDLE h=OpenThread(THREAD_SUSPEND_RESUME|THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|SYNCHRONIZE,FALSE,e.th32ThreadID);
            if(!h)continue;
            ThreadWatch t{};
            if(arm_thread(h,t)){threads.push_back(t);++watched;}else CloseHandle(h);
        }while(Thread32Next(snap,&e));
        CloseHandle(snap);
    }
    // Short bounded capture; do not log or allocate inside the exception handler.
    for(unsigned i=0;i<5;++i){Sleep(1000);elapsed=i+1;}
    for(auto& t:threads){
        bool ok=disarm_thread(t);
        if(!ok){Sleep(10);ok=disarm_thread(t);}
        if(!ok)++traceErrors;
        CloseHandle(t.h);
    }
    FILE* f=nullptr;
    if(!fopen_s(&f,"OdysseyCollisionTrace.log","a")&&f){
        auto base=(uintptr_t)GetModuleHandleW(nullptr);
        fprintf(f,"threads=%u restore_errors=%u image_base=%llX\\n",watched.load(),traceErrors.load(),(unsigned long long)base);
        for(unsigned i=0;i<4;++i){auto a=slots[i].addr.load(),rip=slots[i].rip.load();fprintf(f,"slot=%u address=%llX hits=%llu next_rip=%llX rva=%llX\\n",i,(unsigned long long)a,slots[i].count.load(),(unsigned long long)rip,(unsigned long long)(rip>=base?rip-base:0));}
        fclose(f);
    }
    {std::lock_guard lock(mx);strcpy_s(status,traceErrors?"Debug register restore failed; restart game before another trace.":"Trace complete. See OdysseyCollisionTrace.log.");}
    tracing=false;
}
static void overlay(reshade::api::effect_runtime*){
    std::lock_guard lock(mx);
    ImGui::TextUnformatted("Odyssey Collision Probe v2.1 - Access trace");
    ImGui::TextWrapped("%s",status);
    if(!busy&&!tracing&&!traceErrors&&ImGui::Button("Scan collision candidates")){busy=true;std::thread(scan).detach();}
    ImGui::Text("Scanned %.1f MiB | matches %u",double(scanned.load())/1048576.,found.load());
    if(busy)return;
    ImGui::Text("Validated paired families: %zu",pairs.size());
    if(pairs.empty())return;
    if(!tracing&&!traceErrors){
        ImGui::SliderInt("First pair",&pairIndex,0,int(pairs.size()-1));
        if(ImGui::Button("Trace two pairs (5 sec)")){
            std::vector<Hit> targets;
            for(int j=pairIndex;j<int(pairs.size())&&j<pairIndex+2;++j){auto k=pairs[j];targets.push_back(hits[k]);targets.push_back(hits[k+1]);}
            if(!veh)veh=AddVectoredExceptionHandler(1,trace_exception);
            if(veh){tracing=true;std::thread(run_trace,std::move(targets)).detach();}
            else strcpy_s(status,"Exception handler installation failed.");
        }
    }
    ImGui::Text("Threads armed: %u | seconds: %u / 5",watched.load(),elapsed.load());
    for(unsigned i=0;i<4;++i)ImGui::Text("Slot %u: %llu hits | next RIP %p",i,slots[i].count.load(),(void*)slots[i].rip.load());
    ImGui::TextDisabled("Read/write access hits, not proof of field semantics. No game-data writes.");
    ImGui::TextDisabled("Do not attach a debugger or unload the addon during tracing.");
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){wchar_t p[MAX_PATH]{};GetModuleFileNameW(nullptr,p,MAX_PATH);auto n=wcsrchr(p,L'\\');if(!n||_wcsicmp(n+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE; HMODULE pinned=nullptr; GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,reinterpret_cast<LPCWSTR>(&trace_exception),&pinned);reshade::register_overlay("Odyssey Collision Probe",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){reshade::unregister_addon(self);}
    return TRUE;
}
