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
extern "C" __declspec(dllexport) const char* NAME="Odyssey Collision Probe";
extern "C" __declspec(dllexport) const char* DESCRIPTION="v2.0 paired runtime collision family diagnostics";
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
static bool write_value(const Hit& h,float expected,float value){
    if(!validate(h,expected))return false;
    SIZE_T n=0;return WriteProcessMemory(GetCurrentProcess(),(void*)h.addr,&value,4,&n)&&n==4;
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
static void overlay(reshade::api::effect_runtime*){
    std::lock_guard lock(mx);
    ImGui::TextUnformatted("Odyssey Collision Probe v2.0");
    ImGui::TextWrapped("%s",status);
    if(!busy&&!armed&&ImGui::Button("Scan collision candidates")){busy=true;std::thread(scan).detach();}
    ImGui::Text("Scanned %.1f MiB | matches %u",double(scanned.load())/1048576.,found.load());
    if(busy)return;
    if(armed){
        ImGui::Text("Active override: %.3f | fields: %zu",lastWritten,modified.size());
        if(ImGui::Button("Restore originals")){
            std::vector<Hit> remaining;
            for(auto h:modified)if(!write_value(h,lastWritten,h.original))remaining.push_back(h);
            modified=std::move(remaining);armed=!modified.empty();
            strcpy_s(status,armed?"Some candidates changed; restart game to restore safely.":"Originals restored.");
        }
        return;
    }
    if(pairs.empty())return;
    ImGui::Text("Validated paired families: %zu",pairs.size());
    ImGui::SliderInt("First pair",&pairIndex,0,int(pairs.size()-1));
    ImGui::SliderInt("Pair batch (max 16)",&batch,1,16);
    const char* labels[]={"Both families","Family A (+0x358)","Family B (+0x540)"};
    ImGui::Combo("Family",&familyMode,labels,3);
    ImGui::SliderFloat("Max dithering distance",&desired,0.f,100.f,"%.3f");
    ImGui::TextDisabled("Experimental: family identity and active usage unverified.");
    if(ImGui::Button("Apply selected pair batch")){
        modified.clear();lastWritten=desired;
        for(int j=pairIndex;j<int(pairs.size())&&j<pairIndex+batch;++j){
            size_t k=pairs[j];auto a=hits[k],b=hits[k+1];
            if(!validate(a,a.original)||!validate(b,b.original))continue;
            if(familyMode!=2&&write_value(a,a.original,desired))modified.push_back(a);
            if(familyMode!=1&&write_value(b,b.original,desired))modified.push_back(b);
        }
        armed=!modified.empty();
        sprintf_s(status,"Applied %zu fields. Restore before scene changes.",modified.size());
    }
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){wchar_t p[MAX_PATH]{};GetModuleFileNameW(nullptr,p,MAX_PATH);auto n=wcsrchr(p,L'\\');if(!n||_wcsicmp(n+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;reshade::register_overlay("Odyssey Collision Probe",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){reshade::unregister_addon(self);}
    return TRUE;
}
