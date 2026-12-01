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
extern "C" __declspec(dllexport) const char* DESCRIPTION="v1.9 collision data runtime candidate scanner";
struct Hit {uintptr_t addr,allocation; bool strong; float original;};
static std::mutex mx;
static std::vector<Hit> hits;
static std::atomic<bool> busy{false};
static std::atomic<unsigned long long> scanned{0};
static std::atomic<unsigned> found{0};
static int selected=0;
static float desired=0.5f;
static Hit modified{};
static float lastWritten=100;
static bool armed=false;
static char status[160]="Scan in active gameplay. Read-only until explicitly applied.";
static uint32_t bits(float x){uint32_t v;memcpy(&v,&x,4);return v;}
static bool readmem(uintptr_t p,void* b,size_t n){SIZE_T got=0;return ReadProcessMemory(GetCurrentProcess(),(void*)p,b,n,&got)&&got==n;}
static bool writable(const MEMORY_BASIC_INFORMATION& m){return m.State==MEM_COMMIT&&m.Type==MEM_PRIVATE&&!(m.Protect&PAGE_GUARD)&&(m.Protect&0xff)==PAGE_READWRITE;}
static bool strong_prefix(const unsigned char* p){
    // Require the inspector's radius, damping-in and damping-out sequence
    // plus a false anticipation flag, allowing bool padding.
    for(int k=4;k<=16;++k){
        uint32_t v[3];memcpy(v,p-k-12,12);
        if(v[0]==bits(.5f)&&v[1]==bits(.1f)&&v[2]==bits(1.f)&&p[-k]==0)return true;
    }
    return false;
}
static bool validate(const Hit& h,float expected){
    MEMORY_BASIC_INFORMATION m{};
    if(!VirtualQuery((void*)h.addr,&m,sizeof(m))||!writable(m)||reinterpret_cast<uintptr_t>(m.AllocationBase)!=h.allocation)return false;
    unsigned char b[64]{};if(!readmem(h.addr-60,b,64))return false;
    uint32_t v[4];memcpy(v,b+48,16);
    return v[0]==bits(1.f)&&v[1]==8&&v[2]==bits(.001f)&&v[3]==bits(expected)&&strong_prefix(b+48);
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
                    for(size_t i=32;i<n&&i+16<=take;++i){
                        if(b[i]!=0||b[i+1]!=0||b[i+2]!=0x80||b[i+3]!=0x3f)continue;
                        if(memcmp(b.data()+i,sig,16))continue;
                        uintptr_t addr=q+i+12;
                        bool strong=(addr%4==0)&&strong_prefix(b.data()+i);
                        if(local.size()<4096)local.push_back({addr,(uintptr_t)m.AllocationBase,strong,100.f});
                        ++found;
                    }
                }
                if(n<chunk)break;
                q+=n-32;
            }
        }
        p=next;
    }
    std::sort(local.begin(),local.end(),[](auto a,auto b){if(a.strong!=b.strong)return a.strong>b.strong;return a.addr<b.addr;});
    local.erase(std::unique(local.begin(),local.end(),[](auto a,auto b){return a.addr==b.addr;}),local.end());
    {std::lock_guard lock(mx);hits=std::move(local);selected=0;sprintf_s(status,"Scan complete: %zu retained candidates. Strong = aligned + inspector prefix.",hits.size()); 
    FILE* f=nullptr;if(!fopen_s(&f,"OdysseyCollisionProbe.log","w")&&f){fprintf(f,"address,allocation,strong,context_hex\n");for(auto h:hits){unsigned char x[96]{};fprintf(f,"%llX,%llX,%d,",(unsigned long long)h.addr,(unsigned long long)h.allocation,int(h.strong));if(readmem(h.addr-64,x,sizeof(x)))for(auto c:x)fprintf(f,"%02X",c);fprintf(f,"\n");}fclose(f);}}
    busy=false;
}
static void overlay(reshade::api::effect_runtime*){
    std::lock_guard lock(mx);
    ImGui::TextUnformatted("Odyssey Collision Probe v1.9");
    ImGui::TextWrapped("%s",status);
    if(!busy&&!armed&&ImGui::Button("Scan collision candidates")){busy=true;std::thread(scan).detach();}
    ImGui::Text("Scanned %.1f MiB | matches %u",double(scanned.load())/1048576.,found.load());
    if(busy)return;
    if(armed){
        ImGui::Text("Active override: %.3f",lastWritten);
        if(ImGui::Button("Restore original")){
            if(write_value(modified,lastWritten,modified.original)){armed=false;strcpy_s(status,"Original restored.");}
            else strcpy_s(status,"Candidate changed; restore refused. Restart game.");
        }
        return;
    }
    if(hits.empty())return;
    ImGui::SliderInt("Candidate",&selected,0,int(hits.size()-1));
    auto h=hits[selected];
    ImGui::Text("%p | %s",(void*)h.addr,h.strong?"strong candidate":"read-only candidate");
    ImGui::SliderFloat("Max dithering distance",&desired,0.f,100.f,"%.3f");
    ImGui::TextDisabled("Candidate identity not proven; only one strong match can be changed.");
    if(h.strong&&ImGui::Button("Apply selected candidate")){
        if(write_value(h,h.original,desired)){modified=h;lastWritten=desired;armed=true;strcpy_s(status,"Override applied. Test furniture; restore before changing scene.");}
        else strcpy_s(status,"Validation failed; no write.");
    }
}
BOOL APIENTRY DllMain(HMODULE self,DWORD reason,LPVOID reserved){
    if(reason==DLL_PROCESS_ATTACH){wchar_t p[MAX_PATH]{};GetModuleFileNameW(nullptr,p,MAX_PATH);auto n=wcsrchr(p,L'\\');if(!n||_wcsicmp(n+1,L"ACOdyssey.exe"))return FALSE;
        if(!reshade::register_addon(self))return FALSE;reshade::register_overlay("Odyssey Collision Probe",overlay);
    }else if(reason==DLL_PROCESS_DETACH&&!reserved){reshade::unregister_addon(self);}
    return TRUE;
}
