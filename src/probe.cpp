#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cmath>
#include <vector>
#include <algorithm>
#include <string>

// Original diagnostic implementation. Signature/structure reference:
// Frans Bouma (Otis_Inf), InjectableGenericCameraSystem, Odyssey.
// No executable patches, no injected DLL, no camera writes.
// External inspection: scan executable sections, validate candidate camera update locations
// by checking known instruction signatures. No debugger or thread suspension.

struct Signature { const char* name; const unsigned char* bytes; size_t size; };
static const unsigned char primary[] = {0x66,0x0f,0x7f,0x86,0x90,0,0,0,0x66,0x0f,0x7f,0x0f,0x89,0x86,0xb0,0,0,0};
static const unsigned char pos[] = {0x0f,0x29,0x02,0x0f,0x28,0x71,0x20,0x41,0x0f,0x28,0x10,0x41,0x0f,0x28,0x38,0x0f,0x28,0xe2};
static const unsigned char rot[] = {0x41,0x0f,0x29,0x38,0xf3,0x0f,0x10,0x41,0x30,0xf3,0x41,0x0f,0x58,0x01,0x0f,0x28,0x3c,0x24,0xf3,0x41,0x0f,0x11,0x01};
static const Signature sigs[]={{"camera publication",primary,sizeof(primary)},{"position modifier",pos,sizeof(pos)},{"rotation/FOV modifier",rot,sizeof(rot)}};
static bool read(HANDLE p, uintptr_t addr,void* buf,size_t n) {
    SIZE_T got=0; return ReadProcessMemory(p,reinterpret_cast<LPCVOID>(addr),buf,n,&got)&&got==n;
}
static DWORD find_process(){
    HANDLE h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0); if(h==INVALID_HANDLE_VALUE)return 0;
    PROCESSENTRY32W e{};e.dwSize=sizeof(e);DWORD pid=0;
    if(Process32FirstW(h,&e))do{if(!_wcsicmp(e.szExeFile,L"ACOdyssey.exe")){pid=e.th32ProcessID;break;}}while(Process32NextW(h,&e));
    CloseHandle(h);return pid;
}
static bool module(DWORD pid,uintptr_t& base,DWORD& size){
    HANDLE h=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);if(h==INVALID_HANDLE_VALUE)return false;
    MODULEENTRY32W e{};e.dwSize=sizeof(e);bool ok=false;
    if(Module32FirstW(h,&e))do{if(!_wcsicmp(e.szModule,L"ACOdyssey.exe")){base=reinterpret_cast<uintptr_t>(e.modBaseAddr);size=e.modBaseSize;ok=true;break;}}while(Module32NextW(h,&e));
    CloseHandle(h);return ok;
}
int main(){
    SetConsoleTitleW(L"Odyssey Camera Control - signature probe v0.1");
    FILE* log=nullptr;fopen_s(&log,"OdysseyCameraProbe.log","w");if(!log){puts("Cannot open log in current directory.");return 1;}
    auto report=[&](const char* s){puts(s);fprintf(log,"%s\n",s);fflush(log);};
    report("Odyssey Camera Control v0.1 - read-only signature diagnostic");
    report("Start Odyssey and load into gameplay. Waiting up to 120 seconds...");
    DWORD pid=0;for(int i=0;i<120&&!pid;++i){pid=find_process();if(!pid)Sleep(1000);}
    if(!pid){report("Game not found.");fclose(log);return 2;}
    HANDLE p=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
    if(!p){fprintf(log,"OpenProcess failed: %lu\n",GetLastError());fclose(log);return 3;}
    uintptr_t base=0;DWORD size=0;
    if(!module(pid,base,size)){report("Cannot locate main module.");CloseHandle(p);fclose(log);return 4;}
    IMAGE_DOS_HEADER dos{}; IMAGE_NT_HEADERS64 nt{};
    if(!read(p,base,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||size<sizeof(nt)||static_cast<unsigned long>(dos.e_lfanew)>size-sizeof(nt)||!read(p,base+dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.NumberOfSections>96){
        report("Invalid or unsupported PE header.");CloseHandle(p);fclose(log);return 5;
    }
    fprintf(log,"PID=%lu image_size=%08lX PE_timestamp=%08lX\n",pid,size,nt.FileHeader.TimeDateStamp);
    uintptr_t sh=base+dos.e_lfanew+offsetof(IMAGE_NT_HEADERS64,OptionalHeader)+nt.FileHeader.SizeOfOptionalHeader;
    std::vector<uintptr_t> hits[3];size_t skipped=0;
    for(unsigned i=0;i<nt.FileHeader.NumberOfSections;++i){
        IMAGE_SECTION_HEADER s{};if(!read(p,sh+i*sizeof(s),&s,sizeof(s)))continue;
        if(!(s.Characteristics&IMAGE_SCN_MEM_EXECUTE)||s.VirtualAddress>=size)continue;
        size_t n=std::min<size_t>(s.Misc.VirtualSize,size-s.VirtualAddress);
        // Read in bounded chunks with overlap. Do not read across inaccessible regions.
        constexpr size_t chunk=65536,overlap=32;
        std::vector<unsigned char> buf(chunk+overlap);
        for(size_t off=0;off<n;off+=chunk){
            size_t take=std::min(n-off,chunk+overlap);
            if(!read(p,base+s.VirtualAddress+off,buf.data(),take)){++skipped;continue;}
            for(size_t k=0;k<3;++k){
                const auto& sig=sigs[k];
                for(size_t j=0;j<std::min(chunk,take)&&j+sig.size<=take;++j)
                    if(buf[j]==sig.bytes[0]&&!memcmp(buf.data()+j,sig.bytes,sig.size))
                        hits[k].push_back(s.VirtualAddress+off+j);
            }
        }
    }
    for(size_t k=0;k<3;++k){
        char line[256];sprintf_s(line,"%s: %zu match(es)",sigs[k].name,hits[k].size());report(line);
        for(auto rva:hits[k]){
            unsigned char around[48]{};size_t len=std::min<size_t>(sizeof(around),size-rva);
            fprintf(log,"  RVA=0x%llX bytes=",static_cast<unsigned long long>(rva));
            if(read(p,base+rva,around,len))for(size_t j=0;j<len;++j)fprintf(log,"%02X ",around[j]);
            fprintf(log,"\n");
        }
    }
    fprintf(log,"Unreadable executable chunks: %zu\n",skipped);
    report(hits[0].size()==1&&skipped==0?"Unique primary signature found. Candidate for next-stage live capture, NOT yet proof of gameplay camera.":"Primary signature not uniquely verified; do not install a runtime hook.");
    report("No camera values, memory or files in the game were modified. Send this log.");
    CloseHandle(p);fclose(log);return 0;
}
