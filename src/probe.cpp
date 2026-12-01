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
#include <map>
#include <conio.h>

// Original diagnostic implementation. Signature/structure reference:
// Frans Bouma (Otis_Inf), InjectableGenericCameraSystem, Odyssey.
// No executable patches, no injected DLL, no camera writes.
// External inspection: scan executable sections, validate candidate camera update locations
// by checking known instruction signatures. Then temporary debugger capture.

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

static volatile LONG cancelled=0;
static BOOL WINAPI cancel_handler(DWORD event){
    if(event==CTRL_C_EVENT||event==CTRL_BREAK_EVENT){InterlockedExchange(&cancelled,1);return TRUE;}return FALSE;
}
struct Watch {HANDLE thread; unsigned slot; DWORD64 oldAddress,oldBits;};
static DWORD64& dr(CONTEXT& c,unsigned i){switch(i){case 0:return c.Dr0;case 1:return c.Dr1;case 2:return c.Dr2;default:return c.Dr3;}}
static DWORD64 mask(unsigned i){return (3ull<<(2*i))|(15ull<<(16+4*i));}
static bool arm(DWORD tid,uintptr_t addr,std::map<DWORD,Watch>& watches){
    if(watches.count(tid))return true;
    HANDLE t=OpenThread(THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|THREAD_QUERY_INFORMATION,FALSE,tid);if(!t)return false;
    CONTEXT c{};c.ContextFlags=CONTEXT_DEBUG_REGISTERS;
    if(GetThreadContext(t,&c))for(unsigned i=0;i<4;++i){
        if(c.Dr7&(3ull<<(2*i)))continue;
        Watch w{t,i,dr(c,i),c.Dr7&mask(i)};
        dr(c,i)=addr;c.Dr7=(c.Dr7&~mask(i))|(1ull<<(2*i));c.Dr6&=~(1ull<<i);
        if(SetThreadContext(t,&c)){watches.emplace(tid,w);return true;}break;
    }
    CloseHandle(t);return false;
}
static bool restore(std::map<DWORD,Watch>& watches,FILE* log){
    for(auto it=watches.begin();it!=watches.end();){
        auto& w=it->second; CONTEXT c{};c.ContextFlags=CONTEXT_DEBUG_REGISTERS;
        DWORD ec=0;bool ok=GetExitCodeThread(w.thread,&ec)&&ec!=STILL_ACTIVE;
        if(!ok&&GetThreadContext(w.thread,&c)){
            dr(c,w.slot)=w.oldAddress;c.Dr7=(c.Dr7&~mask(w.slot))|w.oldBits;c.Dr6&=~(1ull<<w.slot);
            ok=SetThreadContext(w.thread,&c)!=FALSE;
        }
        if(ok){CloseHandle(w.thread);it=watches.erase(it);}else{fprintf(log,"Restore failed TID %lu error %lu\n",it->first,GetLastError());++it;}
    }
    fflush(log);return watches.empty();
}
static uintptr_t capture(DWORD pid,uintptr_t addr,FILE* log){
    puts("Attaching temporary diagnostic; return to gameplay and rotate camera.");
    if(!DebugActiveProcess(pid)){fprintf(log,"Debugger attach failed: %lu\n",GetLastError());return 0;}
    DebugSetProcessKillOnExit(FALSE);
    SetConsoleCtrlHandler(cancel_handler,TRUE);
    std::map<DWORD,Watch> watches;bool ready=false,done=false,cleanup=false,exited=false;uintptr_t camera=0;
    const ULONGLONG start=GetTickCount64();ULONGLONG lastInterrupt=0;
    while(!done){
        const auto now=GetTickCount64();
        if(InterlockedCompareExchange(&cancelled,0,0)||now-start>20000)cleanup=true;
        if(cleanup&&now-lastInterrupt>1000){
            lastInterrupt=now;
            HANDLE p=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_CREATE_THREAD|PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ,FALSE,pid);
            if(p){if(!DebugBreakProcess(p))fprintf(log,"Interrupt failed %lu\n",GetLastError());CloseHandle(p);}
        }
        DEBUG_EVENT e{};
        if(!WaitForDebugEvent(&e,250)){
            if(GetLastError()!=ERROR_SEM_TIMEOUT){fprintf(log,"Debug wait failed %lu\n",GetLastError());break;}
            continue;
        }
        DWORD status=DBG_CONTINUE;
        switch(e.dwDebugEventCode){
        case CREATE_PROCESS_DEBUG_EVENT:if(e.u.CreateProcessInfo.hFile)CloseHandle(e.u.CreateProcessInfo.hFile);break;
        case LOAD_DLL_DEBUG_EVENT:if(e.u.LoadDll.hFile)CloseHandle(e.u.LoadDll.hFile);break;
        case CREATE_THREAD_DEBUG_EVENT:if(ready&&!cleanup)arm(e.dwThreadId,addr,watches);break;
        case EXIT_THREAD_DEBUG_EVENT:{auto it=watches.find(e.dwThreadId);if(it!=watches.end()){CloseHandle(it->second.thread);watches.erase(it);}break;}
        case EXIT_PROCESS_DEBUG_EVENT:exited=true;done=true;break;
        case EXCEPTION_DEBUG_EVENT:{
            auto code=e.u.Exception.ExceptionRecord.ExceptionCode;
            if(code==EXCEPTION_BREAKPOINT&&!ready){
                ready=true;
                if(!cleanup){
                    HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
                    if(snap!=INVALID_HANDLE_VALUE){THREADENTRY32 te{};te.dwSize=sizeof(te);if(Thread32First(snap,&te))do{if(te.th32OwnerProcessID==pid)arm(te.th32ThreadID,addr,watches);}while(Thread32Next(snap,&te));CloseHandle(snap);}
                    fprintf(log,"Armed %zu threads\n",watches.size());fflush(log);if(watches.empty())cleanup=true;
                }
            }else if(code==EXCEPTION_SINGLE_STEP){
                auto it=watches.find(e.dwThreadId);CONTEXT c{};c.ContextFlags=CONTEXT_CONTROL|CONTEXT_INTEGER|CONTEXT_FLOATING_POINT|CONTEXT_DEBUG_REGISTERS;
                if(it!=watches.end()&&GetThreadContext(it->second.thread,&c)&&c.Rip==addr&&(c.Dr6&(1ull<<it->second.slot))){
                    camera=static_cast<uintptr_t>(c.Rsi);
                    float xyz[4],q[4],fov;DWORD raw=static_cast<DWORD>(c.Rax);memcpy(xyz,&c.Xmm0,16);memcpy(q,&c.Xmm1,16);memcpy(&fov,&raw,4);
                    fprintf(log,"Hit TID=%lu camera=%p RDI=%p\nIncoming XYZ %.6f %.6f %.6f W %.6f Q %.6f %.6f %.6f %.6f FOV %.6f\n",e.dwThreadId,(void*)camera,(void*)c.Rdi,xyz[0],xyz[1],xyz[2],xyz[3],q[0],q[1],q[2],q[3],fov);
                    if(c.Rdi!=camera+0xa0)camera=0;
                    cleanup=true;
                }else status=DBG_EXCEPTION_NOT_HANDLED;
            }else if(code!=EXCEPTION_BREAKPOINT||!cleanup)status=DBG_EXCEPTION_NOT_HANDLED;
            break;}
        }
        if(cleanup&&!exited){done=restore(watches,log);for(int i=0;!done&&i<3;++i)done=restore(watches,log);}
        ContinueDebugEvent(e.dwProcessId,e.dwThreadId,status);
    }
    if(!watches.empty()&&!exited){
        fprintf(log,"Warning: attempting final restoration.\n");
        for(auto& pair:watches){auto& w=pair.second;if(SuspendThread(w.thread)!=DWORD(-1)){CONTEXT c{};c.ContextFlags=CONTEXT_DEBUG_REGISTERS;if(GetThreadContext(w.thread,&c)){dr(c,w.slot)=w.oldAddress;c.Dr7=(c.Dr7&~mask(w.slot))|w.oldBits;c.Dr6&=~(1ull<<w.slot);if(!SetThreadContext(w.thread,&c))fprintf(log,"Final restore failed %lu\n",pair.first);}ResumeThread(w.thread);}CloseHandle(w.thread);}
    }else for(auto& pair:watches)CloseHandle(pair.second.thread);
    if(!exited&&!DebugActiveProcessStop(pid)){fprintf(log,"Detach failed: %lu\n",GetLastError());camera=0;}
    SetConsoleCtrlHandler(cancel_handler,FALSE);fflush(log);return exited?0:camera;
}
static void sample(HANDLE p,uintptr_t camera,FILE* log){
    puts("Camera captured. Rotate, walk, sprint and aim for 45 seconds.");
    fprintf(log,"ms,x,y,z,qx,qy,qz,qw,fov,qnorm\n");
    const auto start=GetTickCount64();unsigned good=0,bad=0;
    while(GetTickCount64()-start<45000){
        if(_kbhit()&&_getch()=='q')break;
        float v[9]{};
        if(read(p,camera+0x90,v,sizeof(v))){
            float norm=0;for(int i=4;i<8;++i)norm+=v[i]*v[i];
            bool valid=true;for(float x:v)if(!std::isfinite(x))valid=false;
            if(valid&&norm>.5f&&norm<1.5f&&v[8]>0&&v[8]<180){
                fprintf(log,"%llu,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f\n",GetTickCount64()-start,v[0],v[1],v[2],v[4],v[5],v[6],v[7],v[8],sqrtf(norm));++good;
            }else ++bad;
        }else ++bad;
        fflush(log);Sleep(100);
    }
    fprintf(log,"Valid=%u invalid=%u; candidate pointer may change with gameplay state.\n",good,bad);fflush(log);
}

int main(){
    SetConsoleTitleW(L"Odyssey Camera Control - live probe v0.2");
    FILE* log=nullptr;fopen_s(&log,"OdysseyCameraProbe.log","w");if(!log){puts("Cannot open log in current directory.");return 1;}
    auto report=[&](const char* s){puts(s);fprintf(log,"%s\n",s);fflush(log);};
    report("Odyssey Camera Control v0.2 - live camera diagnostic");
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
    if(hits[0].size()==1&&skipped==0){auto camera=capture(pid,base+hits[0][0],log);if(camera)sample(p,camera,log);else report("No camera captured; see log.");}
    report("No camera values or game files intentionally modified. Temporary debugger capture used.");
    CloseHandle(p);fclose(log);return 0;
}
