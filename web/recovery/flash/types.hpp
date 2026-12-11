#pragma once

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned;
using u64 = unsigned long;
static_assert(sizeof(u64) == 8, "Linux x86-64 ABI");

namespace std {
template<class> struct char_traits;
template<class> class allocator;
template<class C, class T> class basic_ostream {
public:
    basic_ostream& operator<<(int);
    basic_ostream& operator<<(unsigned long);
};
template<class C, class T, class A> class basic_ostringstream : public basic_ostream<C,T> {};
template<class T> basic_ostream<char,T>& operator<<(basic_ostream<char,T>&, const char*);
using ostringstream = basic_ostringstream<char,char_traits<char>,allocator<char>>;
class ios_base { public: class Init { public: Init(); ~Init(); }; };
}

namespace P {
enum class ModuleId : u8 { S = 3, F = 6, A = 7 };
enum class FiberGroupId : u16 {};
enum class PanicMsgTitle : int {};
namespace PanicGlobals { std::ostringstream* get_msg(); }
void panic(std::ostringstream*, u16, const char*, const char*, bool, PanicMsgTitle, bool);
namespace FiberSync {
struct Event {
    u32 _wait_anchor;
    enum State : u8 { CLEARED, SET } _state;
    void init();
    void wait();
    void set(bool);
};
}
namespace VMsg {
struct ModuleAddress {
    u32 env_id;
    u8 module_id, silo_id, dev_id, communication_id;
    static ModuleAddress from_int(u64 n) {
        ModuleAddress out;
        __builtin_memcpy(&out, &n, sizeof(out));
        return out;
    }
};
enum class RpcServerId : u8 {};
struct RpcServer {
    bool (*_should_serve_op_func)(void*, u8);
    virtual ~RpcServer() {}
    virtual RpcServerId get_server_id() = 0;
    virtual bool has_op(u8) = 0;
    virtual FiberGroupId get_op_fiber_group(u8) = 0;
    virtual void run_op(u8, void*, unsigned, void*, unsigned*) = 0;
};
}
namespace VProto { namespace Empty { struct RootBuilder; } }
namespace Trace {
struct TraceInfoInSection {
    u8 component;
    char format[263];
    char file[72];
    const void* ti;
    u16 line;
    alignas(8) const char* function;
    char remaining[184];
};
void register_traceinfos(TraceInfoInSection*, TraceInfoInSection*);
void register_traceinfos_after();
}
struct alignas(8) GUID { u8 value[16]; explicit GUID(const char*); };
struct Version { u64 words[2]; };
Version make_version(unsigned, unsigned, unsigned, unsigned);
}
namespace AssignModuleParams {
struct StructHeader { void* header; };
struct FixedData { P::ModuleId module_id; u64 module_address; };
struct RootReader : StructHeader, FixedData {
    P::ModuleId get_module_id() const;
    u64 get_module_address() const;
};
}
struct FlashModulesAddressServer : P::VMsg::RpcServer {
    P::FiberGroupId _default_fiber_group;
    u64 _n_active_requests;
    P::VMsg::RpcServerId get_server_id() override;
    bool has_op(u8) override;
    P::FiberGroupId get_op_fiber_group(u8) override;
    void run_op(u8, void*, unsigned, void*, unsigned*) override;
    virtual void assign_module(AssignModuleParams::RootReader*, P::VProto::Empty::RootBuilder*) = 0;
    void register_server(u8, P::ModuleId, P::FiberGroupId, bool);
};
struct FlashModulesAddressAgent : FlashModulesAddressServer {
    P::FiberSync::Event _a_module_set_event;
    P::VMsg::ModuleAddress _a_module;
    P::FiberSync::Event _f_module_set_event;
    P::VMsg::ModuleAddress _f_module;
    P::FiberSync::Event _s_module_set_event;
    P::VMsg::ModuleAddress _s_module;
    void init(u8, P::ModuleId, P::FiberGroupId);
    P::VMsg::ModuleAddress get_a_module();
    P::VMsg::ModuleAddress get_f_module();
    P::VMsg::ModuleAddress get_s_module();
    bool try_get_s_module(P::VMsg::ModuleAddress*);
    void assign_module(AssignModuleParams::RootReader*, P::VProto::Empty::RootBuilder*) override;
};
static_assert(sizeof(P::FiberSync::Event) == 8 && sizeof(P::VMsg::ModuleAddress) == 8, "module ABI");
static_assert(sizeof(AssignModuleParams::RootReader) == 24 && sizeof(FlashModulesAddressAgent) == 80, "RPC ABI");
static_assert(sizeof(P::Trace::TraceInfoInSection) == 544, "trace ABI");

static_assert(sizeof(P::VMsg::RpcServer) == 16 && sizeof(FlashModulesAddressServer) == 32, "server base ABI");
