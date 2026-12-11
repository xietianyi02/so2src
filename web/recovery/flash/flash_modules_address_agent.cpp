#include "types.hpp"

extern "C" unsigned long strlen(const char*);
extern "C" [[noreturn]] void abort();
extern "C" {
extern __attribute__((visibility("protected"))) P::Trace::TraceInfoInSection __start_trace_infos_orion_cpp_flash_modules_address_agent[];
extern __attribute__((visibility("protected"))) P::Trace::TraceInfoInSection __stop_trace_infos_orion_cpp_flash_modules_address_agent[];
}
namespace P { namespace Trace {
__attribute__((constructor(101))) static void register_traceinfos_compilation_unit() {
    __attribute__((used,section("trace_infos_orion_cpp_flash_modules_address_agent")))
    static TraceInfoInSection t {0, "<compilation-unit>", "src/plasma/trace/record.hpp",
                                 nullptr, 273, __func__, {}};
    register_traceinfos(__start_trace_infos_orion_cpp_flash_modules_address_agent,
                        __stop_trace_infos_orion_cpp_flash_modules_address_agent);
}
__attribute__((constructor(102))) static void register_traceinfos_compilation_unit_after() {
    register_traceinfos_after();
}
}}

void FlashModulesAddressAgent::init(u8 silo, P::ModuleId module, P::FiberGroupId group) {
    _a_module_set_event.init();
    _f_module_set_event.init();
    _s_module_set_event.init();
    register_server(silo, module, group, false);
}
P::VMsg::ModuleAddress FlashModulesAddressAgent::get_a_module() {
    _a_module_set_event.wait();
    return _a_module;
}
P::VMsg::ModuleAddress FlashModulesAddressAgent::get_f_module() {
    _f_module_set_event.wait();
    return _f_module;
}
P::VMsg::ModuleAddress FlashModulesAddressAgent::get_s_module() {
    _s_module_set_event.wait();
    return _s_module;
}
bool FlashModulesAddressAgent::try_get_s_module(P::VMsg::ModuleAddress* out) {
    if (_s_module_set_event._state != P::FiberSync::Event::SET) return false;
    *out = get_s_module();
    return true;
}
void FlashModulesAddressAgent::assign_module(AssignModuleParams::RootReader* request,
                                             P::VProto::Empty::RootBuilder*) {
    auto id = request->get_module_id();
    auto address = P::VMsg::ModuleAddress::from_int(request->get_module_address());
    switch (id) {
    case P::ModuleId::A: _a_module = address; _a_module_set_event.set(false); break;
    case P::ModuleId::F: _f_module = address; _f_module_set_event.set(false); break;
    case P::ModuleId::S: _s_module = address; _s_module_set_event.set(false); break;
    default:
        *P::PanicGlobals::get_msg() << "Unexpected module_id=" << int(id);
        P::panic(P::PanicGlobals::get_msg(),54,"src/modules/flash_modules_address_agent.cpp",
                 "virtual void FlashModulesAddressAgent::assign_module(AssignModuleParams::RootReader *, P::VProto::Empty::RootBuilder *)",
                 true, P::PanicMsgTitle{}, true);
        abort();
    }
}

#include "versions.inc"

namespace I { static const P::GUID ICreateDirParams_DEFAULT_TENANT("00000000-ffff-0000-ffff-00000000ffff"); }
namespace Layout {
static const char* const names[] __attribute__((used,aligned(8))) = {
#include "names.inc"
};
struct LAddrTypeShortStringChecker {
    __attribute__((always_inline)) LAddrTypeShortStringChecker() {
        for (unsigned i = 0; i < 97; ++i) {
            const char* name = names[i];
            if (strlen(name) <= 10) continue;
            *P::PanicGlobals::get_msg() << "assertion failed: ((strlen(laddr_type_to_short_str(i))) <= (10)) ("
                << strlen(name) << " <= " << 10 << ") i=" << name;
            P::panic(P::PanicGlobals::get_msg(), 182, "src/phys/layout/address.hpp",
                     "Layout::LAddrTypeShortStringChecker::LAddrTypeShortStringChecker()", false, P::PanicMsgTitle{}, true);
            __builtin_unreachable();
        }
    }
};
static LAddrTypeShortStringChecker checker;
struct LAddress {
    u64 value;
    bool use_sharded_offset() const;
    static LAddress at(u64 offset) {
        LAddress address {3};
        if (address.use_sharded_offset()) address.value &= ~0x1fffe00UL;
        if (address.use_sharded_offset()) return {(address.value & 0x1ffffffUL) | (offset << 25)};
        return {(address.value & 0x1ffUL) | (offset << 9)};
    }
};
#define RETAIN __attribute__((used))
static const LAddress EMPTY_LADDRESS RETAIN = LAddress::at(0);
static const LAddress ZERO_LADDRESS RETAIN = LAddress::at(1);
static const LAddress INVALID_LADDRESS RETAIN = LAddress::at(2);
static u64 INVALID_MIRRORED_ADDRESS RETAIN, INVALID_FLASH_ADDRESS RETAIN, ZERO_SADDRESS RETAIN, EMPTY_ADDRESS_TOKEN RETAIN;
static u32 INVALID_STRIPE RETAIN;
struct Defaults {
    Defaults() {
        INVALID_MIRRORED_ADDRESS = 7;
        INVALID_FLASH_ADDRESS = -7UL;
        ZERO_SADDRESS = 0x7fffc;
        EMPTY_ADDRESS_TOKEN = EMPTY_LADDRESS.value;
        INVALID_STRIPE = ~0u;
    }
};
static Defaults defaults;
}
