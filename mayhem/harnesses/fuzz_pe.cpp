// Read-side harness: the input is the bytes of a PE/MZ file. Parse it with
// ExeFactory::findMatching + ExeFactory::build (the path bearcommander takes after loading a
// file) and walk every header / section / data-directory / resource wrapper, address
// conversion and the checksum.
#include "pe_walk.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    factory_init_once();
    ByteBuffer *buf = NULL;
    Executable *exe = NULL;
    try {
        buf = make_buffer(data, size);
        ExeFactory::exe_type t = ExeFactory::findMatching(buf);
        if (t != ExeFactory::NONE) {
            exe = ExeFactory::build(buf, t);
            walk_exe(exe);
        }
    } catch (CustomException &) {
    }
    delete exe;
    delete buf;
    return 0;
}
