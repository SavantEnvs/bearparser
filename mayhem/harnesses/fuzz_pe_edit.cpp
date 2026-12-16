// Editing-API harness: the PE editing operations bearcommander's e_add / dir_mv / cl / sec
// commands drive (add/extend section, move a data directory, add a directory entry, set the
// entry point, unbind imports, clear a section, set a field, re-wrap, resize), applied
// to a parsed PE, followed by a re-wrap and a walk of the result. This is the only way to
// reach ByteBuffer::resize / MappedExe::resize and PEFile's section-add code.
//
// Input layout: byte 0 = number of ops (mod 17), then 8 bytes per op, then the PE file.
// Op record: [op][a0][a1 a2][a3 a4 a5 a6]. Size arguments are bounded to 1 MiB so an op can't
// just ask for gigabytes; offsets and values are passed through unchanged.
#include "pe_walk.h"
#include <cstring>

static const size_t kOpSize = 8;
static const uint32_t kMaxGrow = 1u << 20;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static ExeElementWrapper *pick_wrapper(PEFile *pe, uint8_t sel) {
    size_t wc = pe->wrappersCount();
    if (wc == 0) return NULL;
    return pe->getWrapper(sel % wc);
}

static void apply_op(PEFile *pe, const uint8_t *r) {
    uint8_t a0 = r[1];
    uint16_t a16 = rd16(r + 2);
    uint32_t a32 = rd32(r + 4);
    Executable::addr_type at = (a0 & 1) ? Executable::RVA : Executable::RAW;
    switch (r[0] % 11) {
    case 0: {
        uint32_t sz = ((uint32_t)a16 << 4) % (kMaxGrow + 1);
        uint32_t vsz = (a32 & 0xFFFFF) % (kMaxGrow + 1);
        if (pe->canAddNewSection()) pe->addNewSection(QString("fz"), sz, vsz);
        break;
    }
    case 1:
        pe->extendLastSection(((uint32_t)a16 << 4) % (kMaxGrow + 1));
        break;
    case 2:
        pe->moveDataDirEntry((pe::dir_entry)(a0 % pe::DIR_ENTRIES_COUNT), a32, at);
        break;
    case 3:
        pe->setEntryPoint(a32, at);
        break;
    case 4:
        pe->unbindImports();
        break;
    case 5: {
        size_t sc = pe->getSectionsCount();
        if (sc) pe->clearContent(pe->getSecHdr(a0 % sc));
        break;
    }
    case 6: {
        ExeElementWrapper *w = pick_wrapper(pe, a0);
        if (w && w->getFieldsCount()) w->setNumValue(a16 % w->getFieldsCount(), a32);
        break;
    }
    case 7: {
        ExeNodeWrapper *n = dynamic_cast<ExeNodeWrapper *>(pick_wrapper(pe, a0));
        if (n && n->canAddEntry()) n->addEntry(NULL);
        break;
    }
    case 8: {
        // edit a section header field, then re-wrap so every directory is re-parsed from it
        size_t sc = pe->getSectionsCount();
        SectionHdrWrapper *s = sc ? pe->getSecHdr(a0 % sc) : NULL;
        if (s && s->getFieldsCount()) s->setNumValue(a16 % s->getFieldsCount(), a32);
        pe->wrap();
        break;
    }
    case 9: {
        bufsize_t cur = pe->getRawSize();
        pe->resize(cur + (a32 % (kMaxGrow + 1)));
        break;
    }
    case 10: {
        ExeNodeWrapper *n = dynamic_cast<ExeNodeWrapper *>(pick_wrapper(pe, a0));
        if (n && n->getEntriesCount()) {
            ExeNodeWrapper *e = n->getEntryAt(a16 % n->getEntriesCount());
            if (e && e->canAddEntry()) e->addEntry(NULL);
        }
        break;
    }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    size_t nops = data[0] % 17;
    size_t hdr = 1 + nops * kOpSize;
    if (size <= hdr) return -1;  // no PE bytes after the op script
    factory_init_once();
    ByteBuffer *buf = NULL;
    Executable *exe = NULL;
    try {
        buf = make_buffer(data + hdr, size - hdr);
        if (ExeFactory::findMatching(buf) == ExeFactory::PE) {
            exe = ExeFactory::build(buf, ExeFactory::PE);
            PEFile *pe = dynamic_cast<PEFile *>(exe);
            if (pe) {
                for (size_t i = 0; i < nops; i++) {
                    try {
                        apply_op(pe, data + 1 + i * kOpSize);
                    } catch (CustomException &) {
                    }
                }
                pe->wrap();
                // Not the ResourcesAlbum containers: after any re-wrap they hold wrappers that
                // ResourcesAlbum::clear() already deleted (a known upstream bug, found by this
                // harness on every resource-bearing seed). fuzz_pe walks them on a fresh parse.
                walk_exe(pe, false);
            }
        }
    } catch (CustomException &) {
    }
    delete exe;
    delete buf;
    return 0;
}
