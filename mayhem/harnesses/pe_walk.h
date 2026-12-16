// Shared helpers for the bearparser harnesses: parse a PE/MZ image with ExeFactory exactly
// like bearcommander's main.cpp does, then walk every wrapper the library builds.
#pragma once
#include <bearparser/bearparser.h>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

// Bounds on how much of the (possibly huge, attacker-sized) wrapper trees we visit per input,
// so one input stays fast. They bound the harness's walk only, never the library's parsing.
static const size_t kMaxFields = 128;
static const size_t kMaxEntries = 256;
static const int kMaxDepth = 6;
// Total wrapper nodes visited per input (entries multiply per level, so per-level caps alone
// would let one input visit 256^depth nodes). Reset by walk_exe for every input.
static const size_t kMaxNodes = 512;
static size_t g_nodes_left = kMaxNodes;

static inline void walk_wrapper(ExeElementWrapper *w, int depth) {
    if (!w || depth > kMaxDepth || g_nodes_left == 0) return;
    g_nodes_left--;
    w->getName();
    w->getOffset();
    w->getContentSize();
    size_t fc = w->getFieldsCount();
    if (fc > kMaxFields) fc = kMaxFields;
    for (size_t f = 0; f < fc; f++) {
        w->getFieldName(f);
        bool ok = false;
        w->getNumValue(f, FIELD_NONE, &ok);
        w->translateFieldContent(f);
        w->getFieldOffset(f);
        w->getFieldSize(f);
        w->getWrappedValue(f);
    }
    ExeNodeWrapper *n = dynamic_cast<ExeNodeWrapper *>(w);
    if (!n) return;
    size_t ec = n->getEntriesCount();
    if (ec > kMaxEntries) ec = kMaxEntries;
    for (size_t e = 0; e < ec; e++) walk_wrapper(n->getEntryAt(e), depth + 1);
}

static inline void walk_exe(Executable *exe, bool walk_album = true) {
    if (!exe) return;
    g_nodes_left = kMaxNodes;
    offset_t ep = exe->getEntryPoint();
    exe->getImageSize();
    exe->getMappedSize(Executable::RAW);
    exe->getMappedSize(Executable::RVA);
    exe->convertAddr(ep, Executable::RVA, Executable::RAW);
    exe->convertAddr(ep, Executable::RVA, Executable::VA);
    exe->convertAddr(ep, Executable::RAW, Executable::RVA);
    exe->convertAddr(ep, Executable::RAW, Executable::RAW);
    exe->convertAddr(ep, Executable::VA, Executable::RVA);
    exe->toRaw(ep, Executable::RVA);

    MappedExe *m = dynamic_cast<MappedExe *>(exe);
    if (m) {
        size_t wc = m->wrappersCount();
        for (size_t i = 0; i < wc && i < 64; i++) walk_wrapper(m->getWrapper(i), 0);
    }
    PEFile *pe = dynamic_cast<PEFile *>(exe);
    if (!pe) return;
    size_t sc = pe->getSectionsCount();
    for (size_t i = 0; i < sc && i < kMaxEntries; i++) {
        SectionHdrWrapper *s = pe->getSecHdr(i);
        if (!s) continue;
        s->getContentSize(Executable::RAW, true);
        s->getContentSize(Executable::RVA, true);
        s->getContentSize(Executable::RAW, false);
        s->getContentSize(Executable::RVA, false);
        offset_t so = s->getContentOffset(Executable::RAW, true);
        pe->convertAddr(so, Executable::RAW, Executable::RVA);
        pe->convertAddr(so, Executable::RAW, Executable::RAW);
    }
    ResourcesAlbum *album = walk_album ? pe->getResourcesAlbum() : NULL;
    if (album) {
        std::vector<pe::resource_type> types = album->getResourceTypes();
        for (size_t t = 0; t < types.size() && t < 64; t++) {
            ResourcesContainer *c = album->getResourcesOfType(types[t]);
            if (!c) continue;
            for (size_t i = 0; i < c->count() && i < kMaxEntries; i++) walk_wrapper(c->getWrapperAt(i), 0);
        }
    }
    PEFile::computeChecksum(pe->getContent(), pe->getContentSize(), pe->peOptHdrOffset() + 0x40);
}

// Like bearcommander main.cpp: copy the file into a ByteBuffer of at least 0x200 bytes.
static inline ByteBuffer *make_buffer(const uint8_t *data, size_t size) {
    ByteBuffer src((BYTE *)data, size);
    size_t alloc = size < 0x200 ? 0x200 : size;
    return new ByteBuffer(&src, 0, alloc);
}

// ExeFactory keeps its builders in a static map: create them once (read-only afterwards).
static inline void factory_init_once() {
    static bool once = (ExeFactory::init(), atexit(ExeFactory::destroy), true);
    (void)once;
}
