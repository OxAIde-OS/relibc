// The generic/nouveau render-node layout tables, in the format of gpu_layouts.rs. This segment is a copy of
// the daemon side (base: drivers/graphics/drm-render/src/generic.rs, nouveau/render/nouveau_layouts.rs); the
// sync check (base: drivers/graphics/i915d/tools/check-layout-sync.sh) compares the part from the marker line to
// the closing "];". Included by gpu.rs, which provides Count, Layout, Ptr, p and l.
pub const LAYOUTS: &[Layout] = &[
    // DRM core
    // VERSION: name/date/desc buffers with their lengths in front
    l(0x00, 64, &[p(24, Count::U64At(16), 1, &[]), p(40, Count::U64At(32), 1, &[]), p(56, Count::U64At(48), 1, &[])]),
    l(0x09, 8, &[]),  // GEM_CLOSE
    l(0x0c, 16, &[]), // GET_CAP
    l(0x0d, 16, &[]), // SET_CLIENT_CAP
    // syncobj
    l(0xbf, 8, &[]), // SYNCOBJ_CREATE { handle, flags }
    l(0xc0, 8, &[]), // SYNCOBJ_DESTROY { handle, pad }
    // SYNCOBJ_WAIT { handles*, timeout_nsec, count_handles@16, flags, first_signaled, pad [, deadline_nsec] }
    l(0xc3, 32, &[p(0, Count::U32At(16), 4, &[])]),
    l(0xc3, 40, &[p(0, Count::U32At(16), 4, &[])]),
    l(0xc4, 16, &[p(0, Count::U32At(8), 4, &[])]), // SYNCOBJ_RESET { handles*, count_handles, pad }
    l(0xc5, 16, &[p(0, Count::U32At(8), 4, &[])]), // SYNCOBJ_SIGNAL
    // SYNCOBJ_TIMELINE_WAIT { handles*, points*, timeout_nsec, count_handles@24, flags, first_signaled, pad [, deadline_nsec] }
    l(0xca, 40, &[p(0, Count::U32At(24), 4, &[]), p(8, Count::U32At(24), 8, &[])]),
    l(0xca, 48, &[p(0, Count::U32At(24), 4, &[]), p(8, Count::U32At(24), 8, &[])]),
    // SYNCOBJ_QUERY / TIMELINE_SIGNAL { handles*, points*, count_handles@16, flags }
    l(0xcb, 24, &[p(0, Count::U32At(16), 4, &[]), p(8, Count::U32At(16), 8, &[])]),
    l(0xcc, 32, &[]), // SYNCOBJ_TRANSFER { src_handle, dst_handle, src_point, dst_point, flags, pad }
    l(0xcd, 24, &[p(0, Count::U32At(16), 4, &[]), p(8, Count::U32At(16), 8, &[])]),
];
