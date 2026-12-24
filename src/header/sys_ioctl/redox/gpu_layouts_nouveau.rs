// The generic/nouveau render-node layout tables, in the format of gpu_layouts.rs. This segment is a copy of
// the daemon side (base: drivers/graphics/drm-render/src/generic.rs, nouveau/render/nouveau_layouts.rs); the
// sync check (base: drivers/graphics/i915d/tools/check-layout-sync.sh) compares the part from the marker line to
// the closing "];". Included by gpu.rs, which provides Count, Layout, Ptr, p and l.
/// sizeof(struct drm_nouveau_sync): flags, handle, timeline_value. No nested pointers.
const SYNC: usize = 16;
/// sizeof(struct drm_nouveau_vm_bind_op).
const VM_BIND_OP: usize = 40;
/// sizeof(struct drm_nouveau_exec_push).
const EXEC_PUSH: usize = 16;

pub const LAYOUTS: &[Layout] = &[
    l(0x40, 16, &[]),  // GETPARAM { param, pad, value }: both are immediates
    l(0x42, 88, &[]),  // CHANNEL_ALLOC (kernel-managed channel; no pointers)
    l(0x43, 4, &[]),   // CHANNEL_FREE
    l(0x50, 16, &[]),  // VM_INIT { kernel_managed_addr, kernel_managed_size }
    // VM_BIND { op_count@0, flags@4, wait_count@8, sig_count@12, wait_ptr@16, sig_ptr@24, op_ptr@32 }
    l(
        0x51,
        40,
        &[
            p(16, Count::U32At(8), SYNC, &[]),
            p(24, Count::U32At(12), SYNC, &[]),
            p(32, Count::U32At(0), VM_BIND_OP, &[]),
        ],
    ),
    // EXEC { channel@0, push_count@4, wait_count@8, sig_count@12, wait_ptr@16, sig_ptr@24, push_ptr@32 }
    l(
        0x52,
        40,
        &[
            p(16, Count::U32At(8), SYNC, &[]),
            p(24, Count::U32At(12), SYNC, &[]),
            p(32, Count::U32At(4), EXEC_PUSH, &[]),
        ],
    ),
    l(0x53, 48, &[]),  // GET_ZCULL_INFO
    l(0x80, 48, &[]),  // GEM_NEW { info (40), channel_hint, align }
    l(0x82, 8, &[]),   // GEM_CPU_PREP (blocks: needs a worker, see the comments file)
    l(0x83, 4, &[]),   // GEM_CPU_FINI
    l(0x84, 40, &[]),  // GEM_INFO (map_handle = the mmap offset)
];
