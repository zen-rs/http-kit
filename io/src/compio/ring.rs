//! A ring's provided buffer ring (`IORING_REGISTER_PBUF_RING`), with
//! incremental buffer consumption (`IOU_PBUF_RING_INC`, Linux 6.12) where the
//! kernel accepts it.
//!
//! All buffers live in one contiguous allocation, indexed by buffer id, and
//! the ring entries live in a page-aligned anonymous mapping registered under
//! a buffer group id of its own (starting at `2`, above compio's `1`).
//!
//! On an incremental ring, completions from any socket using the group append
//! into the active buffer sequentially in CQE order. [`RecvMultiRing`]
//! therefore slices each completion's `[offset .. offset + len]` window inside
//! [`IourOpCode::push_multishot`] and [`IourOpCode::set_result`], which the
//! driver calls in CQE order as it drains the completion queue, rather than
//! when the consumer task later polls its stream.

use std::{
    cell::RefCell,
    collections::VecDeque,
    fmt, io,
    mem::MaybeUninit,
    os::fd::{AsFd as _, AsRawFd as _, RawFd},
    ptr::NonNull,
    rc::Rc,
    sync::atomic::{AtomicU16, Ordering},
    task::Poll,
    thread::ThreadId,
};

use ::compio::{
    driver::{AsSocketState as _, Decision, Extra, IourOpCode, OpEntry, PollOpCode, SharedFd},
    net::SocketWithState,
    runtime::Runtime,
};
use compio_buf::BufResult;
use io_uring::{
    opcode,
    squeue::Flags,
    types::{BufRingEntry, Fd, IOU_PBUF_RING_INC},
};
use linux_raw_sys::io_uring::{
    IORING_RECVSEND_POLL_FIRST, io_uring_buf_reg, io_uring_register_op, io_uring_sqe,
};

use super::{RecvRing, fixed::violated};
use crate::sys::unix::Identity;

/// Maximum entries the kernel accepts in a provided buffer ring
/// (`IO_RINGBUF_MAX`, `io_uring/kbuf.c`).
const MAX_ENTRIES: u16 = 1 << 15;

/// First buffer group id probed when registering a ring: `1` is compio's own
/// `BUF_GROUP`.
const FIRST_BGID: u16 = 2;

const _: () = assert!(size_of::<io_uring::squeue::Entry>() == size_of::<io_uring_sqe>());

/// A provided buffer ring registered on one thread's io_uring.
#[derive(Clone)]
pub struct ProvidedRing(Rc<ProvidedRingInner>);

struct ProvidedRingInner {
    ring_ptr: NonNull<BufRingEntry>,
    ring_bytes: usize,
    storage_ptr: NonNull<MaybeUninit<u8>>,
    storage_len: usize,
    entries: u16,
    buffer_len: u32,
    bgid: u16,
    incremental: bool,
    multishot: bool,
    thread: ThreadId,
    ring_fd: RawFd,
    ring_identity: Identity,
    state: RefCell<RingState>,
}

struct RingState {
    bufs: Box<[BufferSlot]>,
    tail: u16,
}

struct BufferSlot {
    /// Whether the kernel still holds this buffer in the ring (either untouched
    /// or, on an incremental ring, partly filled with `IORING_CQE_F_BUF_MORE`).
    in_ring: bool,
    /// Offset where the next incremental completion into this buffer starts.
    filled: u32,
    /// Live [`RecvBuf`]s pointing into this buffer.
    refs: u32,
}

impl fmt::Debug for ProvidedRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvidedRing")
            .field("bgid", &self.0.bgid)
            .field("entries", &self.0.entries)
            .field("buffer_len", &self.0.buffer_len)
            .field("incremental", &self.0.incremental)
            .finish_non_exhaustive()
    }
}

impl ProvidedRing {
    /// Maps and registers a provided buffer ring for `config` on the current
    /// thread's runtime, returning `Ok(None)` when the runtime is not on
    /// io_uring or the kernel predates provided buffer rings (before 5.19).
    pub(super) fn register(config: RecvRing) -> io::Result<Option<Self>> {
        let Some((thread, ring_fd)) = Runtime::with_current(|runtime| {
            runtime
                .driver_type()
                .is_iouring()
                .then(|| (std::thread::current().id(), runtime.as_raw_fd()))
        }) else {
            return Ok(None);
        };
        let ring_identity = Identity::of(ring_fd)?;

        let entries = config.buffers().get().min(MAX_ENTRIES).next_power_of_two();
        let buffer_len = u32::try_from(config.buffer_len().get()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive ring buffer length exceeds u32::MAX",
            )
        })?;
        let storage_len = (entries as usize)
            .checked_mul(buffer_len as usize)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "receive ring size overflows usize",
                )
            })?;

        let storage_raw = Box::into_raw(Box::<[u8]>::new_uninit_slice(storage_len));
        // SAFETY: `Box::into_raw` never returns a null pointer.
        let storage_ptr = unsafe { NonNull::new_unchecked(storage_raw.cast::<MaybeUninit<u8>>()) };
        let bufs = (0..entries)
            .map(|_| BufferSlot {
                in_ring: true,
                filled: 0,
                refs: 0,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let free_storage = || {
            // SAFETY: `storage_ptr` came from `Box::into_raw` with length
            // `storage_len` and was not registered with the kernel.
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    storage_ptr.as_ptr(),
                    storage_len,
                )));
            }
        };

        let ring_bytes = (entries as usize) * size_of::<BufRingEntry>();
        // SAFETY: anonymous private mapping, page-aligned as io_uring requires.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ring_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let error = io::Error::last_os_error();
            free_storage();
            return Err(error);
        }
        let ring_ptr =
            NonNull::new(mapped.cast::<BufRingEntry>()).expect("a mapping is not at address 0");

        let mut bgid = FIRST_BGID;
        let mut want_inc = config.incremental();
        let (bgid, incremental) = loop {
            let flags = if want_inc {
                IOU_PBUF_RING_INC as u16
            } else {
                0
            };
            // SAFETY: `ring_ptr` is page-aligned and valid for `entries`
            // entries until unregistered in `Drop` or when the ring closes.
            match unsafe {
                register_pbuf_ring(ring_fd, ring_ptr.as_ptr() as u64, entries, bgid, flags)
            } {
                Ok(()) => break (bgid, want_inc),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    let Some(next) = bgid.checked_add(1) else {
                        // SAFETY: registration never succeeded, so nothing holds `ring_ptr`.
                        unsafe { libc::munmap(ring_ptr.as_ptr().cast(), ring_bytes) };
                        free_storage();
                        return Err(e);
                    };
                    bgid = next;
                }
                Err(e) if want_inc && e.raw_os_error() == Some(libc::EINVAL) => {
                    // Kernels before Linux 6.12 reject `IOU_PBUF_RING_INC`
                    // with `EINVAL`; retry on the same `bgid` without it.
                    want_inc = false;
                }
                Err(e) if !want_inc && e.raw_os_error() == Some(libc::EINVAL) => {
                    // Kernels before Linux 5.19 reject `IORING_REGISTER_PBUF_RING`.
                    // SAFETY: registration failed, so nothing holds `ring_ptr`.
                    unsafe { libc::munmap(ring_ptr.as_ptr().cast(), ring_bytes) };
                    free_storage();
                    return Ok(None);
                }
                Err(e) => {
                    // SAFETY: registration failed, so nothing holds `ring_ptr`.
                    unsafe { libc::munmap(ring_ptr.as_ptr().cast(), ring_bytes) };
                    free_storage();
                    return Err(e);
                }
            }
        };

        for bid in 0..entries {
            // SAFETY: `(bid as usize) * (buffer_len as usize)` lies within
            // `storage_len`, `bid < entries` lies within `ring_ptr`, and the
            // mutable reference to the entry ends before `tail` is written.
            unsafe {
                let addr = storage_ptr
                    .as_ptr()
                    .add((bid as usize) * (buffer_len as usize)) as u64;
                let entry = &mut *ring_ptr.as_ptr().add(bid as usize);
                entry.set_addr(addr);
                entry.set_len(buffer_len);
                entry.set_bid(bid);
            }
        }
        // SAFETY: `ring_ptr` is page-aligned and entries `0..entries` are
        // initialized above.
        unsafe {
            (*BufRingEntry::tail(ring_ptr.as_ptr()).cast::<AtomicU16>())
                .store(entries, Ordering::Release);
        }

        let multishot = incremental || is_kernel_at_least_6_0();

        Ok(Some(Self(Rc::new(ProvidedRingInner {
            ring_ptr,
            ring_bytes,
            storage_ptr,
            storage_len,
            entries,
            buffer_len,
            bgid,
            incremental,
            multishot,
            thread,
            ring_fd,
            ring_identity,
            state: RefCell::new(RingState {
                bufs,
                tail: entries,
            }),
        }))))
    }

    /// Whether the kernel consumes this ring's buffers incrementally
    /// (`IOU_PBUF_RING_INC`).
    pub(super) fn is_incremental(&self) -> bool {
        self.0.incremental
    }

    /// The ring for a stream being made on the current runtime.
    pub(super) fn for_stream(&self) -> Option<Self> {
        if self.is_current_ring() {
            return Some(self.clone());
        }
        violated("a stream made from a ring's Compio on another ring");
        None
    }

    fn is_current_ring(&self) -> bool {
        self.0.thread == std::thread::current().id()
            && Runtime::try_with_current(|runtime| runtime.as_raw_fd() == self.0.ring_fd)
                .unwrap_or(false)
            && Identity::of(self.0.ring_fd).is_ok_and(|now| now == self.0.ring_identity)
    }

    fn bgid(&self) -> u16 {
        self.0.bgid
    }

    fn is_multishot(&self) -> bool {
        self.0.multishot
    }

    /// Slices or reclaims the buffer affected by one CQE, in CQE completion
    /// order.
    fn record_cqe(&self, res: &io::Result<usize>, extra: &Extra, lent: &LentQueue) {
        match *res {
            Ok(len) if len > 0 => {
                let item = self.lend(len, extra);
                lent.borrow_mut().push_back(item);
            }
            Ok(_) | Err(_) => {
                if let Ok(bid) = extra.buffer_id()
                    && !extra.buffer_more().unwrap_or(false)
                {
                    self.reclaim_empty(bid);
                }
            }
        }
    }

    fn lend(&self, len: usize, extra: &Extra) -> io::Result<RecvBuf> {
        let bid = extra.buffer_id()?;
        let more = extra.buffer_more()?;
        let buffer_len = self.0.buffer_len;
        let mut state = self.0.state.borrow_mut();
        let Some(slot) = state.bufs.get_mut(bid as usize) else {
            violated("completion named a buffer id outside the receive ring");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "completion buffer id out of range",
            ));
        };
        if !slot.in_ring {
            violated("completion named a buffer that was not in the receive ring");
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "completion buffer not in ring",
            ));
        }

        let (offset, slice_len) = if self.0.incremental {
            let offset = slot.filled as usize;
            let avail = (buffer_len as usize).saturating_sub(offset);
            if len > avail {
                violated("incremental completion wrote past the end of its ring buffer");
            }
            let slice_len = len.min(avail);
            slot.filled += slice_len as u32;
            if !more {
                slot.in_ring = false;
            }
            (offset, slice_len)
        } else {
            if len > buffer_len as usize {
                violated("completion wrote past the end of its ring buffer");
            }
            let slice_len = len.min(buffer_len as usize);
            slot.in_ring = false;
            (0, slice_len)
        };
        slot.refs += 1;

        let base_offset = (bid as usize) * (buffer_len as usize) + offset;
        // SAFETY: `base_offset + slice_len <= storage_len`, and `storage_ptr`
        // stays valid for the lifetime of `ProvidedRing`.
        let ptr = unsafe {
            NonNull::new_unchecked(self.0.storage_ptr.as_ptr().add(base_offset).cast::<u8>())
        };
        Ok(RecvBuf {
            ring: self.clone(),
            ptr,
            len: slice_len as u32,
            start: 0,
            bid,
        })
    }

    /// Reclaims a buffer the kernel retired on an empty or failed completion
    /// (`len == 0` or `Err`, carrying `IORING_CQE_F_BUFFER` without
    /// `IORING_CQE_F_BUF_MORE`).
    fn reclaim_empty(&self, bid: u16) {
        let mut state = self.0.state.borrow_mut();
        let Some(slot) = state.bufs.get_mut(bid as usize) else {
            return;
        };
        if !slot.in_ring {
            return;
        }
        slot.in_ring = false;
        if slot.refs == 0 {
            self.0.recycle(&mut state, bid);
        }
    }

    fn release_ref(&self, bid: u16) {
        let mut state = self.0.state.borrow_mut();
        let slot = &mut state.bufs[bid as usize];
        slot.refs -= 1;
        if slot.refs == 0 && !slot.in_ring {
            self.0.recycle(&mut state, bid);
        }
    }
}

impl ProvidedRingInner {
    fn recycle(&self, state: &mut RingState, bid: u16) {
        let slot = &mut state.bufs[bid as usize];
        slot.filled = 0;
        slot.in_ring = true;

        let idx = (state.tail % self.entries) as usize;
        // SAFETY: `(bid as usize) * (self.buffer_len as usize)` is within
        // `self.storage_len`, `idx < self.entries` is within `self.ring_ptr`,
        // and the mutable borrow of the entry ends before `tail` is updated.
        unsafe {
            let addr = self
                .storage_ptr
                .as_ptr()
                .add((bid as usize) * (self.buffer_len as usize)) as u64;
            let entry = &mut *self.ring_ptr.as_ptr().add(idx);
            entry.set_addr(addr);
            entry.set_len(self.buffer_len);
            entry.set_bid(bid);
        }
        state.tail = state.tail.wrapping_add(1);
        // SAFETY: `self.ring_ptr` is page-aligned and valid while `self` lives.
        unsafe {
            (*BufRingEntry::tail(self.ring_ptr.as_ptr()).cast::<AtomicU16>())
                .store(state.tail, Ordering::Release);
        }
    }
}

impl Drop for ProvidedRingInner {
    fn drop(&mut self) {
        if Identity::of(self.ring_fd).is_ok_and(|now| now == self.ring_identity) {
            let _ = unregister_pbuf_ring(self.ring_fd, self.bgid);
        }
        // SAFETY: no operation on `self.bgid` is in flight (`RecvMultiRing`
        // keeps `ProvidedRing` alive), and `self.bgid` has been unregistered
        // if the ring is still open.
        unsafe {
            libc::munmap(self.ring_ptr.as_ptr().cast(), self.ring_bytes);
        }
        // SAFETY: `self.storage_ptr` came from `Box::into_raw` with length
        // `self.storage_len`, the ring no longer references it, and no
        // `RecvBuf` exists (`RecvBuf` keeps `ProvidedRing` alive).
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                self.storage_ptr.as_ptr(),
                self.storage_len,
            )));
        }
    }
}

/// Bytes a multishot receive put in a buffer of the receive ring, lent to
/// the reader by [`ReadOwned`](crate::ReadOwned). Dropping it releases them,
/// handing the buffer back to the ring unless the kernel still fills it or
/// other bytes lent out of it are held, so a reader holds it only as long as
/// it needs the bytes.
pub struct RecvBuf {
    ring: ProvidedRing,
    ptr: NonNull<u8>,
    len: u32,
    start: u32,
    bid: u16,
}

impl RecvBuf {
    pub(super) fn advance(&mut self, n: usize) {
        debug_assert!(n <= self.len());
        self.start += n as u32;
    }
}

impl std::ops::Deref for RecvBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        let rem = (self.len - self.start) as usize;
        // SAFETY: the kernel initialized `self.len` bytes starting at
        // `self.ptr` before posting the CQE, `self.start <= self.len`, and
        // `self.ring` keeps the backing allocation alive and prevents this
        // range from being reused until every `RecvBuf` into the buffer drops.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(self.start as usize), rem) }
    }
}

impl fmt::Debug for RecvBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvBuf")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl Drop for RecvBuf {
    fn drop(&mut self) {
        self.ring.release_ref(self.bid);
    }
}

/// Queue of CQE-sliced buffers shared between [`RecvMultiRing`] and its
/// stream consumer.
pub(super) type LentQueue = Rc<RefCell<VecDeque<io::Result<RecvBuf>>>>;

/// Multishot receive (`IORING_OP_RECV` with `IORING_RECV_MULTISHOT` and
/// `IOSQE_BUFFER_SELECT`) into a [`ProvidedRing`].
pub(super) struct RecvMultiRing {
    fd: SharedFd<SocketWithState>,
    ring: ProvidedRing,
    lent: LentQueue,
    multishots: VecDeque<BufResult<usize, Extra>>,
}

impl RecvMultiRing {
    pub(super) fn new(fd: SharedFd<SocketWithState>, ring: ProvidedRing, lent: LentQueue) -> Self {
        Self {
            fd,
            ring,
            lent,
            multishots: VecDeque::new(),
        }
    }

    fn single_entry(&self) -> io_uring::squeue::Entry {
        opcode::Recv::new(Fd(self.fd.as_fd().as_raw_fd()), std::ptr::null_mut(), 0)
            .buf_group(self.ring.bgid())
            .build()
            .flags(Flags::BUFFER_SELECT)
    }
}

fn set_recv_poll_first(mut entry: io_uring::squeue::Entry) -> io_uring::squeue::Entry {
    let sqe = (&raw mut entry).cast::<io_uring_sqe>();
    // SAFETY: `Entry` is layout-identical to `io_uring_sqe` (asserted above),
    // and `ProvidedRing` only registers on Linux >= 5.19 where
    // `IORING_RECVSEND_POLL_FIRST` is supported.
    unsafe {
        (*sqe).ioprio |= IORING_RECVSEND_POLL_FIRST as u16;
    }
    entry
}

fn unsupported_ring() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "provided buffer rings are only supported on io_uring",
    )
}

// SAFETY: `self.fd` and `self.ring` keep the socket and buffer group alive for
// the entire duration of the operation in the ring.
unsafe impl IourOpCode for RecvMultiRing {
    type Control = ();

    fn create_entry(&mut self, (): &mut ()) -> OpEntry {
        let mut entry = if self.ring.is_multishot() {
            opcode::RecvMulti::new(Fd(self.fd.as_fd().as_raw_fd()), self.ring.bgid()).build()
        } else {
            self.single_entry()
        };
        if self.fd.recv_poll_first() {
            entry = set_recv_poll_first(entry);
        }
        entry.into()
    }

    fn create_entry_fallback(&mut self, (): &mut ()) -> OpEntry {
        let mut entry = self.single_entry();
        if self.fd.recv_poll_first() {
            entry = set_recv_poll_first(entry);
        }
        entry.into()
    }

    unsafe fn push_multishot(&mut self, (): &mut (), res: io::Result<usize>, extra: Extra) {
        extra.update_socket_state(&self.fd);
        self.ring.record_cqe(&res, &extra, &self.lent);
        self.multishots.push_back(BufResult(res, extra));
    }

    fn pop_multishot(&mut self, (): &mut ()) -> Option<BufResult<usize, Extra>> {
        self.multishots.pop_front()
    }

    unsafe fn set_result(&mut self, (): &mut (), res: &io::Result<usize>, extra: &Extra) {
        extra.update_socket_state(&self.fd);
        self.ring.record_cqe(res, extra, &self.lent);
    }
}

// SAFETY: nothing is submitted; `ProvidedRing` is only created on io_uring.
unsafe impl PollOpCode for RecvMultiRing {
    type Control = ();

    fn pre_submit(&mut self, (): &mut ()) -> io::Result<Decision> {
        Err(unsupported_ring())
    }

    fn operate(&mut self, (): &mut ()) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(unsupported_ring()))
    }
}

/// Registers a provided buffer ring (`IORING_REGISTER_PBUF_RING`).
///
/// # Safety
///
/// `ring_addr` must point to a page-aligned mapping of `ring_entries`
/// [`BufRingEntry`] items that stays mapped until `bgid` is unregistered or
/// `ring_fd` is closed.
unsafe fn register_pbuf_ring(
    ring_fd: RawFd,
    ring_addr: u64,
    ring_entries: u16,
    bgid: u16,
    flags: u16,
) -> io::Result<()> {
    let reg = io_uring_buf_reg {
        ring_addr,
        ring_entries: u32::from(ring_entries),
        bgid,
        flags,
        resv: [0; 3],
    };
    // SAFETY: `reg` is a valid `io_uring_buf_reg` and the caller upholds the
    // lifetime of `ring_addr`.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_io_uring_register,
            ring_fd as libc::c_long,
            (io_uring_register_op::IORING_REGISTER_PBUF_RING as u32) as libc::c_long,
            (&raw const reg) as libc::c_long,
            1 as libc::c_long,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn unregister_pbuf_ring(ring_fd: RawFd, bgid: u16) -> io::Result<()> {
    let reg = io_uring_buf_reg {
        ring_addr: 0,
        ring_entries: 0,
        bgid,
        flags: 0,
        resv: [0; 3],
    };
    // SAFETY: `reg` is a valid `io_uring_buf_reg` naming `bgid`.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_io_uring_register,
            ring_fd as libc::c_long,
            (io_uring_register_op::IORING_UNREGISTER_PBUF_RING as u32) as libc::c_long,
            (&raw const reg) as libc::c_long,
            1 as libc::c_long,
        )
    };
    if ret >= 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn is_kernel_at_least_6_0() -> bool {
    let mut uts = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: `uts` is valid for `uname` to populate.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `uname` succeeded, so `release` is a NUL-terminated C string.
    let release = unsafe { std::ffi::CStr::from_ptr((*uts.as_ptr()).release.as_ptr()) };
    let Ok(release) = release.to_str() else {
        return false;
    };
    release
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .is_some_and(|major| major >= 6)
}
