use rust_libtipc::{
    Handle, Handler, PortCfg, RawHandleSet, TipcError,
    tipc_types_sys::err::{ERR_NOT_ENOUGH_BUFFER, Error},
    types::{IPC_HANDLE_POLL_ERROR, IPC_HANDLE_POLL_HUP, IPC_HANDLE_POLL_READY, TipcUuid},
};
use secret_teeproxy_tipc::CHUNK_MAX;
use std::{
    ffi::{c_int, c_void},
    io::{self, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

// This SDK release exposes the owned Handle, raw handle-set and message APIs.
// The port_create/accept calls inside the published SDK are crate-private.
// Match rust-libtipc 0.3.1 src/syscall/{numbers,xkernel}.rs here and keep
// the raw ABI confined to these two operations.
const SYS_TIPC_PORT_CREATE: libc::c_long = 584 + 0x10;
const SYS_TIPC_ACCEPT: libc::c_long = 584 + 0x12;
// Host writes are limited to CHUNK_MAX. The bridge can present a larger RX
// event, so admit up to the 8 KiB reference channel cap for inbound messages.
const MAX_RX_MESSAGE: usize = 8192;

unsafe extern "C" {
    fn tipc_send1(channel: c_int, data: *const c_void, length: usize) -> c_int;
}

fn tipc_error(error: TipcError) -> io::Error {
    let kind = match error {
        TipcError::SystemError(Error::TimedOut) => io::ErrorKind::TimedOut,
        TipcError::SystemError(Error::NoMsg | Error::NotReady) => io::ErrorKind::WouldBlock,
        TipcError::ChannelClosed
        | TipcError::SystemError(Error::NotConnected | Error::ChannelClosed) => {
            io::ErrorKind::BrokenPipe
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

fn take_handle(result: libc::c_long) -> io::Result<Handle> {
    if result == -1 {
        return Err(tipc_error(TipcError::from_uapi(-libc::c_long::from(
            io::Error::last_os_error().raw_os_error().unwrap_or(1),
        ))));
    }
    let handle =
        i32::try_from(result).map_err(|_| io::Error::other("invalid TIPC handle from kernel"))?;
    Handle::from_raw(handle).map_err(tipc_error)
}

// The SDK registration retains a cookie Arc until HSET_DEL. The cookie does
// not own the descriptor: even a failed unregister cannot defer fd closure.
struct Cookie(i32);

impl Handler for Cookie {
    fn get_raw_fd_id(&self) -> i32 {
        self.0
    }
}

struct WatchedHandle {
    events: RawHandleSet<Cookie>,
    cookie: Arc<Cookie>,
    handle: Handle,
    recycle: Arc<AtomicBool>,
}

impl WatchedHandle {
    fn new(handle: Handle, recycle: Arc<AtomicBool>) -> io::Result<Self> {
        let events = RawHandleSet::new().map_err(tipc_error)?;
        let cookie = Arc::new(Cookie(handle.as_raw_fd()));
        events.register(cookie.clone()).map_err(tipc_error)?;
        Ok(Self {
            events,
            cookie,
            handle,
            recycle,
        })
    }

    fn wait(&self, timeout_ms: u32) -> io::Result<u32> {
        match self.events.wait(Some(timeout_ms)) {
            Ok((_, events)) => Ok(events),
            Err(TipcError::SystemError(Error::TimedOut)) => Ok(0),
            Err(error) => Err(tipc_error(error)),
        }
    }
}

impl Drop for WatchedHandle {
    fn drop(&mut self) {
        if let Err(error) = self.events.remove(self.cookie.clone()) {
            eprintln!("LSP TIPC handle-set unregister failed: {error}");
            self.recycle.store(true, Ordering::Release);
        }
    }
}

pub struct Port {
    watch: WatchedHandle,
}

impl Port {
    pub fn publish(name: &str, recycle: Arc<AtomicBool>) -> io::Result<Self> {
        let config = PortCfg::new(name)
            .map_err(tipc_error)?
            .allow_ns_connect()
            .msg_queue_len(4)
            .msg_max_size(MAX_RX_MESSAGE as u32);
        // SAFETY: The name is a live C string and all other arguments are
        // scalar fields of the published TIPC port-create ABI.
        let result = unsafe {
            libc::syscall(
                SYS_TIPC_PORT_CREATE,
                config.get_path().as_ptr(),
                config.get_msg_queue_len(),
                config.get_msg_max_size(),
                config.get_flags(),
            )
        };
        Ok(Self {
            watch: WatchedHandle::new(take_handle(result)?, recycle)?,
        })
    }

    pub fn accept(&self) -> io::Result<Option<Handle>> {
        let events = self.watch.wait(100)?;
        if events & (IPC_HANDLE_POLL_HUP | IPC_HANDLE_POLL_ERROR) != 0 {
            return Err(io::Error::other("TIPC listener unavailable"));
        }
        if events & IPC_HANDLE_POLL_READY == 0 {
            return Ok(None);
        }
        let mut peer = TipcUuid::from_bytes(&[0; 16]);
        // SAFETY: The port's sole owner holds a live descriptor throughout
        // accept. The kernel writes a UUID into the live, writable SDK type.
        let result = unsafe {
            libc::syscall(
                SYS_TIPC_ACCEPT,
                self.watch.handle.as_raw_fd(),
                &mut peer as *mut TipcUuid,
            )
        };
        let channel = match take_handle(result) {
            Ok(channel) => channel,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::BrokenPipe =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // The bridge is an NS peer. This is a class check, not APK identity.
        Ok((peer.to_bytes() == [0; 16]).then_some(channel))
    }
}

/// A single connection owner converts message slots into an ordered stream.
/// No SDK callback or shared event loop waits on a connection's I/O.
pub struct Stream {
    watch: WatchedHandle,
    deadline: Instant,
    fragment: [u8; MAX_RX_MESSAGE],
    position: usize,
    length: usize,
}

impl Stream {
    pub fn new(handle: Handle, recycle: Arc<AtomicBool>, budget: Duration) -> io::Result<Self> {
        Ok(Self {
            watch: WatchedHandle::new(handle, recycle)?,
            deadline: Instant::now() + budget,
            fragment: [0; MAX_RX_MESSAGE],
            position: 0,
            length: 0,
        })
    }

    pub fn deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(remaining)
    }

    fn check_events(events: u32) -> io::Result<()> {
        if events & (IPC_HANDLE_POLL_HUP | IPC_HANDLE_POLL_ERROR) != 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    pub fn check_open(&self) -> io::Result<()> {
        self.remaining()?;
        // Discard queued input when HUP is already visible. A credential
        // mutation dispatched earlier keeps its reservation in the storage queue.
        Self::check_events(self.watch.wait(0)?)
    }

    fn refill(&mut self) -> io::Result<()> {
        loop {
            self.check_open()?;
            match self
                .watch
                .handle
                .try_recv_vectored(&mut [&mut self.fragment], &mut [])
            {
                Ok((length, 0)) if length > 0 => {
                    self.position = 0;
                    self.length = length;
                    return Ok(());
                }
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                Err(TipcError::SystemError(Error::NoMsg)) => {
                    let ms = (self.remaining()?.as_millis().max(1)).min(u128::from(u32::MAX - 1));
                    Self::check_events(self.watch.wait(ms as u32)?)?;
                }
                Err(error) => return Err(tipc_error(error)),
            }
        }
    }
}

impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.check_open()?;
        if self.position == self.length {
            self.refill()?;
        }
        let length = bytes.len().min(self.length - self.position);
        bytes[..length].copy_from_slice(&self.fragment[self.position..self.position + length]);
        self.position += length;
        Ok(length)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = bytes.len().min(CHUNK_MAX);
        loop {
            self.check_open()?;
            // SAFETY: The connection owner retains this handle and bytes are
            // readable for length. The SDK C entry does exactly one send.
            let sent =
                unsafe { tipc_send1(self.watch.handle.as_raw_fd(), bytes.as_ptr().cast(), length) };
            match sent {
                sent if sent == length as c_int => return Ok(length),
                ERR_NOT_ENOUGH_BUFFER => {
                    // A readable event may be pending while writing. A short
                    // bounded retry avoids spinning on that unrelated event.
                    thread::sleep(self.remaining()?.min(Duration::from_millis(2)));
                }
                sent if sent < 0 => return Err(tipc_error(TipcError::from_uapi(sent.into()))),
                _ => return Err(io::Error::other("short TIPC message send")),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_open()
    }
}
