use crate::tipc_io::{Port, Stream};
use rust_libtipc::Handle;
use secret_teeproxy_ta::{
    app::{App, MutationReservation, Session},
    wire::{CREDENTIAL_DELETE, CREDENTIAL_PUT, E_BUSY, Frame, HELLO},
};
use secret_teeproxy_tipc::{
    Admission, ClientMessage, IntentResult, MutationIntent, SERVICE_NAME, Secure, ServerKey,
    accept, make_server_key, mutation_intent,
};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

const MAX_HANDSHAKES: usize = 4;
const MAX_CONNECTIONS: usize = 12;
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(5);
const HELLO_BUDGET: Duration = Duration::from_secs(5);
const INTENT_BUDGET: Duration = Duration::from_secs(5);
const SESSION_IDLE: Duration = Duration::from_secs(35);
const REPLY_BUDGET: Duration = Duration::from_secs(5);

struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    fn acquire(count: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        if count.fetch_add(1, Ordering::Relaxed) >= limit {
            count.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(count.clone()))
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SessionOwner<'a> {
    session: Arc<Mutex<Session>>,
    app: &'a App,
}

impl Drop for SessionOwner<'_> {
    fn drop(&mut self) {
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.app.close_session(&mut session);
    }
}

pub fn run(app: Arc<App>) -> io::Result<()> {
    let key = Arc::new(make_server_key()?);
    let recycle = Arc::new(AtomicBool::new(false));
    let port = Port::publish(SERVICE_NAME, recycle.clone())?;
    let connections = Arc::new(AtomicUsize::new(0));
    let handshakes = Arc::new(AtomicUsize::new(0));
    println!("LSP_TIPC_PORT_PUBLISHED name={SERVICE_NAME}");

    while !recycle.load(Ordering::Acquire) {
        let Some(handle) = port.accept()? else {
            continue;
        };
        let Some(connection) = ConnectionSlot::acquire(&connections, MAX_CONNECTIONS) else {
            continue;
        };
        let Some(handshake) = ConnectionSlot::acquire(&handshakes, MAX_HANDSHAKES) else {
            continue;
        };
        let app = app.clone();
        let key = key.clone();
        let recycle = recycle.clone();
        if let Err(error) = thread::Builder::new()
            .name("lsp-tipc".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let _connection = connection;
                let _ = run_connection(&app, &key, handle, recycle, handshake);
            })
        {
            eprintln!("LSP TIPC worker creation failed: {error}");
        }
    }
    Err(io::Error::other("TIPC handle-set cleanup requires restart"))
}

fn run_connection(
    app: &App,
    key: &ServerKey,
    handle: Handle,
    recycle: Arc<AtomicBool>,
    handshake: ConnectionSlot,
) -> io::Result<()> {
    let stream = Stream::new(handle, recycle, HANDSHAKE_BUDGET)?;
    let mut secure = accept(stream, key)?;
    drop(handshake);
    secure.io_mut().deadline(Instant::now() + REPLY_BUDGET);
    let result = match app.open_session() {
        Ok(session) => {
            let owner = SessionOwner { session, app };
            serve(&mut secure, &owner)
        }
        Err("session capacity exhausted") => secure.send_admission(Admission::Busy),
        Err(_) => secure.send_admission(Admission::Unavailable),
    };
    // The session is already closed. A TLS destructor must not wait for peer I/O.
    secure.io_mut().deadline(Instant::now());
    result
}

fn serve(secure: &mut Secure<Stream>, owner: &SessionOwner<'_>) -> io::Result<()> {
    secure.send_admission(Admission::Accepted)?;
    let mut hello = false;
    let mut pending: Option<(MutationIntent, MutationReservation, Instant)> = None;
    loop {
        let deadline = pending
            .as_ref()
            .map(|(_, _, deadline)| *deadline)
            .unwrap_or_else(|| Instant::now() + if hello { SESSION_IDLE } else { HELLO_BUDGET });
        secure.io_mut().deadline(deadline);
        let message = secure.read_client()?;
        secure.io_mut().check_open()?;

        // This guard is only accessed by this connection's worker and the App
        // timer. Release it before potentially slow response transport.
        let mut session = owner
            .session
            .lock()
            .map_err(|_| io::Error::other("LSP session unavailable"))?;
        match message {
            ClientMessage::Intent(intent) => {
                if !hello || pending.is_some() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let reply = match owner.app.reserve_mutation(
                    &session,
                    &intent.namespace,
                    &intent.credential_ref,
                    &intent.operation_id,
                ) {
                    Ok(reservation) => {
                        pending = Some((intent, reservation, Instant::now() + INTENT_BUDGET));
                        IntentResult::Accepted
                    }
                    Err(error) if error.status == E_BUSY => IntentResult::Busy,
                    Err(_) => IntentResult::Rejected,
                };
                drop(session);
                secure.io_mut().deadline(Instant::now() + REPLY_BUDGET);
                secure.send_intent_result(reply)?;
            }
            ClientMessage::Frame(bytes) => {
                let opcode = bytes
                    .get(8..10)
                    .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
                if !hello && opcode != Some(HELLO) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let reservation = take_reservation(&bytes, opcode, pending.take())?;
                let reply = owner
                    .app
                    .exchange_reserved(&bytes, &mut session, reservation)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid LSP request")
                    })?;
                if !hello {
                    hello = reply.get(48..52) == Some(&[0; 4]);
                }
                drop(session);
                secure.io_mut().deadline(Instant::now() + REPLY_BUDGET);
                secure.send_reply(&reply)?;
            }
        }
    }
}

fn take_reservation(
    bytes: &[u8],
    opcode: Option<u16>,
    pending: Option<(MutationIntent, MutationReservation, Instant)>,
) -> io::Result<Option<MutationReservation>> {
    if !matches!(opcode, Some(CREDENTIAL_PUT | CREDENTIAL_DELETE)) {
        return if pending.is_none() {
            Ok(None)
        } else {
            Err(io::ErrorKind::InvalidData.into())
        };
    }
    let (expected, reservation, deadline) = pending.ok_or(io::ErrorKind::InvalidData)?;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut frame = Frame::decode_request(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    let actual = mutation_intent(&frame);
    frame.payload.zeroize();
    if actual?.as_ref() != Some(&expected) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(reservation))
}
