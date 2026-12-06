//! HTTP/1.1 + HTTP/2 server (plain or TLS) based on hyper.
//!
//! Same execution model as actix-web, so that business code (and its
//! assumptions) remains valid:
//! * `workers(n)` threads, each with its own single-threaded tokio runtime
//!   + `LocalSet`; handler futures therefore do not need to be `Send`;
//! * the application is built once per worker via the closure
//!   passed to [`HttpServer::new`];
//! * each worker has its own listening socket per address
//!   (`SO_REUSEPORT`) and the kernel distributes connections among them; if
//!   that is not possible, a single accept thread dispatches
//!   each connection to the worker with the fewest in-flight;
//! * SIGINT/SIGTERM trigger a fast shutdown: no more `accept`, in-flight
//!   requests have at most `shutdown_timeout` to finish (2s by
//!   default, configurable in config.json), then the remaining connections
//!   (downloads, WebSocket…) are cut. A second signal exits immediately.

use super::app::{App, AppService, ServiceRequest};
use super::body::Body;
use super::extract::Payload;
use http::header::{self, HeaderValue};
use http::{Request, Response, Uri, Version};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

/// Client-side upgrade future (WebSocket), placed in the extensions of
/// the `HttpRequest` when the request asks for an `Upgrade` on an
/// HTTP/1.1 connection. A handler removes it to open a tunnel after
/// answering `101 Switching Protocols`.
pub struct ClientUpgrade(pub hyper::upgrade::OnUpgrade);

/// `:protocol` value of an extended CONNECT HTTP/2 (RFC 8441), for
/// example `websocket`, placed in the extensions of the `HttpRequest`.
pub struct ConnectProtocol(pub String);

/// Default shutdown delay: enough to finish a short request, without
/// making a restart wait behind a download or a
/// WebSocket (actix waited 30s).
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum TLS handshake delay, counted from handing over the
/// connection to the worker. actix used 3s; during a flood of
/// thousands of new connections, handshakes (RSA/ECDSA signature,
/// CPU-costly) queue up and exceeded this delay:
/// the server was cutting healthy connections ("tls handshake eof" on the
/// client). 10s gives time to absorb the peak, while cutting
/// connections that never speak.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// ─── Global shutdown signal ───────────────────────────────────────────

/// Raised when SIGINT or SIGTERM is received (signal handler). All
/// servers in the process then stop their acceptors and drain
/// their in-flight connections.
static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);
static SIGNALS: std::sync::Once = std::sync::Once::new();

/// Waits for the shutdown signal to be raised on the server
/// instance, or for a SIGINT/SIGTERM signal to be received.
async fn wait_shutdown(shutdown: &AtomicBool) {
    loop {
        if shutdown.load(Ordering::Acquire) || SIGNAL_RECEIVED.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn install_signal_handlers() {
    SIGNALS.call_once(|| {
        let fut = async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut term = match signal(SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => {
                        error!("hyper_web: cannot install SIGTERM handler: {e}");
                        return;
                    }
                };
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => info!("SIGINT received, starting graceful shutdown"),
                    _ = term.recv() => info!("SIGTERM received, starting graceful shutdown"),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                info!("Ctrl-C received, starting graceful shutdown");
            }
            SIGNAL_RECEIVED.store(true, Ordering::SeqCst);

            // Second signal during shutdown: we wait for nothing more.
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                if let Ok(mut term) = signal(SignalKind::terminate()) {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                    }
                    warn!("second signal received, exiting immediately");
                    std::process::exit(1);
                }
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(fut);
            }
            Err(_) => {
                std::thread::spawn(move || {
                    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        rt.block_on(fut);
                    }
                });
            }
        }
    });
}

// ─── Local executor for HTTP/2 ─────────────────────────────────────

#[derive(Clone, Copy, Debug)]
struct LocalExec;

impl<F> hyper::rt::Executor<F> for LocalExec
where
    F: Future + 'static,
{
    fn execute(&self, fut: F) {
        tokio::task::spawn_local(fut);
    }
}

// ─── HttpServer ──────────────────────────────────────────────────────

/// Protocol accepted on a connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnProtocol {
    /// HTTP/1.1 and HTTP/2 (h2 preface / ALPN detection).
    #[default]
    Auto,
    Http1,
    Http2,
}

/// Choice of the TLS configuration based on the SNI name of the ClientHello —
/// allows for example a different ALPN per vhost.
pub type TlsSelector = Arc<dyn Fn(Option<&str>) -> Arc<rustls::ServerConfig> + Send + Sync>;

#[derive(Clone)]
enum Tls {
    Fixed(Arc<rustls::ServerConfig>),
    BySni(TlsSelector),
}

struct Listener {
    lst: std::net::TcpListener,
    tls: Option<Tls>,
    protocol: ConnProtocol,
}

/// The three connection variants, built once per worker.
///
/// HTTP/1.1 alone goes through hyper's `http1` builder rather than
/// `auto::Builder::http1_only()`: auto's "with upgrades" variant
/// (needed for WebSocket) ignores `http1_only`/`http2_only` and
/// detects the protocol itself — an `h1` port would have accepted h2c.
struct Builders {
    auto: auto::Builder<LocalExec>,
    h1: hyper::server::conn::http1::Builder,
    h2: auto::Builder<LocalExec>,
}

#[derive(Clone)]
struct ServerOptions {
    backlog: i32,
    keep_alive: Duration,
    max_connections: usize,
    client_request_timeout: Duration,
    shutdown_timeout: Duration,
}

pub struct HttpServer<F> {
    factory: F,
    workers: usize,
    opts: ServerOptions,
    listeners: Vec<Listener>,
}

impl<F> HttpServer<F>
where
    F: Fn() -> App + Send + Clone + 'static,
{
    pub fn new(factory: F) -> Self {
        HttpServer {
            factory,
            workers: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            opts: ServerOptions {
                backlog: 4096,
                keep_alive: Duration::from_secs(5),
                max_connections: 25_000,
                client_request_timeout: Duration::from_secs(5),
                shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            },
            listeners: Vec::new(),
        }
    }

    pub fn workers(mut self, n: usize) -> Self {
        self.workers = n.max(1);
        self
    }

    /// Inactivity delay of a keep-alive connection; `0` disables
    /// keep-alive.
    pub fn keep_alive(mut self, d: Duration) -> Self {
        self.opts.keep_alive = d;
        self
    }

    /// Queue of the additional listening sockets created for
    /// each worker (`SO_REUSEPORT` mode, see [`HttpServer::run`]).
    pub fn backlog(mut self, n: u32) -> Self {
        self.opts.backlog = i32::try_from(n).unwrap_or(i32::MAX);
        self
    }

    /// Maximum simultaneous connections **per worker** (like actix).
    pub fn max_connections(mut self, n: usize) -> Self {
        self.opts.max_connections = n.max(1);
        self
    }

    /// Delay to receive the request head; `0` disables.
    pub fn client_request_timeout(mut self, d: Duration) -> Self {
        self.opts.client_request_timeout = d;
        self
    }

    /// Delay left to in-flight requests on shutdown, before cutting
    /// the remaining connections. `Duration::ZERO`: immediate cut.
    pub fn shutdown_timeout(mut self, d: Duration) -> Self {
        self.opts.shutdown_timeout = d;
        self
    }

    pub fn listen(self, lst: std::net::TcpListener) -> io::Result<Self> {
        self.listen_with(lst, None, ConnProtocol::Auto)
    }

    pub fn listen_rustls_0_23(
        self,
        lst: std::net::TcpListener,
        cfg: rustls::ServerConfig,
    ) -> io::Result<Self> {
        self.listen_with(lst, Some(Tls::Fixed(Arc::new(cfg))), ConnProtocol::Auto)
    }

    /// Plain listener limited to a protocol.
    pub fn listen_protocol(
        self,
        lst: std::net::TcpListener,
        protocol: ConnProtocol,
    ) -> io::Result<Self> {
        self.listen_with(lst, None, protocol)
    }

    /// TLS listener whose configuration is chosen by SNI name. The
    /// protocol of each connection follows the negotiated ALPN.
    pub fn listen_rustls_sni(
        self,
        lst: std::net::TcpListener,
        selector: TlsSelector,
    ) -> io::Result<Self> {
        self.listen_with(lst, Some(Tls::BySni(selector)), ConnProtocol::Auto)
    }

    fn listen_with(
        mut self,
        lst: std::net::TcpListener,
        tls: Option<Tls>,
        protocol: ConnProtocol,
    ) -> io::Result<Self> {
        lst.set_nonblocking(true)?;
        self.listeners.push(Listener { lst, tls, protocol });
        Ok(self)
    }

    pub fn bind(self, addr: impl std::net::ToSocketAddrs) -> io::Result<Self> {
        let lst = std::net::TcpListener::bind(addr)?;
        self.listen(lst)
    }

    /// Starts the acceptor and the workers immediately; the [`Server`]
    /// returned resolves when all of them have stopped.
    pub fn run(self) -> Server {
        install_signal_handlers();

        let n = self.workers;
        let load: Arc<[AtomicUsize]> = (0..n).map(|_| AtomicUsize::new(0)).collect();
        let listener_cfg: Arc<Vec<ListenerCfg>> = Arc::new(
            self.listeners
                .iter()
                .map(|l| ListenerCfg {
                    tls: l.tls.clone(),
                    protocol: l.protocol,
                })
                .collect(),
        );

        let mut done = Vec::with_capacity(n + 1);

        // Preferred mode: one listening socket per worker on each
        // address (`SO_REUSEPORT`). The kernel distributes the connections
        // among them; no passing of a connection from one thread to another.
        // This is the architecture of the Rust servers at the top of the benchmarks
        // (TechEmpower: a single-threaded runtime per core, each with its own
        // socket). Fallback to an accept thread if the
        // additional sockets cannot be created (original socket
        // without `SO_REUSEPORT`, platform without support…).
        let originals: Vec<std::net::TcpListener> =
            self.listeners.into_iter().map(|l| l.lst).collect();
        let (per_worker, originals) = match reuseport_siblings(&originals, n, self.opts.backlog) {
            Ok(siblings) => (Some(siblings), originals),
            Err(e) => {
                debug!("SO_REUSEPORT per worker unavailable ({e}); using a single accept thread");
                (None, originals)
            }
        };

        let shutdown = Arc::new(AtomicBool::new(false));
        let server_handle = ServerHandle {
            shutdown: shutdown.clone(),
        };
        if let Some(mut siblings) = per_worker {
            // Worker 0 reprend les sockets d'origine.
            let mut sets: Vec<Vec<std::net::TcpListener>> = Vec::with_capacity(n);
            sets.push(originals);
            sets.append(&mut siblings);
            for (idx, set) in sets.into_iter().enumerate() {
                let factory = self.factory.clone();
                let opts = self.opts.clone();
                let cfg = listener_cfg.clone();
                let load = load.clone();
                let shutdown_for_worker = shutdown.clone();
                let (tx, rx) = oneshot::channel::<io::Result<()>>();
                let spawned = std::thread::Builder::new()
                    .name(format!("proxyauth-worker-{idx}"))
                    .spawn(move || {
                        let res = run_worker(
                            idx,
                            factory,
                            Source::Listeners(set),
                            cfg,
                            load,
                            opts,
                            shutdown_for_worker,
                        );
                        let _ = tx.send(res);
                    });
                if let Err(e) = spawned {
                    return Server::failed(
                        e,
                        ServerHandle {
                            shutdown: shutdown.clone(),
                        },
                    );
                }
                done.push(rx);
            }
        } else {
            let mut senders = Vec::with_capacity(n);
            for idx in 0..n {
                let (conn_tx, conn_rx) = mpsc::unbounded_channel::<Conn>();
                senders.push(conn_tx);
                let factory = self.factory.clone();
                let opts = self.opts.clone();
                let cfg = listener_cfg.clone();
                let load = load.clone();
                let shutdown_for_worker = shutdown.clone();
                let (tx, rx) = oneshot::channel::<io::Result<()>>();
                let spawned = std::thread::Builder::new()
                    .name(format!("proxyauth-worker-{idx}"))
                    .spawn(move || {
                        let res = run_worker(
                            idx,
                            factory,
                            Source::Channel(conn_rx),
                            cfg,
                            load,
                            opts,
                            shutdown_for_worker,
                        );
                        let _ = tx.send(res);
                    });
                if let Err(e) = spawned {
                    return Server::failed(
                        e,
                        ServerHandle {
                            shutdown: shutdown.clone(),
                        },
                    );
                }
                done.push(rx);
            }

            // Un seul thread d'acceptation, qui confie chaque connexion au
            // worker qui en a le moins en cours.
            let max = self.opts.max_connections;
            let shutdown_for_acceptor = shutdown.clone();
            let (tx, rx) = oneshot::channel::<io::Result<()>>();
            let spawned = std::thread::Builder::new()
                .name("proxyauth-accept".to_string())
                .spawn(move || {
                    let res = run_acceptor(originals, senders, load, max, shutdown_for_acceptor);
                    let _ = tx.send(res);
                });
            if let Err(e) = spawned {
                return Server::failed(
                    e,
                    ServerHandle {
                        shutdown: shutdown.clone(),
                    },
                );
            }
            done.push(rx);
        }

        Server {
            fut: Box::pin(async move {
                let mut first_err = None;
                for rx in done {
                    match rx.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            first_err.get_or_insert(e);
                        }
                        Err(_) => {
                            first_err.get_or_insert(io::Error::other("server thread panicked"));
                        }
                    }
                }
                match first_err {
                    Some(e) => Err(e),
                    None => Ok(()),
                }
            }),
            handle: server_handle,
        }
    }
}

/// Handle to trigger the graceful shutdown of a server instance.
///
/// Cloneable (cost of an `Arc`), can be shared with the threads that
/// wait for the server to finish.
#[derive(Clone)]
pub struct ServerHandle {
    shutdown: Arc<AtomicBool>,
}

impl ServerHandle {
    /// Triggers the graceful shutdown of this server instance.
    ///
    /// The acceptors stop accepting, and each in-flight connection has
    /// at most `shutdown_timeout` to finish its request before being cut.
    /// Idempotent: called several times, it has an effect only once.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

/// Server currently running.
pub struct Server {
    fut: Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
    handle: ServerHandle,
}

impl Server {
    fn failed(e: io::Error, handle: ServerHandle) -> Self {
        Server {
            fut: Box::pin(async move { Err(e) }),
            handle,
        }
    }

    /// Returns the shutdown handle of this server instance.
    ///
    /// To be used by tests and by the supervision code: calls
    /// `ServerHandle::shutdown()` to stop the server cleanly, then
    /// waits for the `Server` future to resolve.
    pub fn handle(&self) -> &ServerHandle {
        &self.handle
    }
}

impl Server {
    /// Consume le serveur et renvoie son handle.
    ///
    /// Pratique dans les tests : `let (server_handle, server) = Server::into_parts(server);`
    pub fn into_parts(
        self,
    ) -> (
        ServerHandle,
        Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
    ) {
        (self.handle.clone(), self.fut)
    }
}

impl Future for Server {
    type Output = io::Result<()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.as_mut().poll(cx)
    }
}

// ─── Per-worker SO_REUSEPORT sockets ─────────────────────────────────

/// For each original socket, creates `workers - 1` sibling sockets
/// bound to the same address with `SO_REUSEPORT`. Result indexed by
/// worker (1..workers), each with one socket per address, in the order
/// of the original sockets.
///
/// Must be called before dropping root privileges: binding a port
/// < 1024 requires it.
fn reuseport_siblings(
    originals: &[std::net::TcpListener],
    workers: usize,
    backlog: i32,
) -> io::Result<Vec<Vec<std::net::TcpListener>>> {
    use socket2::{Domain, Protocol, SockRef, Socket, Type};

    let mut per_worker: Vec<Vec<std::net::TcpListener>> = (1..workers)
        .map(|_| Vec::with_capacity(originals.len()))
        .collect();
    if workers <= 1 {
        return Ok(per_worker);
    }
    for lst in originals {
        let sock = SockRef::from(lst);
        if !sock.reuse_port()? {
            return Err(io::Error::other(
                "listener was not created with SO_REUSEPORT",
            ));
        }
        let addr = lst.local_addr()?;
        for set in per_worker.iter_mut() {
            let domain = if addr.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            if addr.is_ipv6() {
                s.set_only_v6(sock.only_v6().unwrap_or(false))?;
            }
            s.set_reuse_address(true)?;
            s.set_reuse_port(true)?;
            // Inherited by the accepted connections on Linux.
            s.set_nodelay(true)?;
            s.set_nonblocking(true)?;
            s.bind(&addr.into())?;
            s.listen(backlog)?;
            set.push(s.into());
        }
    }
    Ok(per_worker)
}

/// Where a worker receives its connections from.
enum Source {
    /// Its own listener sockets (`SO_REUSEPORT` mode).
    Listeners(Vec<std::net::TcpListener>),
    /// The acceptor thread's channel (fallback mode).
    Channel(mpsc::UnboundedReceiver<Conn>),
}

// ─── Acceptor ────────────────────────────────────────────────────────

/// An accepted connection, being routed to a worker.
struct Conn {
    stream: std::net::TcpStream,
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    listener: usize,
}

#[derive(Clone)]
struct ListenerCfg {
    tls: Option<Tls>,
    protocol: ConnProtocol,
}

/// Picks the least-loaded worker; on equal load, round-robins so the
/// first worker is not always favored. `None` if all workers have
/// reached `max`.
fn pick_worker(load: &[AtomicUsize], start: usize, max: usize) -> Option<usize> {
    let n = load.len();
    let mut best: Option<(usize, usize)> = None;
    for k in 0..n {
        let i = (start + k) % n;
        let l = load[i].load(Ordering::Relaxed);
        if l < max && best.is_none_or(|(_, bl)| l < bl) {
            best = Some((i, l));
            if l == 0 {
                break;
            }
        }
    }
    best.map(|(i, _)| i)
}

fn run_acceptor(
    listeners: Vec<std::net::TcpListener>,
    senders: Vec<mpsc::UnboundedSender<Conn>>,
    load: Arc<[AtomicUsize]>,
    max: usize,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let senders = Arc::new(senders);
        let rr = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for (idx, l) in listeners.into_iter().enumerate() {
            let lst = tokio::net::TcpListener::from_std(l)?;
            let senders = senders.clone();
            let load = load.clone();
            let rr = rr.clone();
            tasks.push(tokio::spawn(async move {
                let local_addr = lst.local_addr().ok();
                loop {
                    // Tous les workers pleins : on cesse d'accepter (le
                    // noyau garde les connexions dans la file d'attente).
                    let worker = loop {
                        let start = rr.fetch_add(1, Ordering::Relaxed);
                        match pick_worker(&load, start, max) {
                            Some(w) => break w,
                            None => tokio::time::sleep(Duration::from_millis(5)).await,
                        }
                    };
                    let (stream, peer) = match lst.accept().await {
                        Ok(v) => v,
                        Err(e) => {
                            // EMFILE/ENFILE (no more file descriptors):
                            // wait a bit instead of busy-looping, and
                            // report it — otherwise the server just looks
                            // like it is « spinning ».
                            report_accept_error(&e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let stream = match stream.into_std() {
                        Ok(s) => s,
                        Err(e) => {
                            debug!("cannot hand connection {peer} to a worker: {e}");
                            continue;
                        }
                    };
                    load[worker].fetch_add(1, Ordering::Relaxed);
                    let conn = Conn {
                        stream,
                        peer,
                        local_addr,
                        listener: idx,
                    };

                    if senders[worker].send(conn).is_err() {
                        load[worker].fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }));
        }

        wait_shutdown(&shutdown).await;
        for t in &tasks {
            t.abort();
        }
        // The `senders` are dropped with the tasks: each worker sees its
        // channel close and switches to draining mode.
        Ok(())
    })
}

/// Journalise une erreur d'`accept()`, au plus une fois toutes les 10 s.
fn report_accept_error(e: &io::Error) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let fd_exhausted = matches!(e.raw_os_error(), Some(code) if code == 24 || code == 23);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
        return;
    }
    *last = Some(std::time::Instant::now());
    if fd_exhausted {
        warn!(
            "accept() failed: {e} — the open-files limit is exhausted, new connections are waiting in the kernel queue; raise LimitNOFILE / ulimit -n or lower max_connections"
        );
    } else {
        warn!("accept() failed: {e}");
    }
}

// ─── Worker ──────────────────────────────────────────────────────────

/// Decrements the worker's load counter when the connection ends.
struct LoadGuard {
    load: Arc<[AtomicUsize]>,
    idx: usize,
}

impl Drop for LoadGuard {
    fn drop(&mut self) {
        self.load[self.idx].fetch_sub(1, Ordering::Relaxed);
    }
}

fn run_worker<F>(
    idx: usize,
    factory: F,
    source: Source,
    listeners: Arc<Vec<ListenerCfg>>,
    load: Arc<[AtomicUsize]>,
    opts: ServerOptions,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()>
where
    F: Fn() -> App,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();

    // If the flag is already raised (shutdown triggered between `run()`
    // and this worker's startup), `wait_shutdown` returns immediately:
    // the worker starts in direct-drain mode.
    local.block_on(&rt, async move {
        let app = factory().into_service();
        let builders = Rc::new(Builders {
            auto: make_builder(&opts),
            h1: make_h1_builder(&opts),
            h2: make_builder(&opts).http2_only(),
        });
        match source {
            Source::Listeners(own) => {
                let max = opts.max_connections;
                let shutdown_for_tasks = shutdown.clone();
                let mut tasks = Vec::with_capacity(own.len());
                for (li, std_lst) in own.into_iter().enumerate() {
                    let lst = tokio::net::TcpListener::from_std(std_lst)?;
                    let cfg = listeners[li].clone();
                    let app = app.clone();
                    let builders = builders.clone();
                    let load = load.clone();
                    let shutdown_task = shutdown_for_tasks.clone();
                    tasks.push(tokio::task::spawn_local(async move {
                        let local_addr = lst.local_addr().ok();
                        loop {
                            // Full: stop accepting, the kernel keeps the
                            // connections queued in this socket's backlog.
                            while load[idx].load(Ordering::Relaxed) >= max {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            let (stream, peer) = match lst.accept().await {
                                Ok(v) => v,
                                Err(e) => {
                                    report_accept_error(&e);
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    continue;
                                }
                            };
                            let _ = stream.set_nodelay(true);
                            load[idx].fetch_add(1, Ordering::Relaxed);
                            let guard = LoadGuard {
                                load: load.clone(),
                                idx,
                            };
                            tokio::task::spawn_local(handle_connection(
                                stream,
                                ConnCtx {
                                    peer,
                                    local_addr,
                                    cfg: cfg.clone(),
                                    app: app.clone(),
                                    builders: builders.clone(),
                                    shutdown: shutdown_task.clone(),
                                },
                                guard,
                            ));
                        }
                    }));
                }
                wait_shutdown(&shutdown).await;
                for t in &tasks {
                    t.abort();
                }
            }
            Source::Channel(mut conns) => loop {
                let conn = tokio::select! {
                    c = conns.recv() => match c {
                        Some(c) => c,
                        None => break,
                    },
                    _ = wait_shutdown(&shutdown) => break,
                };
                let guard = LoadGuard {
                    load: load.clone(),
                    idx,
                };
                let stream = match tokio::net::TcpStream::from_std(conn.stream) {
                    Ok(s) => s,
                    Err(e) => {
                        debug!("worker {idx}: cannot adopt connection {}: {e}", conn.peer);
                        continue;
                    }
                };
                let cfg = listeners[conn.listener].clone();

                tokio::task::spawn_local(handle_connection(
                    stream,
                    ConnCtx {
                        peer: conn.peer,
                        local_addr: conn.local_addr,
                        cfg,
                        app: app.clone(),
                        builders: builders.clone(),
                        shutdown: shutdown.clone(),
                    },
                    guard,
                ));
            },
        }

        // Shutdown: every connection has received the signal and is
        // finishing its in-flight request (see `serve`). Wait for them
        // all to release their slot, bounded by `shutdown_timeout`.
        let deadline = tokio::time::Instant::now() + opts.shutdown_timeout;
        while load[idx].load(Ordering::Relaxed) > 0 {
            if tokio::time::Instant::now() >= deadline {
                warn!(
                    "worker {idx}: graceful shutdown timed out after {:?}, closing remaining connections",
                    opts.shutdown_timeout
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    })
}

/// Header read timeout (see `make_builder`).
fn head_timeout(opts: &ServerOptions) -> Option<Duration> {
    let t = if opts.keep_alive.is_zero() {
        opts.client_request_timeout
    } else {
        opts.keep_alive.max(opts.client_request_timeout)
    };
    (!t.is_zero()).then_some(t)
}

/// Same HTTP/1.1 settings as the `http1` part of [`make_builder`].
fn make_h1_builder(opts: &ServerOptions) -> hyper::server::conn::http1::Builder {
    let mut h1 = hyper::server::conn::http1::Builder::new();
    // No `pipeline_flush`: see `make_builder`.
    h1.timer(TokioTimer::new())
        .keep_alive(!opts.keep_alive.is_zero())
        .header_read_timeout(head_timeout(opts));
    h1
}

fn make_builder(opts: &ServerOptions) -> auto::Builder<LocalExec> {
    let mut b = auto::Builder::new(LocalExec);
    let keep_alive = !opts.keep_alive.is_zero();

    // hyper arms this timer as soon as the connection is waiting for a
    // request head, including between two keep-alive requests: it covers
    // both the `client_request_timeout` and actix's keep-alive idle
    // timeout.
    let head_timeout = if keep_alive {
        opts.keep_alive.max(opts.client_request_timeout)
    } else {
        opts.client_request_timeout
    };
    {
        let mut h1 = b.http1();
        // No `pipeline_flush(true)`: in hyper it disables the write
        // buffer limit (`can_buffer()` is always true). A streaming body
        // (large static file, backend streaming response) was then read
        // entirely into memory, as fast as the disk or backend provided it,
        // waiting for a slower client: hundreds of Mo per download. Without
        // it, hyper stops reading the body as soon as ~400 Ko are queued.
        // for sending.
        h1.timer(TokioTimer::new()).keep_alive(keep_alive);
        if head_timeout.is_zero() {
            h1.header_read_timeout(None);
        } else {
            h1.header_read_timeout(head_timeout);
        }
    }
    {
        let mut h2 = b.http2();
        // Flow-control windows: keep hyper's defaults (1 Mio per stream
        // and per connection). `adaptive_window(true)` would drop them to
        // 64 Kio at startup (the RFC value) until throughput × latency is
        // measured: worse for most clients.
        h2.timer(TokioTimer::new())
            // Extended CONNECT (RFC 8441): WebSocket over HTTP/2.
            // Advertised to the client via SETTINGS_ENABLE_CONNECT_PROTOCOL.
            .enable_connect_protocol()
            // "Rapid reset" protection (CVE-2023-44487): bounds the
            // number of streams the client can cancel before they are served.
            .max_pending_accept_reset_streams(Some(20));
        if keep_alive {
            h2.keep_alive_interval(opts.keep_alive)
                .keep_alive_timeout(Duration::from_secs(20));
        }
    }
    b
}

/// Connection context shared by the plain and TLS paths.
struct ConnCtx {
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    cfg: ListenerCfg,
    app: AppService,
    builders: Rc<Builders>,
    shutdown: Arc<AtomicBool>,
}

async fn handle_connection(stream: tokio::net::TcpStream, ctx: ConnCtx, _guard: LoadGuard) {
    let ConnCtx {
        peer,
        local_addr,
        cfg,
        app,
        builders,
        shutdown,
    } = ctx;
    let Some(tls) = cfg.tls else {
        serve(
            TokioIo::new(stream),
            ServeCtx {
                peer,
                local_addr,
                secure: false,
                app,
                builders,
                protocol: cfg.protocol,
                shutdown,
            },
        )
        .await;
        return;
    };

    let handshake = async {
        match tls {
            Tls::Fixed(c) => tokio_rustls::TlsAcceptor::from(c).accept(stream).await,
            Tls::BySni(select) => {
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await?;
                let c = select(start.client_hello().server_name());
                start.into_stream(c).await
            }
        }
    };
    let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!("TLS handshake with {peer} failed: {e}");
            return;
        }
        Err(_) => {
            debug!("TLS handshake with {peer} timed out");
            return;
        }
    };

    // The protocol follows the negotiated ALPN; without ALPN, the listener's.
    let negotiated = match tls_stream.get_ref().1.alpn_protocol() {
        Some(b"h2") => ConnProtocol::Http2,
        Some(b"http/1.1") => ConnProtocol::Http1,
        _ => cfg.protocol,
    };
    serve(
        TokioIo::new(tls_stream),
        ServeCtx {
            peer,
            local_addr,
            secure: true,
            app,
            builders,
            protocol: negotiated,
            shutdown,
        },
    )
    .await;
}

/// Shared context for [`serve`]: everything the connection needs beyond
/// the raw I/O stream.
struct ServeCtx {
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    secure: bool,
    app: AppService,
    builders: Rc<Builders>,
    protocol: ConnProtocol,
    shutdown: Arc<AtomicBool>,
}

async fn serve<I>(io: I, ctx: ServeCtx)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let ServeCtx {
        peer,
        local_addr,
        secure,
        app,
        builders,
        protocol,
        shutdown,
    } = ctx;
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let app = app.clone();
        async move { Ok::<_, Infallible>(handle(app, req, peer, local_addr, secure).await) }
    });

    // Serves the connection; on the shutdown signal, finishes the
    // in-flight request gracefully then closes.
    macro_rules! drive {
        ($conn:expr, $armed:expr) => {{
            let conn = $conn;
            tokio::pin!(conn);
            let res = tokio::select! {
                r = conn.as_mut() => r.map_err(|e| e.to_string()),
                _ = wait_shutdown($armed) => {
                    conn.as_mut().graceful_shutdown();
                    conn.await.map_err(|e| e.to_string())
                }
            };
            if let Err(e) = res {
                debug!("connection {peer} closed with error: {e}");
            }
        }};
    }

    match protocol {
        // Upgrades (WebSocket) accepted: HTTP/1.1, or auto-detection.
        ConnProtocol::Http1 => drive!(
            builders.h1.serve_connection(io, svc).with_upgrades(),
            &shutdown
        ),
        ConnProtocol::Auto => drive!(
            builders.auto.serve_connection_with_upgrades(io, svc),
            &shutdown
        ),
        // HTTP/2 seul : pas d'upgrade HTTP/1.1 possible.
        ConnProtocol::Http2 => drive!(builders.h2.serve_connection(io, svc), &shutdown),
    }
}

/// A hyper request → `ServiceRequest` → application → hyper response.
pub(crate) async fn handle(
    app: AppService,
    mut req: Request<Incoming>,
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    secure: bool,
) -> Response<Body> {
    // Upgrade request (WebSocket): keep the ability to resume the raw
    // connection if a handler accepts with a `101`.
    // HTTP/1.1: `Upgrade` header. HTTP/2: extended CONNECT (RFC 8441),
    // for which hyper provides `:protocol` and the stream upgrade.
    let connect_protocol = (req.method() == http::Method::CONNECT)
        .then(|| {
            req.extensions()
                .get::<hyper::ext::Protocol>()
                .map(|p| p.as_str().to_string())
        })
        .flatten();
    let upgrade = (req.headers().contains_key(header::UPGRADE) || connect_protocol.is_some())
        .then(|| hyper::upgrade::on(&mut req));
    let (parts, body) = req.into_parts();
    let is_head = parts.method == http::Method::HEAD;
    let mut headers = parts.headers;

    // HTTP/2 carries the host in `:authority` and the URI in absolute
    // form. Normalise everything to HTTP/1.1 form (Host + relative
    // path), the form ProxyAuth's code has always handled.
    let uri = normalize_uri(parts.uri, parts.version, &mut headers);

    let http_req = app.make_request(
        parts.method,
        uri,
        parts.version,
        headers,
        Some(peer),
        local_addr,
        secure,
    );
    if let Some(u) = upgrade {
        http_req.extensions_mut().insert(ClientUpgrade(u));
    }
    if let Some(p) = connect_protocol {
        http_req.extensions_mut().insert(ConnectProtocol(p));
    }
    // Small announced body (≤ PREREAD_MAX): read before handing over to
    // the application. A response sent without reading the body (a 429
    // from rate limiting on POST /auth, a 401…) forces hyper to close the
    // connection; if the body arrives after that close, the kernel answers
    // with a RST that can destroy the response before the client reads it
    // (SSLEOFError / ECONNRESET on the client side). Reading these few
    // bytes first avoids the close and keeps the connection reusable. Large
    // bodies stay streaming, read by the handler if it needs them.
    let small_body = http_req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|n| n > 0 && n <= PREREAD_MAX);
    let body = if small_body {
        use http_body_util::BodyExt;
        match body.collect().await {
            Ok(collected) => Body::from(collected.to_bytes()),
            Err(e) => Body::from_stream(futures_util::stream::once(async move {
                Err::<bytes::Bytes, super::body::BoxError>(Box::new(e))
            })),
        }
    } else {
        incoming_to_body(body)
    };
    let payload = Payload::new(body);
    let res = app.call(ServiceRequest::new(http_req, payload)).await;
    let mut res = res.into_response();
    if is_head {
        strip_body_for_head(&mut res);
    }
    res.into_hyper()
}

/// A HEAD response must not carry a body (RFC 9110 § 9.3.2).
///
/// In HTTP/1.1 hyper handles this alone, but not in HTTP/2: its h2 server
/// does not know the method and would send the body in DATA frames, which
/// the client treats as a protocol error (curl: code 92, "stream error in
/// the HTTP/2 framing layer"). actix-web removed it automatically; we do
/// the same here, for all protocols, while preserving (or computing)
/// `Content-Length` so that HEAD announces the same size as the matching GET.
fn strip_body_for_head(res: &mut super::response::HttpResponse) {
    let body = res.take_body();
    let status = res.status().as_u16();
    let may_have_length = !(status < 200 || status == 204 || status == 304);
    if may_have_length
        && !res.headers().contains_key(header::CONTENT_LENGTH)
        && let super::body::BodySize::Sized(n) = body.size()
    {
        res.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    // `body` (possibly a stream from the backend) is dropped here.
}

fn normalize_uri(uri: Uri, version: Version, headers: &mut http::HeaderMap) -> Uri {
    if uri.authority().is_none() {
        return uri;
    }
    if version == Version::HTTP_2
        && !headers.contains_key(header::HOST)
        && let Some(auth) = uri.authority()
        && let Ok(v) = HeaderValue::from_str(auth.as_str())
    {
        headers.insert(header::HOST, v);
    }
    match uri.path_and_query() {
        Some(pq) => Uri::builder()
            .path_and_query(pq.clone())
            .build()
            .unwrap_or(uri),
        None => Uri::from_static("/"),
    }
}

/// Maximum size of a request body read ahead (see `handle`).
const PREREAD_MAX: u64 = 64 * 1024;

pub(crate) fn incoming_to_body(body: Incoming) -> Body {
    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    let stream =
        http_body_util::BodyStream::new(body.map_err(|e| Box::new(e) as super::body::BoxError))
            .filter_map(|frame| async move {
                match frame {
                    Ok(f) => f.into_data().ok().map(Ok::<_, super::body::BoxError>),
                    Err(e) => Some(Err(e)),
                }
            });
    Body::from_stream(stream)
}
