use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::num::NonZeroU8;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use asyncband::semaphore::Semaphore;
use asyncband::shutdown::{self, Shutdown, ShutdownWatch};
use snell_protocol::KDF_MAX_QUEUED;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Runtime};
use tokio::task::{LocalSet, spawn_local};
use tracing::{Instrument, debug, info, warn};

use crate::client::handle_client;
use crate::kdf::KdfLimiter;
use crate::platform::AcceptLoop;
use crate::replay::ReplayCache;
use crate::server::{SERVER_MAX_HANDSHAKES, handle_server};
use crate::{ClientConfig, ReusePool, ServerConfig, SessionError, bind_listener};

const MAX_SESSIONS: usize = 65_536;
const DRAIN: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub enum Endpoint {
    Server(ServerConfig),
    Client(ClientConfig),
}

struct Shared {
    kdf: KdfLimiter,
    replay: ReplayCache,
    handshakes: Arc<Semaphore>,
    udp_controls: Semaphore,
    sessions: Arc<Semaphore>,
    next_id: AtomicU64,
    stop: ShutdownWatch,
}

struct StopOnExit(Shutdown);
impl Drop for StopOnExit {
    fn drop(&mut self) {
        self.0.request_shutdown();
    }
}

fn runtime(inflight: usize) -> io::Result<Runtime> {
    Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(inflight)
        .build()
}

impl Shared {
    fn new(endpoint: &Endpoint, kdf: KdfLimiter, stop: ShutdownWatch) -> Self {
        let controls = match endpoint {
            Endpoint::Client(c) => c.udp.limits.max_controls,
            Endpoint::Server(_) => 0,
        };
        Self {
            kdf,
            replay: ReplayCache::new(),
            handshakes: Arc::new(Semaphore::new(SERVER_MAX_HANDSHAKES)),
            udp_controls: Semaphore::new(controls),
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            next_id: AtomicU64::new(1),
            stop,
        }
    }
}

pub fn run_workers(mut endpoint: Endpoint, workers: NonZeroU8) -> Result<(), SessionError> {
    let workers = usize::from(workers.get());
    let addr = match &mut endpoint {
        Endpoint::Server(c) => c.listen,
        Endpoint::Client(c) => {
            c.pool = c.pool.as_ref().map(ReusePool::for_workers);
            c.listen
        }
    };
    let inflight = KdfLimiter::parallelism();
    // Keep DNS blocking work off the process-wide key derivation pool.
    let kdf_pool = Builder::new_current_thread()
        .max_blocking_threads(inflight)
        .thread_name("snell-kdf")
        .build()?;
    let main = runtime(inflight)?;
    let listener = {
        let _entered = main.enter();
        bind_listener(addr)?.into_std()?
    };
    let (stop, guard) = shutdown::new();
    let kdf = KdfLimiter::with_limits(kdf_pool.handle().clone(), inflight, KDF_MAX_QUEUED);
    let shared = Arc::new(Shared::new(&endpoint, kdf, guard.into_watch()));
    thread::scope(|scope| {
        let _stop_on_error = StopOnExit(stop.clone());
        let mut threads = Vec::with_capacity(workers - 1);
        for index in 1..workers {
            let socket = listener.try_clone()?;
            let role = endpoint.clone();
            let common = Arc::clone(&shared);
            let exit = StopOnExit(stop.clone());
            let child = thread::Builder::new()
                .name(format!("snell-{index}"))
                .spawn_scoped(scope, move || {
                    let rt = runtime(inflight)?;
                    serve(&rt, socket, role, common, index, exit)
                })?;
            threads.push(child);
        }
        info!(listen = %listener.local_addr()?, workers, "workers started");
        let mut result = serve(&main, listener, endpoint, shared, 0, StopOnExit(stop));
        for child in threads {
            let status = child
                .join()
                .map_err(|_| io::Error::other("worker panicked"))?;
            result = result.and(status);
        }
        result
    })
}

pub(crate) async fn serve_on(
    listener: TcpListener,
    endpoint: Endpoint,
    shutdown: impl Future<Output = ()>,
) -> Result<(), SessionError> {
    let socket = listener.into_std()?;
    let (stop, guard) = shutdown::new();
    let exit = StopOnExit(stop);
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    // A LocalSet must stay on one thread even if the caller migrates between polls.
    let mut worker = tokio::task::spawn_blocking(move || {
        let _dispatch = tracing::dispatcher::set_default(&dispatch);
        let inflight = KdfLimiter::parallelism();
        let rt = runtime(inflight)?;
        let kdf = KdfLimiter::with_limits(rt.handle().clone(), inflight, KDF_MAX_QUEUED);
        let shared = Arc::new(Shared::new(&endpoint, kdf, guard.into_watch()));
        rt.block_on(run_local(socket, endpoint, shared, 0, None))
    });
    let result = tokio::select! {
        result = &mut worker => result,
        _ = shutdown => {
            drop(exit);
            worker.await
        }
    };
    result.map_err(io::Error::other)?
}

fn serve(
    rt: &Runtime,
    socket: StdListener,
    endpoint: Endpoint,
    shared: Arc<Shared>,
    index: usize,
    exit: StopOnExit,
) -> Result<(), SessionError> {
    rt.block_on(run_local(socket, endpoint, shared, index, Some(exit)))
}

async fn run_local(
    socket: StdListener,
    endpoint: Endpoint,
    shared: Arc<Shared>,
    index: usize,
    exit: Option<StopOnExit>,
) -> Result<(), SessionError> {
    let local = LocalSet::new();
    let listener = TcpListener::from_std(socket)?;
    let result = local
        .run_until(async {
            let stop = shared.stop.clone();
            tokio::select! {
                biased;
                _ = stop.shutdown_requested() => Ok(()),
                signal = tokio::signal::ctrl_c(), if exit.is_some() && index == 0 => Ok(signal?),
                status = accept(listener, endpoint, shared, index) => status,
            }
        })
        .await;
    drop(exit);
    if tokio::time::timeout(DRAIN, local).await.is_err() {
        warn!(index, "session drain timed out");
    }
    result
}

async fn accept(
    listener: TcpListener,
    endpoint: Endpoint,
    shared: Arc<Shared>,
    index: usize,
) -> Result<(), SessionError> {
    let admit = |peer: SocketAddr| {
        let slot = Arc::clone(&shared.sessions).try_acquire_owned(1)?;
        let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
        let span = tracing::info_span!("session", id, peer = %peer, worker = index);
        Some((slot, span))
    };
    match endpoint {
        Endpoint::Server(config) => {
            let state = Rc::new((config, Arc::clone(&shared)));
            listen(listener, None, |stream, peer| {
                let Some((slot, span)) = admit(peer) else {
                    return;
                };
                let Some(permit) = Arc::clone(&shared.handshakes).try_acquire_owned(1) else {
                    return;
                };
                let state = Rc::clone(&state);
                spawn_local(
                    async move {
                        let _slot = slot;
                        let (config, shared) = &*state;
                        finish(
                            handle_server(stream, config, &shared.kdf, &shared.replay, permit)
                                .await,
                        );
                    }
                    .instrument(span),
                );
            })
            .await
        }
        Endpoint::Client(config) => {
            let state = Rc::new((config, Arc::clone(&shared)));
            listen(listener, state.0.pool.as_ref(), |stream, peer| {
                let Some((slot, span)) = admit(peer) else {
                    return;
                };
                let state = Rc::clone(&state);
                spawn_local(
                    async move {
                        let _slot = slot;
                        let (config, shared) = &*state;
                        finish(
                            handle_client(stream, config, &shared.kdf, &shared.udp_controls).await,
                        );
                    }
                    .instrument(span),
                );
            })
            .await
        }
    }
}

async fn listen(
    listener: TcpListener,
    pool: Option<&ReusePool>,
    mut dispatch: impl FnMut(TcpStream, SocketAddr),
) -> Result<(), SessionError> {
    let incoming = async {
        let mut accept = AcceptLoop::new(&listener);
        loop {
            let (stream, peer) = accept.next().await?;
            dispatch(stream, peer);
        }
    };
    let Some(pool) = pool else {
        return incoming.await;
    };
    let maintenance = async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            pool.expire();
        }
    };
    tokio::select! {
        result = incoming => result,
        result = maintenance => result,
    }
}

fn finish(result: Result<(), SessionError>) {
    match result {
        Ok(()) => debug!("session finished"),
        Err(error) if error.is_peer_closed() => debug!(%error, "session closed by peer"),
        Err(error) => warn!(%error, "session terminated with unexpected error"),
    }
}
