//! Minimal, spec-compliant, self-hostable open-source reference `layr0-relay` server.
//!
//! Speaks the Layr0 Wire v2 HTTP relay protocol authenticated with RFC 9421 ML-DSA-65
//! (`sig2`) signatures verified against live `did:webvh` v1.0 logs, backed by a durable
//! zero-knowledge SQLite store (WAL mode).

pub mod auth;
pub mod client;
pub mod config;
pub mod did_resolver;
pub mod error;
pub mod http;
pub mod rate_limit;
pub mod store;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};

use crate::config::RelayConfig;
use crate::did_resolver::DidResolver;
use crate::error::RelayError;
use crate::http::{build_router, AppState};
use crate::rate_limit::{ConcurrentPollLimiter, SenderRateLimiter};
use crate::store::RelayStore;

/// Async I/O wrapper enforcing bounded per-operation read and write inactivity timeouts
/// so stalled readers/writers are closed promptly instead of holding memory or sockets (R2-P1-B).
struct TimeoutIo<S> {
    inner: S,
    timeout: Duration,
    read_waiting: bool,
    read_deadline: Pin<Box<Sleep>>,
    write_waiting: bool,
    write_deadline: Pin<Box<Sleep>>,
}

impl<S> TimeoutIo<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        let far = Instant::now() + timeout;
        Self {
            inner,
            timeout,
            read_waiting: false,
            read_deadline: Box::pin(tokio::time::sleep_until(far)),
            write_waiting: false,
            write_deadline: Box::pin(tokio::time::sleep_until(far)),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimeoutIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(res) => {
                this.read_waiting = false;
                Poll::Ready(res)
            }
            Poll::Pending => {
                if !this.read_waiting {
                    this.read_waiting = true;
                    this.read_deadline
                        .as_mut()
                        .reset(Instant::now() + this.timeout);
                }
                if this.read_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection read timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimeoutIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                this.write_waiting = false;
                Poll::Ready(res)
            }
            Poll::Pending => {
                if !this.write_waiting {
                    this.write_waiting = true;
                    this.write_deadline
                        .as_mut()
                        .reset(Instant::now() + this.timeout);
                }
                if this.write_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection write timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                this.write_waiting = false;
                Poll::Ready(res)
            }
            Poll::Pending => {
                if !this.write_waiting {
                    this.write_waiting = true;
                    this.write_deadline
                        .as_mut()
                        .reset(Instant::now() + this.timeout);
                }
                if this.write_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection flush timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Ready(res) => {
                this.write_waiting = false;
                Poll::Ready(res)
            }
            Poll::Pending => {
                if !this.write_waiting {
                    this.write_waiting = true;
                    this.write_deadline
                        .as_mut()
                        .reset(Instant::now() + this.timeout);
                }
                if this.write_deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection shutdown timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

/// Running `layr0-relay` server handle with Slowloris timeouts, stalled-reader eviction,
/// and bounded graceful shutdown.
pub struct RelayServer {
    local_addr: SocketAddr,
    state: AppState,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<Result<(), io::Error>>,
    sweeper_task: JoinHandle<()>,
}

impl RelayServer {
    /// Validate `config`, open the SQLite store, bind a TCP listener, and start serving.
    pub async fn start(config: RelayConfig) -> Result<Self, RelayError> {
        layr0_sdk::install_pq_tls_provider();
        config.validate().map_err(RelayError::BadRequest)?;

        if config.allow_insecure_local_did {
            tracing::warn!(
                "allow_insecure_local_did is ENABLED — plaintext loopback did:webvh resolution is permitted (dev/test ONLY)"
            );
        }

        let store = RelayStore::open(&config.db_path)?;
        let did_resolver = DidResolver::new(
            config.did_cache_capacity,
            config.did_cache_max_bytes,
            config.did_cache_ttl_secs,
            config.did_semaphore_timeout,
            config.allow_insecure_local_did,
            Arc::clone(&config.clock),
        );
        let send_rate_limiter = SenderRateLimiter::new(config.max_sends_per_minute);
        let read_rate_limiter = SenderRateLimiter::new(config.max_reads_per_minute);
        let ack_rate_limiter = SenderRateLimiter::new(config.max_acks_per_minute);
        let poll_limiter = ConcurrentPollLimiter::new(config.max_concurrent_polls_per_did);

        let state = AppState {
            config: Arc::new(config),
            store,
            did_resolver,
            send_rate_limiter,
            read_rate_limiter,
            ack_rate_limiter,
            poll_limiter,
        };

        let listener = TcpListener::bind(state.config.bind)
            .await
            .map_err(|e| RelayError::Internal(format!("bind {}: {e}", state.config.bind)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RelayError::Internal(format!("local_addr: {e}")))?;

        let router = build_router(state.clone());
        let (shutdown_tx, mut server_shutdown_rx) = watch::channel(false);
        let mut sweeper_shutdown_rx = shutdown_tx.subscribe();

        let header_timeout = state.config.http_header_timeout;
        let io_timeout = state.config.http_io_timeout;
        let drain_timeout = state.config.shutdown_drain_timeout;
        let conn_semaphore = Arc::new(Semaphore::new(state.config.max_connections));

        let server_task = tokio::spawn(async move {
            let graceful = GracefulShutdown::new();
            let mut http_builder = http1::Builder::new();
            http_builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .keep_alive(true);

            loop {
                let accept_res = tokio::select! {
                    res = listener.accept() => Some(res),
                    _ = async {
                        while !*server_shutdown_rx.borrow() {
                            if server_shutdown_rx.changed().await.is_err() {
                                break;
                            }
                        }
                    } => None,
                };

                let Some(accept_res) = accept_res else {
                    break;
                };

                let (stream, _peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };

                let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                    tracing::warn!(
                        "max_connections limit reached; dropping inbound TCP connection"
                    );
                    drop(stream);
                    continue;
                };

                let io = TokioIo::new(TimeoutIo::new(stream, io_timeout));
                let svc = TowerToHyperService::new(router.clone());
                let conn = http_builder.serve_connection(io, svc);
                let watched = graceful.watch(conn);

                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = watched.await {
                        tracing::debug!(error = %err, "HTTP connection closed");
                    }
                });
            }

            if tokio::time::timeout(drain_timeout, graceful.shutdown())
                .await
                .is_err()
            {
                tracing::warn!(
                    drain_timeout_ms = drain_timeout.as_millis() as u64,
                    "graceful shutdown drain timeout elapsed; forcing close"
                );
            }
            Ok(())
        });

        let sweep_store = state.store.clone();
        let sweep_clock = Arc::clone(&state.config.clock);
        let sweep_interval = Duration::from_secs(state.config.sweep_interval_secs.max(1));
        let sweeper_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sweep_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let stop = tokio::select! {
                    _ = ticker.tick() => false,
                    res = sweeper_shutdown_rx.changed() => {
                        res.is_err() || *sweeper_shutdown_rx.borrow()
                    }
                };
                if stop {
                    break;
                }
                let now = sweep_clock.now_unix_secs();
                match sweep_store.purge_expired(now).await {
                    Ok((msgs, nonces)) if msgs > 0 || nonces > 0 => {
                        tracing::debug!(msgs, nonces, "purged expired relay rows");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "background expiry sweep failed");
                    }
                }
            }
        });

        tracing::info!(
            addr = %local_addr,
            db = %state.config.db_path,
            max_payload_bytes = state.config.max_payload_bytes,
            max_inbox_depth = state.config.max_inbox_depth,
            max_total_messages = state.config.max_total_messages,
            max_total_bytes = state.config.max_total_bytes,
            max_sender_bytes = state.config.max_sender_bytes,
            max_sends_per_minute = state.config.max_sends_per_minute,
            max_reads_per_minute = state.config.max_reads_per_minute,
            message_ttl_secs = state.config.message_ttl_secs,
            allowlist_size = state.config.allowlist.len(),
            "layr0-relay listening"
        );

        Ok(Self {
            local_addr,
            state,
            shutdown_tx,
            server_task,
            sweeper_task,
        })
    }

    /// Return the bound TCP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the base `http://<addr>` URL of the running relay.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Access the shared [`AppState`] (useful for cache diagnostics or invalidation in tests).
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// Signal graceful shutdown and wait for the HTTP server and background sweeper to exit.
    pub async fn shutdown(self) -> Result<(), io::Error> {
        let _ = self.shutdown_tx.send(true);
        let _ = self.sweeper_task.await;
        match self.server_task.await {
            Ok(res) => res,
            Err(join_err) => Err(io::Error::other(format!(
                "server task join error: {join_err}"
            ))),
        }
    }
}
