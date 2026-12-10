//! The TCP listener, owned here instead of by IronRDP so that a peer which
//! goes quiet cannot hold the server.
//!
//! IronRDP negotiates and serves one connection at a time and waits on its
//! socket without a deadline. Two kinds of silent peer therefore block every
//! later login until the process is restarted:
//!
//! - a session whose network path died or whose client stopped reading: the
//!   kernel keeps retransmitting for many minutes while the server sits in a
//!   write. `TCP_USER_TIMEOUT` and keepalive make the kernel fail that socket
//!   after [`STALL_TIMEOUT`], which ends the session through IronRDP's
//!   ordinary error path.
//! - a connection that is opened and never speaks. An RDP client always sends
//!   first, so a connection is handed to IronRDP only once it has bytes to
//!   read, and dropped if it stays silent for [`FIRST_BYTE_TIMEOUT`].
//!
//! Not covered: a reachable peer that starts the handshake and then stops.
//! It has spoken and it answers keepalives, so only IronRDP can time it out.
//! IronRDP does so for candidates under `ConnectionPolicy::Preempt`
//! (configured credentials); under `Queue` (PAM or no authentication) such a
//! peer still blocks later logins.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ironrdp_server::{ConnectionSource, IncomingConnection, TransportTls};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

const LISTENER_BACKLOG: u32 = 1024;

/// How long unacknowledged output, a closed receive window, or an idle peer
/// that stopped answering keepalives may last before the kernel fails the
/// socket. Long enough to ride out a Wi-Fi roam or a relay switch.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle time before the first keepalive probe, and the gap between probes.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
const KEEPALIVE_PROBES: libc::c_int = 3;

/// How long an accepted connection may stay silent before it is dropped.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

/// Connections allowed to wait for their first byte at once. Further ones
/// stay in the listen backlog until a slot frees.
const MAX_SILENT_CONNECTIONS: usize = 64;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
struct Limits {
    stall_timeout: Duration,
    first_byte_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            stall_timeout: STALL_TIMEOUT,
            first_byte_timeout: FIRST_BYTE_TIMEOUT,
        }
    }
}

pub(super) struct TcpSource {
    ready: mpsc::Receiver<(TcpStream, SocketAddr)>,
    local_addr: SocketAddr,
    acceptor: JoinHandle<()>,
}

impl TcpSource {
    /// Must be called inside the Tokio runtime that will serve connections.
    pub(super) fn bind(addr: SocketAddr) -> Result<Self> {
        Self::bind_with(addr, Limits::default())
    }

    fn bind_with(addr: SocketAddr, limits: Limits) -> Result<Self> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .context("failed to create the listening socket")?;
        socket
            .set_reuseaddr(true)
            .context("failed to set SO_REUSEADDR")?;
        socket
            .bind(addr)
            .with_context(|| format!("failed to bind {addr}"))?;
        let listener = socket
            .listen(LISTENER_BACKLOG)
            .with_context(|| format!("failed to listen on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to read the listening address")?;

        // Capacity 1: a connection that has spoken waits here, or in its own
        // task, until the server asks for it. Neither is lost on cancellation.
        let (ready_tx, ready) = mpsc::channel(1);
        let acceptor = tokio::spawn(accept_loop(listener, ready_tx, limits));
        Ok(Self {
            ready,
            local_addr,
            acceptor,
        })
    }

    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for TcpSource {
    fn drop(&mut self) {
        // Dropping the loop drops its JoinSet, which aborts the waiting tasks.
        self.acceptor.abort();
    }
}

#[async_trait::async_trait]
impl ConnectionSource for TcpSource {
    type Stream = TcpStream;

    async fn accept(&mut self) -> std::io::Result<Option<IncomingConnection<TcpStream>>> {
        let Some((stream, peer)) = self.ready.recv().await else {
            return Ok(None);
        };
        let mut incoming = IncomingConnection::new(stream, TransportTls::Managed, Some(peer));
        if let Ok(local_addr) = incoming.stream.local_addr() {
            incoming = incoming.with_local_addr(local_addr);
        }
        Ok(Some(incoming))
    }
}

async fn accept_loop(
    listener: TcpListener,
    ready: mpsc::Sender<(TcpStream, SocketAddr)>,
    limits: Limits,
) {
    let slots = Arc::new(Semaphore::new(MAX_SILENT_CONNECTIONS));
    let mut waiting = JoinSet::new();
    loop {
        let slot = tokio::select! {
            slot = Arc::clone(&slots).acquire_owned() => match slot {
                Ok(slot) => slot,
                Err(_) => return,
            },
            Some(_) = waiting.join_next() => continue,
        };
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "Failed to accept a connection");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            },
            Some(_) = waiting.join_next() => continue,
        };
        if let Err(failed) = configure_stream(&stream, limits.stall_timeout) {
            tracing::warn!(%peer, %failed, "Could not set every socket option; latency or stall detection may suffer on this connection");
        }
        let ready = ready.clone();
        waiting.spawn(async move {
            let _slot = slot;
            match tokio::time::timeout(limits.first_byte_timeout, stream.readable()).await {
                Ok(Ok(())) => {
                    let _ = ready.send((stream, peer)).await;
                }
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "Connection failed before sending anything");
                }
                Err(_) => {
                    tracing::info!(%peer, "Dropping a connection that sent nothing");
                }
            }
        });
    }
}

/// Applies every option even when one fails, so that a refused `TCP_NODELAY`
/// cannot leave a connection without stall detection. Returns what failed.
fn configure_stream(stream: &TcpStream, stall_timeout: Duration) -> Result<(), String> {
    let fd = stream.as_raw_fd();
    let seconds = |duration: Duration| duration.as_secs().clamp(1, i32::MAX as u64) as libc::c_int;
    let stall_ms = stall_timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
    let tcp = libc::IPPROTO_TCP;
    let results = [
        // RDP output is small writes the peer is waiting on; see IronRDP's
        // own TCP source, which this replaces.
        ("TCP_NODELAY", stream.set_nodelay(true)),
        (
            "SO_KEEPALIVE",
            set_option(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        ),
        (
            "TCP_KEEPIDLE",
            set_option(fd, tcp, libc::TCP_KEEPIDLE, seconds(KEEPALIVE_IDLE)),
        ),
        (
            "TCP_KEEPINTVL",
            set_option(fd, tcp, libc::TCP_KEEPINTVL, seconds(KEEPALIVE_INTERVAL)),
        ),
        (
            "TCP_KEEPCNT",
            set_option(fd, tcp, libc::TCP_KEEPCNT, KEEPALIVE_PROBES),
        ),
        (
            "TCP_USER_TIMEOUT",
            set_option(fd, tcp, libc::TCP_USER_TIMEOUT, stall_ms),
        ),
    ];
    let failed: Vec<String> = results
        .into_iter()
        .filter_map(|(name, result)| result.err().map(|error| format!("{name}: {error}")))
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

fn set_option(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: `value` outlives the call and its size is passed alongside it;
    // `fd` is a socket the caller holds open.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;

    fn source(limits: Limits) -> TcpSource {
        TcpSource::bind_with((Ipv4Addr::LOCALHOST, 0).into(), limits).expect("bind")
    }

    fn option(stream: &TcpStream, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `value` and `len` are valid for the call and sized to match.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                level,
                name,
                std::ptr::from_mut(&mut value).cast(),
                &mut len,
            )
        };
        assert_eq!(result, 0, "getsockopt failed");
        value
    }

    #[tokio::test]
    async fn accepted_connections_carry_every_stall_option() {
        let mut source = source(Limits::default());
        let mut client = TcpStream::connect(source.local_addr()).await.unwrap();
        client.write_all(&[3]).await.unwrap();
        let stream = source.accept().await.unwrap().expect("open").stream;

        assert!(stream.nodelay().unwrap());
        assert_eq!(option(&stream, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(option(&stream, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 10);
        assert_eq!(option(&stream, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 5);
        assert_eq!(option(&stream, libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 3);
        assert_eq!(
            option(&stream, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
            30_000
        );
    }

    #[tokio::test]
    async fn silent_connections_do_not_delay_one_that_speaks() {
        let mut source = source(Limits {
            first_byte_timeout: Duration::from_secs(30),
            ..Limits::default()
        });
        let addr = source.local_addr();

        let _silent_a = TcpStream::connect(addr).await.unwrap();
        let _silent_b = TcpStream::connect(addr).await.unwrap();
        let mut speaker = TcpStream::connect(addr).await.unwrap();
        speaker.write_all(&[3]).await.unwrap();

        let accepted = tokio::time::timeout(Duration::from_secs(5), source.accept())
            .await
            .expect("the speaking connection must not wait behind silent ones")
            .unwrap()
            .expect("source is open");
        assert_eq!(
            accepted.stream.peer_addr().unwrap(),
            speaker.local_addr().unwrap()
        );
    }

    #[tokio::test]
    async fn a_connection_that_never_speaks_is_dropped() {
        let mut source = source(Limits {
            first_byte_timeout: Duration::from_millis(200),
            ..Limits::default()
        });
        let silent = TcpStream::connect(source.local_addr()).await.unwrap();

        // The server closing it is what the client observes as end of stream.
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                silent.readable().await.unwrap();
                match silent.try_read(&mut byte) {
                    Ok(0) => return,
                    Ok(_) => panic!("server sent data to a silent connection"),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "a silent connection must be closed");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), source.accept())
                .await
                .is_err(),
            "a silent connection must never reach the server"
        );
    }

    #[tokio::test]
    async fn a_peer_that_stops_reading_fails_the_write_instead_of_holding_it() {
        let mut source = source(Limits {
            stall_timeout: Duration::from_secs(1),
            ..Limits::default()
        });
        let mut client = TcpStream::connect(source.local_addr()).await.unwrap();
        client.write_all(&[3]).await.unwrap();
        let mut server = source.accept().await.unwrap().expect("open").stream;

        // The client stays connected but never reads, as a frozen or
        // unreachable RDP client does while the server keeps sending frames.
        let chunk = vec![0u8; 256 * 1024];
        let stalled = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Err(error) = server.write_all(&chunk).await {
                    return error;
                }
            }
        })
        .await
        .expect("a stalled write must fail once the stall timeout passes");
        assert_eq!(stalled.kind(), std::io::ErrorKind::TimedOut);
        drop(client);
    }
}
