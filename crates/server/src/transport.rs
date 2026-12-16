//! UDP and TCP listeners. Each request runs on its own task; concurrency is
//! bounded so overload degrades by dropping work instead of exhausting
//! memory.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use oakdns_proto::header::HEADER_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::handler::{Handler, Transport};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Vec<SocketAddr>,
    /// In-flight UDP queries; excess datagrams are dropped.
    pub max_concurrent_queries: usize,
    /// Open TCP connections; excess connections are closed immediately.
    pub max_tcp_connections: usize,
    /// How long an idle TCP connection is kept open (RFC 7766).
    pub tcp_idle_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: vec!["127.0.0.1:2053".parse().expect("valid address")],
            max_concurrent_queries: 4096,
            max_tcp_connections: 512,
            tcp_idle_timeout: Duration::from_secs(10),
        }
    }
}

pub struct Server {
    config: ServerConfig,
    handler: Arc<Handler>,
    udp: Vec<Arc<UdpSocket>>,
    tcp: Vec<TcpListener>,
}

impl Server {
    /// Binds UDP and TCP on every listen address. With port 0, TCP is bound
    /// to the same port the OS picked for UDP.
    pub async fn bind(config: ServerConfig, handler: Arc<Handler>) -> io::Result<Server> {
        let mut udp = Vec::new();
        let mut tcp = Vec::new();
        for addr in &config.listen {
            let socket = UdpSocket::bind(addr).await?;
            let actual = socket.local_addr()?;
            tcp.push(TcpListener::bind(actual).await?);
            udp.push(Arc::new(socket));
        }
        Ok(Server {
            config,
            handler,
            udp,
            tcp,
        })
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.udp
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    pub fn handler(&self) -> &Arc<Handler> {
        &self.handler
    }

    /// Serves until `shutdown` completes.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let mut tasks = JoinSet::new();
        let queries = Arc::new(Semaphore::new(self.config.max_concurrent_queries));
        let connections = Arc::new(Semaphore::new(self.config.max_tcp_connections));

        for socket in self.udp {
            tracing::info!(addr = %socket.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening on UDP");
            tasks.spawn(serve_udp(socket, self.handler.clone(), queries.clone()));
        }
        for listener in self.tcp {
            tracing::info!(addr = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening on TCP");
            tasks.spawn(serve_tcp(
                listener,
                self.handler.clone(),
                connections.clone(),
                self.config.tcp_idle_timeout,
            ));
        }

        shutdown.await;
        tracing::info!("shutting down");
        tasks.shutdown().await;
    }
}

async fn serve_udp(socket: Arc<UdpSocket>, handler: Arc<Handler>, limit: Arc<Semaphore>) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                // e.g. ICMP port unreachable surfacing on some platforms.
                tracing::debug!(error = %e, "UDP receive error");
                continue;
            }
        };
        if len < HEADER_LEN {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "query limit reached, dropping UDP query");
            continue;
        };
        let data = buf[..len].to_vec();
        let socket = socket.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(resp) = handler.handle(&data, peer.ip(), Transport::Udp).await
                && let Err(e) = socket.send_to(&resp, peer).await
            {
                tracing::debug!(%peer, error = %e, "UDP send failed");
            }
        });
    }
}

async fn serve_tcp(
    listener: TcpListener,
    handler: Arc<Handler>,
    limit: Arc<Semaphore>,
    idle: Duration,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "TCP accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "connection limit reached, closing TCP connection");
            continue;
        };
        tokio::spawn(serve_connection(
            stream,
            peer,
            handler.clone(),
            idle,
            permit,
        ));
    }
}

/// Serves length-prefixed queries on one connection until it goes idle.
async fn serve_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    handler: Arc<Handler>,
    idle: Duration,
    _permit: OwnedSemaphorePermit,
) {
    loop {
        let len = match timeout(idle, stream.read_u16()).await {
            Ok(Ok(len)) => len as usize,
            _ => return,
        };
        if len < HEADER_LEN {
            return;
        }
        let mut buf = vec![0u8; len];
        if !matches!(timeout(idle, stream.read_exact(&mut buf)).await, Ok(Ok(_))) {
            return;
        }
        let Some(resp) = handler.handle(&buf, peer.ip(), Transport::Tcp).await else {
            continue;
        };
        let mut framed = Vec::with_capacity(resp.len() + 2);
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        if !matches!(timeout(idle, stream.write_all(&framed)).await, Ok(Ok(_))) {
            return;
        }
    }
}
