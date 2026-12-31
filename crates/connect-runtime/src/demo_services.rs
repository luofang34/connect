//! Two independently metered local loopback HTTP demo services.
//! Used to prove that granting Service 1 produces strictly 0 hits on Service 2.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug)]
pub struct DemoService {
    pub name: String,
    pub addr: SocketAddr,
    hits: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl DemoService {
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for DemoService {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug)]
pub struct DemoServicePair {
    pub service_one: DemoService,
    pub service_two: DemoService,
}

impl DemoServicePair {
    pub async fn start() -> std::io::Result<Self> {
        let service_one = spawn_metered_service("status-feed", "service-1-status-ok").await?;
        let service_two =
            spawn_metered_service("private-diagnostics", "service-2-private-ok").await?;
        Ok(Self {
            service_one,
            service_two,
        })
    }
}

async fn spawn_metered_service(name: &str, payload: &'static str) -> std::io::Result<DemoService> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    let svc_name = name.to_owned();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let count = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                    let name_ref = svc_name.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let body = format!(
                            "{{\"service\":\"{name_ref}\",\"payload\":\"{payload}\",\"hits\":{count}}}"
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });

    Ok(DemoService {
        name: name.to_owned(),
        addr,
        hits,
        shutdown_tx: Some(shutdown_tx),
    })
}
