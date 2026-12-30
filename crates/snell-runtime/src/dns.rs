use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use asyncband::semaphore::Semaphore;
use asyncband::singleflight::Group;
use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::error::SessionError;

const DNS_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
pub struct DnsResolver {
    slots: Arc<Semaphore>,
    pending: Arc<Group<String, SocketAddr>>,
}

impl DnsResolver {
    pub(crate) fn new(max_inflight: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max_inflight)),
            pending: Arc::new(Group::new()),
        }
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr, SessionError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let query = self.pending.try_work(host.to_owned(), async || {
            let permit = Arc::clone(&self.slots).acquire_owned(1).await;
            let host = host.to_owned();
            // System lookups outlive cancelled callers, so the task must hold the permit.
            tokio::spawn(async move {
                let _permit = permit;
                lookup_host((host, 0))
                    .await?
                    .min_by_key(SocketAddr::is_ipv6)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address found"))
            })
            .await
            .map_err(io::Error::other)?
        });
        let mut addr = timeout(DNS_TIMEOUT, query)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns query timed out"))??;
        addr.set_port(port);
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::time::advance;

    #[tokio::test]
    async fn concurrent_ports_share_one_system_lookup() {
        let dns = DnsResolver::new(2);
        let (first, second, ()) = tokio::join!(
            biased;
            dns.resolve("localhost", 53),
            dns.resolve("localhost", 54),
            async { assert_eq!(dns.slots.available_permits(), 1) },
        );
        assert_eq!(first.unwrap(), "127.0.0.1:53".parse().unwrap());
        assert_eq!(second.unwrap(), "127.0.0.1:54".parse().unwrap());
    }

    #[test]
    fn timeout_keeps_lookup_permit_until_system_work_finishes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let (release, wait) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || wait.blocking_recv());
            let dns = DnsResolver::new(1);
            let (result, ()) =
                tokio::join!(biased; dns.resolve("localhost", 53), advance(DNS_TIMEOUT));
            assert!(matches!(result, Err(SessionError::Io(e)) if e.kind() == ErrorKind::TimedOut));
            assert_eq!(dns.slots.available_permits(), 0);
            assert_eq!(
                dns.resolve("::1", 9).await.unwrap(),
                "[::1]:9".parse().unwrap()
            );

            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            tokio::time::resume();
            let addr = dns.resolve("localhost", 54).await.unwrap();
            assert_eq!(addr, "127.0.0.1:54".parse().unwrap());
            assert_eq!(dns.slots.available_permits(), 1);
        });
    }
}
