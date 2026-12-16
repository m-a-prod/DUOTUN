//! Exercise native TUN creation without changing default routes, DNS or firewall.
#![cfg(duotun_gvisor)]

use std::net::UdpSocket;
use std::time::Duration;

use duotun::{Config, Stack, SwitchUpdate, run_with_handle};
use tokio::sync::oneshot;
use tokio::time::timeout;

#[tokio::test]
#[ignore = "requires permission to create a TUN device"]
async fn native_tunnel_lifecycle() {
    for stack in [Stack::System, Stack::Gvisor, Stack::Mixed] {
        let cfg = Config {
            stack,
            auto_route: false,
            ..Config::default()
        };
        let local = cfg.v4;
        let mut socks = cfg.socks.clone();
        socks.server.set_port(10809);
        let (ready, started) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run_with_handle(
            cfg,
            async {
                stopped.await.ok();
            },
            move |name, handle| {
                ready.send((name, handle)).ok();
            },
        ));
        let Ok((name, handle)) = timeout(Duration::from_secs(10), started).await.unwrap() else {
            panic!("{stack:?} failed to start: {:?}", task.await);
        };
        println!("{stack:?} started on {name}");
        UdpSocket::bind((local, 0)).expect("TUN address unavailable");
        let update = SwitchUpdate {
            socks,
            bypass: vec![],
            apps: None,
            direct_socks: None,
            ignore_pid: None,
        };
        timeout(Duration::from_secs(5), handle.switch(update))
            .await
            .unwrap()
            .unwrap();
        stop.send(()).unwrap();
        timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        println!("{stack:?} switched and stopped");
    }
}
