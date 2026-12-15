//! Only the app side changes. DUOTUN owns upstream sockets, routing,
//! DNS interception and full-cone UDP sessions in every mode.
use std::io;

use crate::nat::Flow;
use crate::tcp::Client;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Stack {
    #[default]
    System,
    #[cfg_attr(not(duotun_gvisor), value(skip))]
    Gvisor,
    #[cfg_attr(not(duotun_gvisor), value(skip))]
    Mixed,
}

impl Stack {
    pub fn system_tcp(self) -> bool {
        matches!(self, Self::System | Self::Mixed)
    }
}

#[cfg_attr(not(duotun_gvisor), allow(dead_code))]
pub(crate) enum Event {
    Packet(Vec<u8>),
    Udp(Flow, Vec<u8>),
    Tcp(Flow, Client),
}

pub(crate) enum Engine {
    System,
    #[cfg(duotun_gvisor)]
    Netstack {
        driver: crate::gvisor::Gvisor,
        events: tokio::sync::mpsc::Receiver<Event>,
    },
}

impl Engine {
    pub fn new(stack: Stack, mtu: u16) -> io::Result<Self> {
        if stack == Stack::System {
            return Ok(Self::System);
        }
        #[cfg(duotun_gvisor)]
        {
            let (tx, events) = tokio::sync::mpsc::channel(512);
            let driver = crate::gvisor::Gvisor::start(mtu, stack == Stack::Gvisor, tx)?;
            Ok(Self::Netstack { driver, events })
        }
        #[cfg(not(duotun_gvisor))]
        {
            let _ = mtu;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "gVisor is unavailable on this target",
            ))
        }
    }

    pub fn push(&self, _packet: &[u8]) {
        match self {
            Self::System => unreachable!("System handles packets inline"),
            #[cfg(duotun_gvisor)]
            Self::Netstack { driver, .. } => driver.push(_packet),
        }
    }

    pub async fn next(&mut self) -> io::Result<Event> {
        match self {
            Self::System => std::future::pending().await,
            #[cfg(duotun_gvisor)]
            Self::Netstack { events, .. } => events
                .recv()
                .await
                .ok_or_else(|| io::Error::other("gVisor stopped")),
        }
    }
}

#[cfg(all(test, duotun_gvisor))]
mod tests;
