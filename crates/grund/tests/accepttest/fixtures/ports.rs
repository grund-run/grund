use std::{
    net::{TcpListener, UdpSocket},
    sync::Mutex,
};

const FIRST: u32 = 20_000;
const BLOCK: u32 = 500;
const BLOCKS: u32 = 24;

struct Claimed {
    base: u32,
    next: u32,
    claims: Vec<TcpListener>,
}

static CLAIMED: Mutex<Option<Claimed>> = Mutex::new(None);

pub fn free_port() -> u16 {
    let mut claimed = CLAIMED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        let block = match claimed.as_mut() {
            Some(block) if block.next < BLOCK => block,
            _ => claim_another(&mut claimed),
        };
        let port = u16::try_from(block.base + block.next).expect("below the ephemeral range");
        block.next += 1;
        if unused(port) {
            return port;
        }
    }
}

fn claim_another(claimed: &mut Option<Claimed>) -> &mut Claimed {
    let first = std::process::id() % BLOCKS;
    let (base, claim) = (0..BLOCKS)
        .map(|step| FIRST + ((first + step) % BLOCKS) * BLOCK)
        .find_map(|base| {
            let port = u16::try_from(base).expect("below the ephemeral range");
            TcpListener::bind(("127.0.0.1", port))
                .ok()
                .map(|claim| (base, claim))
        })
        .expect("every port block is claimed, by this or another test binary");
    let mut claims = claimed.take().map(|old| old.claims).unwrap_or_default();
    claims.push(claim);
    claimed.insert(Claimed {
        base,
        next: 1,
        claims,
    })
}

fn unused(port: u16) -> bool {
    ["127.0.0.1", "0.0.0.0"].iter().all(|host| {
        TcpListener::bind((*host, port)).is_ok() && UdpSocket::bind((*host, port)).is_ok()
    })
}
