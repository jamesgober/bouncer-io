//! Cell reuse across kinds (D-149): a connection closed while one of its
//! requests is alive, its cell reused at once as a request under another
//! connection, then the old request released.

use std::net::{IpAddr, Ipv4Addr};

use bouncer_io::{Bouncer, Budgets, RequestId, TicketTag};

fn split(t: TicketTag) -> (u32, u32) {
    ((t.get() >> 32) as u32, t.get() as u32)
}

fn addr(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, (n >> 16) as u8, (n >> 8) as u8, n as u8))
}

/// One run: `held` connections, then P, then a connection X whose cell's
/// generation equals P's index; X closes with its request W alive, X's cell
/// is reused as P's request R, W ends, and the epoch moves.
fn late_release_after_reuse(held: u32) {
    let b = Bouncer::builder()
        .tickets(64)
        .shards(1)
        .budgets(Budgets::off())
        .build()
        .unwrap();
    let held: Vec<_> = (0..held).map(|n| b.door(addr(1000 + n)).unwrap()).collect();
    let p = b.door(addr(2000)).unwrap();
    let (pi, _) = split(p.tag());
    // Cycle the free list's top cell until its generation is P's index.
    let mut n = 3000;
    let x = loop {
        n += 1;
        let x = b.door(addr(n)).unwrap();
        let (_, xg) = split(x.tag());
        if xg == pi {
            break x;
        }
        assert!(xg < pi, "the generation passed P's index");
        drop(x);
    };
    let (xi, _) = split(x.tag());
    let w = x.request(RequestId(1)).unwrap();
    drop(x); // X closes with W alive.
    let r = p.request(RequestId(2)).unwrap();
    assert_eq!(split(r.tag()).0, xi, "X's cell is reused as R");
    assert!(b.egress(r.tag()).is_pass());
    drop(w); // W's release uncounts its old parent, X's cell, now R.
    // Another connection closing with a live request moves the epoch, so
    // R's next check takes the slow path and reads its parent.
    let y = b.door(addr(9000)).unwrap();
    let v = y.request(RequestId(3)).unwrap();
    drop(y);
    drop(v);
    assert!(
        b.egress(r.tag()).is_pass(),
        "held {}: a live request under a live connection was denied",
        held.len()
    );
    assert!(b.egress(p.tag()).is_pass());
    // R and P still end cleanly, and the cells come back.
    drop(r);
    drop(p);
    drop(held);
    let all: Vec<_> = (0..64).map(|n| b.door(addr(5000 + n)).unwrap()).collect();
    assert_eq!(all.len(), 64);
}

#[test]
fn test_a_late_request_release_does_not_deny_a_request_in_its_reused_cell() {
    for held in 1..12 {
        late_release_after_reuse(held);
    }
}
