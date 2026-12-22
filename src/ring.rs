//! A lock-free single-producer single-consumer ring of fixed-size datagram
//! slots that **overwrites the oldest entry when full** — the buffer between a
//! capture thread (producer) and a copper task (consumer).
//!
//! Built from safe primitives only (`AtomicU64`), so `forbid(unsafe_code)`
//! holds. Why not `rtrb` (the SPSC ring cu29 itself uses): its producer cannot
//! discard the oldest entry, only refuse the newest, and the plan for this
//! buffer is "drop oldest, counted" so a stalled consumer resumes on fresh
//! data.
//!
//! **Design.** Every slot is a run of `AtomicU64` words: its sequence word (a
//! per-slot seqlock), a few metadata words, then the datagram bytes packed
//! little-endian — so the sequence, length and stamp words share a cache line.
//! The producer marks the slot odd (`2·pos + 1`), stores the words, then marks
//! it complete (`2·pos + 2`) and publishes the new head. The
//! consumer reads the sequence, the words, then the sequence again; if the slot
//! was overwritten meanwhile (the producer lapped it) the entry is counted as
//! dropped and skipped. All data accesses are atomic, so a torn read is
//! detected, never undefined behaviour.
//!
//! * Producer: wait-free — never blocks, never allocates, never fails except
//!   for a datagram larger than a slot.
//! * Consumer: lock-free — it never waits for the producer; an entry it loses
//!   to an overwrite is counted in [`RingConsumer::dropped`].
//! * Exactly `slots` unread entries fit: no loss below capacity; above it the
//!   oldest are overwritten, and counted.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use crate::ingest::{RxStamp, RxStampKind};

/// Metadata words per slot, after its sequence word: length + stamp kind,
/// stamp ns, source address, auxiliary word.
const META_WORDS: usize = 4;
/// Words per slot before the data: the sequence word and the metadata.
const HEADER_WORDS: usize = 1 + META_WORDS;
/// The auxiliary word's "none" value.
const NO_AUX: u64 = u64::MAX;

#[derive(Debug)]
struct Shared {
    slots: usize,
    slot_bytes: usize,
    /// Words per slot (header + data).
    stride: usize,
    /// `slots × stride` words.
    words: Box<[AtomicU64]>,
    /// Number of entries pushed so far (the next write position).
    head: AtomicU64,
}

/// One entry popped from the ring; its bytes were copied into the caller's
/// buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingEntry {
    /// Bytes copied into the caller's buffer (the datagram length, or the
    /// buffer length if that was shorter).
    pub len: usize,
    /// The datagram's source address.
    pub src: SocketAddrV4,
    /// Its receive stamp.
    pub stamp: Option<RxStamp>,
    /// The producer's auxiliary word, if it set one.
    pub aux: Option<u64>,
}

/// The writing half; see the module docs.
#[derive(Debug)]
pub struct RingProducer {
    shared: Arc<Shared>,
    next: u64,
}

/// The reading half; see the module docs.
#[derive(Debug)]
pub struct RingConsumer {
    shared: Arc<Shared>,
    next: u64,
    dropped: u64,
}

/// A ring of `slots` entries of up to `slot_bytes` bytes each (both at least
/// 1), allocated here once.
#[must_use]
pub fn ring(slots: usize, slot_bytes: usize) -> (RingProducer, RingConsumer) {
    let slots = slots.max(1);
    let slot_bytes = slot_bytes.max(1);
    let stride = HEADER_WORDS + slot_bytes.div_ceil(8);
    let shared = Arc::new(Shared {
        slots,
        slot_bytes,
        stride,
        words: (0..slots * stride).map(|_| AtomicU64::new(0)).collect(),
        head: AtomicU64::new(0),
    });
    (
        RingProducer {
            shared: shared.clone(),
            next: 0,
        },
        RingConsumer {
            shared,
            next: 0,
            dropped: 0,
        },
    )
}

impl Shared {
    /// Slot `pos`'s sequence word and its other words (metadata, then data).
    fn slot(&self, pos: u64) -> (&AtomicU64, &[AtomicU64]) {
        let i = (pos % self.slots as u64) as usize;
        let w = &self.words[i * self.stride..(i + 1) * self.stride];
        (&w[0], &w[1..])
    }
}

impl RingProducer {
    /// Append one datagram, overwriting the oldest entry if the ring is full.
    /// `aux` must not be `Some(u64::MAX)` (reserved). Returns `false`, and
    /// stores nothing, if `data` is longer than a slot. No allocation, no lock.
    pub fn push(
        &mut self,
        data: &[u8],
        src: SocketAddrV4,
        stamp: Option<RxStamp>,
        aux: Option<u64>,
    ) -> bool {
        if data.len() > self.shared.slot_bytes {
            return false;
        }
        let pos = self.next;
        let (seq, w) = self.shared.slot(pos);
        seq.store(2 * pos + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        let kind = u64::from(RxStampKind::code(stamp.map(|s| s.kind)));
        w[0].store(data.len() as u64 | kind << 32, Ordering::Relaxed);
        w[1].store(stamp.map_or(0, |s| s.ns), Ordering::Relaxed);
        w[2].store(
            u64::from(src.ip().to_bits()) | u64::from(src.port()) << 32,
            Ordering::Relaxed,
        );
        w[3].store(aux.unwrap_or(NO_AUX), Ordering::Relaxed);
        let words = &w[META_WORDS..];
        let (whole, rest) = data.as_chunks::<8>();
        for (word, chunk) in words.iter().zip(whole) {
            word.store(u64::from_le_bytes(*chunk), Ordering::Relaxed);
        }
        if !rest.is_empty() {
            let mut b = [0u8; 8];
            b[..rest.len()].copy_from_slice(rest);
            words[whole.len()].store(u64::from_le_bytes(b), Ordering::Relaxed);
        }
        seq.store(2 * pos + 2, Ordering::Release);
        self.next = pos + 1;
        self.shared.head.store(self.next, Ordering::Release);
        true
    }
}

impl RingConsumer {
    /// Entries waiting to be read (at most the capacity).
    #[must_use]
    pub fn backlog(&self) -> usize {
        let head = self.shared.head.load(Ordering::Acquire);
        (head.saturating_sub(self.next) as usize).min(self.shared.slots)
    }

    /// Entries lost to overwrites so far (cumulative).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Pop the oldest unread entry into `buf` (truncated to `buf.len()`), or
    /// `None` when the ring is empty. Entries overwritten before they could be
    /// read are skipped and counted in [`dropped`](Self::dropped).
    pub fn pop(&mut self, buf: &mut [u8]) -> Option<RingEntry> {
        let cap = self.shared.slots as u64;
        loop {
            let head = self.shared.head.load(Ordering::Acquire);
            if self.next >= head {
                return None;
            }
            if head - self.next > cap {
                // The producer lapped us: those entries are gone.
                self.dropped += head - cap - self.next;
                self.next = head - cap;
            }
            let pos = self.next;
            self.next += 1;
            let (seq, w) = self.shared.slot(pos);
            let s1 = seq.load(Ordering::Acquire);
            if s1 != 2 * pos + 2 {
                self.dropped += 1; // already overwritten by a later lap
                continue;
            }
            let w0 = w[0].load(Ordering::Relaxed);
            let ns = w[1].load(Ordering::Relaxed);
            let addr = w[2].load(Ordering::Relaxed);
            let aux = w[3].load(Ordering::Relaxed);
            // A torn read can yield any length: clamp before using it.
            let len = ((w0 & 0xffff_ffff) as usize)
                .min(self.shared.slot_bytes)
                .min(buf.len());
            let words = &w[META_WORDS..];
            let (whole, rest) = buf[..len].as_chunks_mut::<8>();
            let n = whole.len();
            for (word, chunk) in words.iter().zip(whole) {
                *chunk = word.load(Ordering::Relaxed).to_le_bytes();
            }
            if !rest.is_empty() {
                let b = words[n].load(Ordering::Relaxed).to_le_bytes();
                rest.copy_from_slice(&b[..rest.len()]);
            }
            fence(Ordering::Acquire);
            if seq.load(Ordering::Relaxed) != s1 {
                self.dropped += 1; // overwritten while we read it
                continue;
            }
            let stamp = RxStampKind::from_code((w0 >> 32) as u8).map(|kind| RxStamp { ns, kind });
            return Some(RingEntry {
                len,
                src: SocketAddrV4::new(Ipv4Addr::from_bits(addr as u32), (addr >> 32) as u16),
                stamp,
                aux: (aux != NO_AUX).then_some(aux),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 3), 56300)
    }

    /// A datagram whose bytes and length are derived from `i`.
    fn frame(i: u64) -> Vec<u8> {
        let len = 9 + (i as usize * 37) % 1200;
        let mut v: Vec<u8> = (0..len).map(|b| (b as u64 ^ i) as u8).collect();
        v[..8].copy_from_slice(&i.to_le_bytes());
        v
    }

    #[test]
    fn no_loss_below_capacity_and_fields_round_trip() {
        let (mut p, mut c) = ring(8, 1500);
        for i in 0..8u64 {
            let stamp = match i % 3 {
                0 => None,
                1 => Some(RxStamp::software(i * 10)),
                _ => Some(RxStamp::hardware(i * 10)),
            };
            assert!(p.push(&frame(i), src(), stamp, (i % 2 == 0).then_some(i)));
        }
        assert_eq!(c.backlog(), 8);
        let mut buf = [0u8; 1500];
        for i in 0..8u64 {
            let e = c.pop(&mut buf).expect("entry");
            assert_eq!(&buf[..e.len], &frame(i)[..]);
            assert_eq!(e.src, src());
            assert_eq!(e.aux, (i % 2 == 0).then_some(i));
            assert_eq!(e.stamp.map(|s| s.ns), (i % 3 != 0).then_some(i * 10));
        }
        assert!(c.pop(&mut buf).is_none());
        assert_eq!((c.dropped(), c.backlog()), (0, 0));
    }

    #[test]
    fn overflow_drops_the_oldest_and_counts_them() {
        let (mut p, mut c) = ring(4, 64);
        for i in 0..10u64 {
            p.push(&i.to_le_bytes(), src(), None, None);
        }
        assert_eq!(c.backlog(), 4, "backlog is capped at the capacity");
        let mut buf = [0u8; 64];
        let got: Vec<u64> = std::iter::from_fn(|| {
            c.pop(&mut buf)
                .map(|e| u64::from_le_bytes(buf[..e.len].try_into().unwrap()))
        })
        .collect();
        assert_eq!(got, vec![6, 7, 8, 9], "the newest survive");
        assert_eq!(c.dropped(), 6);
    }

    #[test]
    fn wraps_around_many_times() {
        let (mut p, mut c) = ring(3, 16);
        let mut buf = [0u8; 16];
        for i in 0..1_000u64 {
            p.push(&i.to_le_bytes(), src(), Some(RxStamp::thread(i)), None);
            if i % 2 == 1 {
                // Drain two at a time: never more than 2 waiting, so no loss.
                for want in [i - 1, i] {
                    let e = c.pop(&mut buf).unwrap();
                    assert_eq!(u64::from_le_bytes(buf[..8].try_into().unwrap()), want);
                    assert_eq!(e.stamp, Some(RxStamp::thread(want)));
                }
            }
        }
        assert_eq!(c.dropped(), 0);
    }

    #[test]
    fn oversize_is_refused_and_short_buffers_truncate() {
        let (mut p, mut c) = ring(2, 10);
        assert!(!p.push(&[0; 11], src(), None, None));
        assert!(p.push(&[7; 10], src(), None, None));
        let mut small = [0u8; 4];
        assert_eq!(c.pop(&mut small).unwrap().len, 4);
        assert_eq!(small, [7; 4]);
    }

    /// A producer thread pushes 200,000 entries as fast as it can while the
    /// consumer reads concurrently: every entry read is intact and in order,
    /// and read + dropped accounts for every push.
    #[test]
    fn concurrent_producer_and_consumer_stress() {
        const N: u64 = 200_000;
        let (mut p, mut c) = ring(64, 1500);
        let producer = std::thread::spawn(move || {
            for i in 0..N {
                assert!(p.push(&frame(i), src(), Some(RxStamp::software(i)), Some(i)));
                if i % 4_096 == 0 {
                    std::thread::yield_now();
                }
            }
        });
        let mut buf = [0u8; 1500];
        let (mut read, mut last) = (0u64, None::<u64>);
        let mut check = |e: RingEntry, buf: &[u8]| {
            let i = u64::from_le_bytes(buf[..8].try_into().unwrap());
            assert_eq!(&buf[..e.len], &frame(i)[..], "entry {i} intact");
            assert_eq!(e.aux, Some(i));
            assert_eq!(e.stamp, Some(RxStamp::software(i)));
            assert!(last.is_none_or(|l| i > l), "in order");
            last = Some(i);
        };
        while !producer.is_finished() {
            if let Some(e) = c.pop(&mut buf) {
                check(e, &buf);
                read += 1;
            }
        }
        producer.join().unwrap();
        while let Some(e) = c.pop(&mut buf) {
            check(e, &buf);
            read += 1;
        }
        assert_eq!(read + c.dropped(), N, "every push read or counted");
        assert_eq!(last, Some(N - 1), "the last push is always read");
        assert!(read > 0);
    }
}
