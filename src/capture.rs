//! Capture threads: every datagram of a stream taken off the socket the moment
//! it arrives, stamped, and parked in a ring until a copper task drains it.
//!
//! [`CaptureSource`] is a [`PacketSource`] whose `recv`/`drain` read a
//! ring filled by its own thread. The thread:
//!
//! * blocks on the socket (a 50 ms receive timeout lets it notice a stop) and,
//!   on Linux, reads with nix's safe `recvmmsg` (`MSG_WAITFORONE`, up to 16
//!   datagrams per system call) with `SO_TIMESTAMPING` and `SO_RXQ_OVFL`
//!   control messages; elsewhere one `recv_from` per datagram;
//! * stamps each datagram with the best available time: the card's hardware
//!   stamp (`rx_timestamping = hardware`), the kernel's software stamp, or its
//!   own `CLOCK_REALTIME` read on waking ([`crate::RxStampKind::Thread`]);
//! * copies every datagram into the raw recorder's ring when `record_pcap` is
//!   set (a separate writer thread owns the file), so a recording holds every
//!   datagram even while the copper loop stalls;
//! * checks only the 36-byte data header (length and data type) and copies
//!   accepted datagrams into the delivery ring; refused ones are counted;
//! * counts what it cannot deliver ([`CaptureCounts`]): refused datagrams,
//!   kernel socket overflow, ring overwrites;
//! * optionally runs under `SCHED_FIFO` at `capture_priority` and pinned to
//!   `capture_cpu` (Linux; default: scheduling unchanged).
//!
//! The per-datagram path allocates nothing, takes no lock and logs nothing:
//! counters are single-writer atomics, the rings are lock-free.
//! One exception, outside the per-datagram work: nix's `recvmmsg` does not reset each message's control-buffer length between
//! calls, so after a call in which a datagram carried fewer control messages
//! (the first datagrams after enabling stamps, or before the first kernel
//! drop) a later one can come back with `MSG_CTRUNC`; the thread then rebuilds
//! its `recvmmsg` headers (a handful of allocations) once. That datagram keeps
//! its data and falls back to the thread's stamp.

use std::io;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::ingest::{
    CaptureCounts, Datagram, Drained, MAX_DATAGRAM, PacketSource, PcapRecorder, RECV_BUFFER_BYTES,
    RecordFormat, RecordOptions, RxStamp, RxTimestamping, SourceEvent, discard_ring, drain_by_recv,
    is_no_data, v4_or_unspecified,
};
use crate::protocol::{classify_data, imu_drop_reason, point_drop_reason};
use crate::ring::{RingConsumer, RingProducer, ring};
#[cfg(not(target_os = "linux"))]
use crate::timebase::wall_now_ns;

/// Default host bind address for the point-cloud stream (Mid-360 sends to 56301).
pub const DEFAULT_POINT_BIND: &str = "0.0.0.0:56301";
/// Default host bind address for the IMU stream (Mid-360 sends to 56401).
pub const DEFAULT_IMU_BIND: &str = "0.0.0.0:56401";
/// Default host bind address for the state/health stream (Mid-360 sends to 56201).
pub const DEFAULT_STATE_BIND: &str = "0.0.0.0:56201";
/// Most datagrams one cycle takes from a stream's capture (the batch payloads'
/// capacity): 64 IMU samples, 64 point packets.
pub const IMU_BATCH_CAPACITY: usize = 64;
/// See [`IMU_BATCH_CAPACITY`].
pub const POINT_BATCH_PACKETS: usize = 64;

/// How long a blocked capture thread waits before checking for a stop.
const STOP_POLL: Duration = Duration::from_millis(50);

/// Which of the lidar's UDP streams a capture carries. Decides the ring's
/// default size, the slot size and what the header check accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// CartesianHigh point packets (port 56301).
    Points,
    /// IMU packets (port 56401).
    Imu,
    /// `0x0102` state pushes (port 56201; control framing, not checked).
    State,
}

impl Stream {
    /// Default ring size: points 1,024 slots (~0.5 s at ~2,083 pkt/s), IMU 256
    /// (~1.3 s at 200 Hz), state 8.
    #[must_use]
    pub const fn default_ring_slots(self) -> usize {
        match self {
            Self::Points => 1024,
            Self::Imu => 256,
            Self::State => 8,
        }
    }

    /// Nominal spacing of the stream's datagrams, ns: points 480 µs
    /// (~2,083 pkt/s), IMU 5 ms (200 Hz), state 1 s.
    #[must_use]
    pub const fn nominal_period_ns(self) -> u64 {
        match self {
            Self::Points => 480_000,
            Self::Imu => 5_000_000,
            Self::State => 1_000_000_000,
        }
    }

    /// Bytes per ring slot.
    #[must_use]
    pub const fn slot_bytes(self) -> usize {
        match self {
            Self::Points | Self::State => MAX_DATAGRAM,
            Self::Imu => 256,
        }
    }

    /// `"lidar"` / `"imu"` / `"health"`, for log lines and thread names.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Points => "lidar",
            Self::Imu => "imu",
            Self::State => "health",
        }
    }

    /// The header check: [`classify_data`] with the stream's data type
    /// (anything non-empty for the state stream).
    fn accepts(self, data: &[u8]) -> bool {
        match self {
            Self::Points => classify_data(data, point_drop_reason).is_ok(),
            Self::Imu => classify_data(data, imu_drop_reason).is_ok(),
            Self::State => !data.is_empty(),
        }
    }
}

/// Counters the capture thread writes (each word has one writer, so plain
/// load + store, no read-modify-write) and the task reads.
#[derive(Debug, Default)]
pub(crate) struct CaptureCounters {
    received: AtomicU64,
    rejected: AtomicU64,
    oversize: AtomicU64,
    kernel_dropped: AtomicU64,
    kernel_unstamped: AtomicU64,
    hw_fallback: AtomicU64,
    recv_errors: AtomicU64,
    cmsg_rebuilds: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.store(c.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

impl CaptureCounters {
    fn snapshot(&self, ring_dropped: u64) -> CaptureCounts {
        let r = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CaptureCounts {
            received: r(&self.received),
            rejected: r(&self.rejected),
            oversize: r(&self.oversize),
            kernel_dropped: r(&self.kernel_dropped),
            ring_dropped,
            kernel_unstamped: r(&self.kernel_unstamped),
            hw_fallback: r(&self.hw_fallback),
            recv_errors: r(&self.recv_errors),
            cmsg_rebuilds: r(&self.cmsg_rebuilds),
        }
    }
}

/// The reading half of a capture ring as a [`PacketSource`]: `recv` pops one
/// datagram, `drain` pops up to `max` and reports the rest as the backlog,
/// `capture_counts` adds the ring's overwrites to the producer's counters.
/// Not live on its own ([`CaptureSource`] is).
#[derive(Debug)]
pub(crate) struct RingSource {
    ring: RingConsumer,
    counters: Arc<CaptureCounters>,
    /// The ring's slots, when known.
    slots: Option<usize>,
}

impl RingSource {
    /// A source reading `ring` (slots not reported). Its counters other than
    /// `ring_dropped` stay zero.
    #[cfg(test)]
    pub(crate) fn new(ring: RingConsumer) -> Self {
        Self {
            ring,
            counters: Arc::default(),
            slots: None,
        }
    }

    /// A source reading `ring`, reporting `slots` (as a capture thread's
    /// does). Its counters other than `ring_dropped` stay zero.
    #[cfg(all(test, feature = "copper"))]
    pub(crate) fn with_slots(ring: RingConsumer, slots: usize) -> Self {
        Self {
            slots: Some(slots),
            ..Self::new(ring)
        }
    }

    fn pop<'b>(&mut self, buf: &'b mut [u8]) -> Option<Datagram<'b>> {
        let e = self.ring.pop(buf)?;
        Some(Datagram::new(&buf[..e.len], SocketAddr::V4(e.src)).with_rx_stamp(e.stamp))
    }
}

impl PacketSource for RingSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        Ok(self.pop(buf))
    }

    fn is_live(&self) -> bool {
        false
    }

    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        Ok(Drained {
            delivered: drain_by_recv(self, max, sink)?,
            backlog: Some(self.ring.backlog()),
        })
    }

    fn capture_counts(&self) -> CaptureCounts {
        self.counters.snapshot(self.ring.dropped())
    }

    fn discard_queued(&mut self) -> usize {
        discard_ring(&mut self.ring)
    }

    fn ring_slots(&self) -> Option<usize> {
        self.slots
    }
}

/// How to start a [`CaptureSource`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CaptureOptions {
    /// Which stream (ring defaults, slot size, header check).
    pub stream: Stream,
    /// `ip:port` to bind.
    pub bind: String,
    /// Kernel receive stamps to ask for (Linux; elsewhere the thread stamps).
    pub rx_timestamping: RxTimestamping,
    /// Delivery-ring slots.
    pub ring_slots: usize,
    /// Record every received datagram to this pcap file (an existing file is
    /// kept; see [`CaptureSource::record_path`]).
    pub record_pcap: Option<String>,
    /// Compress that file (see `crate::compress`; needs the `compress`
    /// feature). The recorder's writer thread does the work.
    pub record_compress: bool,
    /// `SCHED_FIFO` priority 1–99 for the thread that writes the recording
    /// (Linux), `None` = normal, also if the calling thread is real-time.
    pub record_priority: Option<u8>,
    /// CPU to pin that thread to (Linux), `None` = the CPUs of the calling
    /// thread.
    pub record_cpu: Option<usize>,
    /// `SCHED_FIFO` priority 1–99 for the thread (Linux), `None` = unchanged.
    pub priority: Option<u8>,
    /// CPU to pin the thread to (Linux), `None` = unchanged.
    pub cpu: Option<usize>,
    /// Keep a histogram of wake-up → ring-push time per datagram (costs one
    /// extra clock read per datagram; for measurement only).
    pub measure_latency: bool,
}

impl CaptureOptions {
    /// Options for `stream` on `bind` with the defaults: no kernel stamps, the
    /// stream's default ring, no recording, scheduling unchanged.
    #[must_use]
    pub fn new(stream: Stream, bind: &str) -> Self {
        Self {
            stream,
            bind: bind.to_string(),
            rx_timestamping: RxTimestamping::Off,
            ring_slots: stream.default_ring_slots(),
            record_pcap: None,
            record_compress: false,
            record_priority: None,
            record_cpu: None,
            priority: None,
            cpu: None,
            measure_latency: false,
        }
    }
}

/// A live UDP stream read by its own capture thread into a ring; see the
/// module docs. Dropping it stops and joins the thread (within ~50 ms); the
/// thread's recorder writes out what it holds as the thread ends.
pub struct CaptureSource {
    ring: RingSource,
    /// A handle on the thread's socket, for `connect` and the local address.
    socket: UdpSocket,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    latency: Option<Arc<LatencyHistogram>>,
    record_path: Option<PathBuf>,
    events: Receiver<SourceEvent>,
}

impl CaptureSource {
    /// Bind, configure the socket and start the capture thread (and the
    /// recorder, if asked). Errors if the bind, a requested socket option or
    /// the recording file fails.
    pub fn spawn(opts: &CaptureOptions) -> io::Result<Self> {
        let socket = UdpSocket::bind(&opts.bind)?;
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(STOP_POLL))?;
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(RECV_BUFFER_BYTES);
        #[cfg(target_os = "linux")]
        linux::enable(&socket, opts.rx_timestamping)?;
        let counters = Arc::new(CaptureCounters::default());
        let (prod, cons) = ring(opts.ring_slots, opts.stream.slot_bytes());
        let local = v4_or_unspecified(socket.local_addr()?);
        let (tx, events) = channel();
        let rec = match opts.record_pcap.as_deref() {
            Some(path) => {
                let options = RecordOptions {
                    format: RecordFormat::new(opts.record_compress)?,
                    priority: opts.record_priority,
                    cpu: opts.record_cpu,
                };
                Some(PcapRecorder::create(path, local, options, tx.clone())?)
            }
            None => None,
        };
        let record_path = rec.as_ref().and_then(|r| r.path().map(Path::to_path_buf));
        let latency = opts
            .measure_latency
            .then(|| Arc::new(LatencyHistogram::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let mut cap = Capture {
            prod,
            rec,
            stream: opts.stream,
            counters: counters.clone(),
            latency: latency.clone(),
            events: tx,
        };
        let thread_socket = socket.try_clone()?;
        let (stop2, rx, prio, cpu) = (stop.clone(), opts.rx_timestamping, opts.priority, opts.cpu);
        let name = opts.stream.name();
        let thread = std::thread::Builder::new()
            .name(format!("mid360-cap-{name}"))
            .spawn(move || {
                apply_scheduling(&cap.events, prio, cpu);
                run(&thread_socket, &mut cap, &stop2, rx);
            })?;
        Ok(Self {
            ring: RingSource {
                ring: cons,
                counters,
                slots: Some(opts.ring_slots.max(1)),
            },
            socket,
            stop,
            thread: Some(thread),
            latency,
            record_path,
            events,
        })
    }

    /// The bound socket (the capture thread reads a clone of it).
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// The locally bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The file being recorded, if `record_pcap` was set: that path, or the
    /// first free numbered name next to it if the file existed.
    #[must_use]
    pub fn record_path(&self) -> Option<&Path> {
        self.record_path.as_deref()
    }

    /// The wake-up → ring-push histogram, if `measure_latency` was set.
    #[must_use]
    pub fn latency(&self) -> Option<LatencySummary> {
        self.latency.as_ref().map(|h| h.summary())
    }
}

impl Drop for CaptureSource {
    fn drop(&mut self) {
        self.close();
    }
}

impl PacketSource for CaptureSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        self.ring.recv(buf)
    }

    fn connect(&mut self, peer: SocketAddr) -> io::Result<()> {
        // The clone shares the thread's socket, so this filters its reads too.
        self.socket.connect(peer)
    }

    fn is_live(&self) -> bool {
        true
    }

    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        self.ring.drain(max, sink)
    }

    fn capture_counts(&self) -> CaptureCounts {
        self.ring.capture_counts()
    }

    fn discard_queued(&mut self) -> usize {
        self.ring.discard_queued()
    }

    fn ring_slots(&self) -> Option<usize> {
        self.ring.ring_slots()
    }

    fn next_event(&mut self) -> Option<SourceEvent> {
        self.events.try_recv().ok()
    }

    /// Joins the capture thread, which finishes the recording as it ends.
    fn close(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The capture thread's state: the per-datagram work. Owns the recorder, which
/// finishes (empties its ring, flushes) when the thread ends.
struct Capture {
    prod: RingProducer,
    rec: Option<PcapRecorder>,
    stream: Stream,
    counters: Arc<CaptureCounters>,
    latency: Option<Arc<LatencyHistogram>>,
    events: Sender<SourceEvent>,
}

impl Capture {
    /// Record, check and deliver one datagram. No allocation, lock or log.
    #[inline]
    fn deliver(&mut self, data: &[u8], src: SocketAddrV4, stamp: RxStamp, woke: Option<Instant>) {
        bump(&self.counters.received);
        if let Some(rec) = self.rec.as_mut() {
            rec.push(data, src, Some(stamp));
        }
        if !self.stream.accepts(data) {
            bump(&self.counters.rejected);
        } else if !self.prod.push(data, src, Some(stamp), None) {
            bump(&self.counters.oversize);
        }
        if let (Some(h), Some(w)) = (self.latency.as_deref(), woke) {
            h.record(w.elapsed());
        }
    }
}

/// The thread body: receive until `stop`.
fn run(socket: &UdpSocket, cap: &mut Capture, stop: &AtomicBool, rx: RxTimestamping) {
    #[cfg(target_os = "linux")]
    {
        let mut r = linux::MultiRecv::new();
        while !stop.load(Ordering::Relaxed) {
            r.recv(socket, cap, rx);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = rx;
        let mut buf = [0u8; MAX_DATAGRAM];
        while !stop.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let wall = wall_now_ns();
                    let woke = cap.latency.is_some().then(Instant::now);
                    cap.deliver(
                        &buf[..n],
                        v4_or_unspecified(src),
                        RxStamp::thread(wall),
                        woke,
                    );
                }
                Err(e) => on_recv_error(&cap.counters, &e),
            }
        }
    }
}

/// A receive error on the capture thread: "no data" (a timeout, an absent
/// peer, or the blocking call interrupted) is nothing; anything else is
/// counted and backed off.
fn on_recv_error(counters: &CaptureCounters, e: &io::Error) {
    if is_no_data(e) || e.kind() == io::ErrorKind::Interrupted {
        return;
    }
    bump(&counters.recv_errors);
    std::thread::sleep(Duration::from_millis(10));
}

/// Apply the `priority` / `cpu` options to the calling thread, reporting a
/// setting that is refused or unsupported.
fn apply_scheduling(events: &Sender<SourceEvent>, priority: Option<u8>, cpu: Option<usize>) {
    schedule(events, ["priority", "cpu"], priority, cpu);
}

/// The scheduling of a recorder's writer thread. On Linux a thread inherits the
/// scheduling of the one that starts it. The writer must not compete with a
/// real-time thread, so it goes back to normal first, and stays there if
/// `priority` is not set or refused.
pub(crate) fn record_scheduling(
    events: &Sender<SourceEvent>,
    priority: Option<u8>,
    cpu: Option<usize>,
) {
    #[cfg(target_os = "linux")]
    if let Err(e) = linux::leave_real_time() {
        let _ = events.send(SourceEvent::SchedulingRefused {
            setting: "record_priority",
            error: format!("normal: {e}"),
        });
    }
    schedule(events, ["record_priority", "record_cpu"], priority, cpu);
}

/// Pin the calling thread to `cpu` and give it `SCHED_FIFO` priority `priority`,
/// where set. `names` are those of the two settings, for the events.
fn schedule(
    events: &Sender<SourceEvent>,
    names: [&'static str; 2],
    priority: Option<u8>,
    cpu: Option<usize>,
) {
    let refused = |setting, error: String| {
        let _ = events.send(SourceEvent::SchedulingRefused { setting, error });
    };
    #[cfg(target_os = "linux")]
    {
        if let Some(cpu) = cpu {
            let mut set = nix::sched::CpuSet::new();
            if let Err(e) = set
                .set(cpu)
                .and_then(|()| nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &set))
            {
                refused(names[1], format!("{cpu}: {e}"));
            }
        }
        if let Some(p) = priority {
            use thread_priority::{
                RealtimeThreadSchedulePolicy, ThreadPriority, ThreadSchedulePolicy,
                set_thread_priority_and_policy, thread_native_id,
            };
            let r = ThreadPriority::try_from(p)
                .map_err(|e| e.to_string())
                .and_then(|prio| {
                    set_thread_priority_and_policy(
                        thread_native_id(),
                        prio,
                        ThreadSchedulePolicy::Realtime(RealtimeThreadSchedulePolicy::Fifo),
                    )
                    .map_err(|e| format!("{e:?}"))
                });
            if let Err(e) = r {
                refused(names[0], format!("{p}: {e} (needs CAP_SYS_NICE / rtprio)"));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    for (setting, set) in [(names[0], priority.is_some()), (names[1], cpu.is_some())] {
        if set {
            refused(setting, "needs Linux".to_string());
        }
    }
}

/// Wake-up → ring-push times: 25 ns buckets up to 102.4 µs plus an overflow
/// bucket, and the exact minimum and maximum. Written by the capture thread
/// only (single writer).
#[derive(Debug)]
pub(crate) struct LatencyHistogram {
    buckets: Box<[AtomicU64]>,
    min: AtomicU64,
    max: AtomicU64,
}

const LAT_BUCKET_NS: u64 = 25;
const LAT_BUCKETS: usize = 4096;

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: (0..=LAT_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            min: AtomicU64::new(u64::MAX),
            max: AtomicU64::new(0),
        }
    }
}

/// A latency distribution (ns). Percentiles are bucket upper bounds (25 ns
/// resolution, `u64::MAX` past 102.4 µs); min and max are exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencySummary {
    /// Datagrams measured.
    pub count: u64,
    /// Shortest, ns.
    pub min_ns: u64,
    /// Median, ns.
    pub median_ns: u64,
    /// 99th percentile, ns.
    pub p99_ns: u64,
    /// Longest, ns.
    pub max_ns: u64,
}

impl LatencyHistogram {
    fn record(&self, d: Duration) {
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let i = ((ns / LAT_BUCKET_NS) as usize).min(LAT_BUCKETS);
        bump(&self.buckets[i]);
        if ns < self.min.load(Ordering::Relaxed) {
            self.min.store(ns, Ordering::Relaxed);
        }
        if ns > self.max.load(Ordering::Relaxed) {
            self.max.store(ns, Ordering::Relaxed);
        }
    }

    fn summary(&self) -> LatencySummary {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect();
        let count: u64 = counts.iter().sum();
        let pct = |p: f64| {
            let rank = ((count as f64 * p).ceil() as u64).max(1);
            let mut seen = 0;
            for (i, c) in counts.iter().enumerate() {
                seen += c;
                if seen >= rank {
                    return if i == LAT_BUCKETS {
                        u64::MAX
                    } else {
                        (i as u64 + 1) * LAT_BUCKET_NS
                    };
                }
            }
            0
        };
        LatencySummary {
            count,
            min_ns: if count == 0 {
                0
            } else {
                self.min.load(Ordering::Relaxed)
            },
            median_ns: if count == 0 { 0 } else { pct(0.5) },
            p99_ns: if count == 0 { 0 } else { pct(0.99) },
            max_ns: self.max.load(Ordering::Relaxed),
        }
    }
}

/// Linux receive path: `recvmmsg` with stamp and overflow control messages,
/// through nix's safe API (no `unsafe` here).
#[cfg(target_os = "linux")]
mod linux {
    /// Put the calling thread under normal scheduling if it is under real-time
    /// scheduling. Otherwise leave it, and its nice value, alone.
    pub(super) fn leave_real_time() -> Result<(), String> {
        use thread_priority::{
            NormalThreadSchedulePolicy, ThreadPriority, ThreadPriorityOsValue,
            ThreadSchedulePolicy, set_thread_priority_and_policy, thread_native_id,
            thread_schedule_policy,
        };
        let real_time = || {
            thread_schedule_policy().is_ok_and(|p| matches!(p, ThreadSchedulePolicy::Realtime(_)))
        };
        if !real_time() {
            return Ok(());
        }
        let set = set_thread_priority_and_policy(
            thread_native_id(),
            ThreadPriority::Os(ThreadPriorityOsValue::default()), // nice 0
            ThreadSchedulePolicy::Normal(NormalThreadSchedulePolicy::Other),
        );
        // It sets the policy first; a refused nice value does not matter.
        if real_time() {
            return Err(format!("{set:?}"));
        }
        Ok(())
    }

    use std::io::{self, IoSliceMut};
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use nix::sys::socket::{
        self, ControlMessageOwned, MsgFlags, MultiHeaders, RecvMsg, SockaddrStorage, Timestamps,
        sockopt,
    };

    use super::{Capture, bump, on_recv_error};
    use crate::ingest::linux_rx::{enable_timestamping, pick_stamp, sockaddr_v4};
    use crate::ingest::{MAX_DATAGRAM, RxStamp, RxTimestamping};
    use crate::timebase::wall_now_ns;

    /// Datagrams per `recvmmsg` call.
    pub(super) const BATCH: usize = 16;

    /// Stamping (if asked) and kernel-overflow reporting on `socket`.
    pub(super) fn enable(socket: &UdpSocket, rx: RxTimestamping) -> io::Result<()> {
        if rx != RxTimestamping::Off {
            enable_timestamping(socket, rx)?;
        }
        socket::setsockopt(socket, sockopt::RxqOvfl, &1).map_err(io::Error::from)
    }

    fn headers() -> MultiHeaders<SockaddrStorage> {
        MultiHeaders::preallocate(BATCH, Some(nix::cmsg_space!(Timestamps, u32)))
    }

    /// Buffers and `recvmmsg` headers, allocated once per thread.
    pub(super) struct MultiRecv {
        bufs: Box<[[u8; MAX_DATAGRAM]; BATCH]>,
        headers: MultiHeaders<SockaddrStorage>,
    }

    impl MultiRecv {
        pub(super) fn new() -> Self {
            Self {
                bufs: Box::new([[0; MAX_DATAGRAM]; BATCH]),
                headers: headers(),
            }
        }

        /// One blocking `recvmmsg` (returns after the first datagram, with
        /// whatever else is already queued, or after the socket timeout), and
        /// every datagram it got delivered.
        pub(super) fn recv(&mut self, socket: &UdpSocket, cap: &mut Capture, rx: RxTimestamping) {
            let mut truncated_cmsg = false;
            {
                let mut iovs = self.bufs.each_mut().map(|b| [IoSliceMut::new(&mut b[..])]);
                let res = socket::recvmmsg(
                    socket.as_raw_fd(),
                    &mut self.headers,
                    iovs.iter_mut(),
                    MsgFlags::MSG_WAITFORONE,
                    None,
                );
                let wall = wall_now_ns();
                let woke = cap.latency.is_some().then(Instant::now);
                match res {
                    Ok(msgs) => {
                        for m in msgs {
                            truncated_cmsg |= on_message(&m, cap, rx, wall, woke);
                        }
                    }
                    Err(e) => on_recv_error(&cap.counters, &io::Error::from(e)),
                }
            }
            if truncated_cmsg {
                self.headers = headers();
                bump(&cap.counters.cmsg_rebuilds);
            }
        }
    }

    /// One message of a `recvmmsg`: its kernel stamp and drop count from the
    /// control messages, then delivery (stamped by the thread at `wall` when
    /// the kernel stamp is missing). Returns whether its control data came
    /// back truncated.
    fn on_message(
        m: &RecvMsg<'_, '_, SockaddrStorage>,
        cap: &mut Capture,
        rx: RxTimestamping,
        wall: u64,
        woke: Option<Instant>,
    ) -> bool {
        let mut kernel = None;
        if let Ok(cmsgs) = m.cmsgs() {
            for c in cmsgs {
                match c {
                    ControlMessageOwned::ScmTimestampsns(t) => kernel = Some(t),
                    ControlMessageOwned::RxqOvfl(n) => cap
                        .counters
                        .kernel_dropped
                        .store(u64::from(n), Ordering::Relaxed),
                    _ => {}
                }
            }
        }
        let stamp = stamp(rx, kernel.as_ref(), cap).unwrap_or(RxStamp::thread(wall));
        if m.flags.contains(MsgFlags::MSG_TRUNC) {
            // Larger than a buffer: not a lidar datagram.
            bump(&cap.counters.received);
            bump(&cap.counters.oversize);
        } else {
            let data = m.iovs().next().unwrap_or(&[]);
            cap.deliver(data, sockaddr_v4(m.address.as_ref()), stamp, woke);
        }
        m.flags.contains(MsgFlags::MSG_CTRUNC)
    }

    /// The kernel stamp `rx` asks for, counting what was missing.
    fn stamp(rx: RxTimestamping, kernel: Option<&Timestamps>, cap: &Capture) -> Option<RxStamp> {
        if rx == RxTimestamping::Off {
            return None;
        }
        let Some(t) = kernel else {
            bump(&cap.counters.kernel_unstamped);
            return None;
        };
        let (stamp, hw_missing) = pick_stamp(rx, t);
        if hw_missing {
            if cap.counters.hw_fallback.load(Ordering::Relaxed) == 0 {
                let _ = cap.events.send(super::SourceEvent::NoHardwareStamps);
            }
            bump(&cap.counters.hw_fallback);
        }
        if stamp.is_none() {
            bump(&cap.counters.kernel_unstamped);
        }
        stamp
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::AtomicU64;
        use std::time::Duration;

        use crate::capture::{CaptureCounters, Stream};
        use crate::ingest::RxStampKind;
        use crate::ring::ring;
        use crate::test_support::imu_packet;

        /// Flood a socket with a tiny receive buffer so the kernel drops, then
        /// read it with `recvmmsg`: the overflow count arrives, later datagrams
        /// keep their kernel stamps, and no datagram is lost by the reader.
        ///
        /// No timing assumptions: every wait is a retry under a deadline, and
        /// the counters are compared as deltas over the phase they describe.
        #[test]
        fn recvmmsg_reports_kernel_overflow_and_keeps_stamps() {
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket2::SockRef::from(&rx)
                .set_recv_buffer_size(4096)
                .unwrap();
            rx.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            enable(&rx, RxTimestamping::Software).unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = rx.local_addr().unwrap();
            let (prod, mut cons) = ring(4096, 256);
            let mut cap = Capture {
                prod,
                rec: None,
                stream: Stream::Imu,
                counters: Arc::new(CaptureCounters::default()),
                latency: None,
                events: std::sync::mpsc::channel().0,
            };
            let counters = cap.counters.clone();
            let ld = |c: &AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
            let mut r = MultiRecv::new();
            let mut buf = [0u8; 256];
            // Warm-up: Linux switches RX stamping on lazily. Retry until a
            // kernel stamp comes back.
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut warm = false;
            'warm: while Instant::now() < deadline {
                tx.send_to(&imu_packet(0, 0, 0.0), to).unwrap();
                r.recv(&rx, &mut cap, RxTimestamping::Software);
                while let Some(e) = cons.pop(&mut buf) {
                    if e.stamp.is_some_and(|s| s.kind == RxStampKind::Software) {
                        warm = true;
                        break 'warm;
                    }
                }
            }
            assert!(warm, "kernel receive stamps never arrived");
            // Read until the socket is empty (two calls in a row that get
            // nothing, each waiting out the 50 ms timeout).
            let drain_socket = |r: &mut MultiRecv, cap: &mut Capture| {
                let mut idle = 0;
                while idle < 2 {
                    let before = ld(&counters.received);
                    r.recv(&rx, cap, RxTimestamping::Software);
                    idle = if ld(&counters.received) == before {
                        idle + 1
                    } else {
                        0
                    };
                }
            };
            drain_socket(&mut r, &mut cap);
            while cons.pop(&mut buf).is_some() {}
            // Flood without reading: the 4 KiB buffer overflows. In chunks,
            // letting the loopback deliver each one, so the drops are the
            // socket's (counted by SO_RXQ_OVFL), not the device backlog's.
            let before = ld(&counters.received);
            for chunk in 0..40u16 {
                for i in 0..50u16 {
                    tx.send_to(&imu_packet(chunk * 50 + i, 0, 0.0), to).unwrap();
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            drain_socket(&mut r, &mut cap);
            let got = ld(&counters.received) - before;
            assert!(
                got > 0 && got < 2_000,
                "some arrived, some were dropped: {got}"
            );
            while cons.pop(&mut buf).is_some() {}
            // The kernel's drop count rides on datagrams queued *after* the
            // drops, so send more, one at a time (each read before the next is
            // sent, so none can overflow): they must carry it, and their stamps.
            let unstamped_before = ld(&counters.kernel_unstamped);
            let rebuilds_before = ld(&counters.cmsg_rebuilds);
            for i in 0..40u16 {
                let before = ld(&counters.received);
                tx.send_to(&imu_packet(i, 0, 0.0), to).unwrap();
                let deadline = Instant::now() + Duration::from_secs(10);
                while ld(&counters.received) == before {
                    assert!(Instant::now() < deadline, "datagram {i} never arrived");
                    r.recv(&rx, &mut cap, RxTimestamping::Software);
                }
            }
            let kernel = ld(&counters.kernel_dropped);
            let rebuilds = ld(&counters.cmsg_rebuilds) - rebuilds_before;
            eprintln!(
                "received {got} of 2000 in the flood; kernel_dropped {kernel}; cmsg rebuilds {rebuilds}"
            );
            assert!(kernel > 0, "SO_RXQ_OVFL reported the kernel drops");
            assert!(
                kernel + got >= 2_000,
                "the count covers the flood: {kernel} + {got}"
            );
            // A datagram whose control data came back truncated (the call that
            // triggered a rebuild) falls back to the thread's stamp; every
            // later one has its kernel stamp again.
            let kinds: Vec<_> = std::iter::from_fn(|| cons.pop(&mut buf))
                .map(|e| e.stamp.map(|s| s.kind))
                .collect();
            assert_eq!(kinds.len(), 40);
            let fallback = kinds
                .iter()
                .filter(|k| **k == Some(RxStampKind::Thread))
                .count();
            assert!(
                fallback as u64 <= BATCH as u64 * rebuilds,
                "only truncated calls fall back: {fallback} with {rebuilds} rebuild(s)"
            );
            assert_eq!(
                ld(&counters.kernel_unstamped) - unstamped_before,
                fallback as u64
            );
            assert!(
                kinds[kinds.len() - 8..]
                    .iter()
                    .all(|k| *k == Some(RxStampKind::Software)),
                "{kinds:?}"
            );
            assert!(kinds.iter().all(Option::is_some));
            assert_eq!(cons.dropped(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::RxStampKind;
    use crate::test_support::{imu_packet, point_packet};
    use std::net::Ipv4Addr;

    #[test]
    fn stream_defaults_and_header_check() {
        assert_eq!(Stream::Points.default_ring_slots(), 1024);
        assert_eq!(Stream::Imu.default_ring_slots(), 256);
        assert_eq!(Stream::State.default_ring_slots(), 8);
        assert!(Stream::Points.accepts(&point_packet(0, 0, 96)));
        assert!(
            !Stream::Imu.accepts(&point_packet(0, 0, 96)),
            "wrong data type"
        );
        assert!(!Stream::Points.accepts(&[0; 10]), "short");
        assert!(Stream::State.accepts(&[0xAA]));
        assert!(!Stream::State.accepts(&[]));
    }

    #[test]
    fn latency_summary_percentiles() {
        let h = LatencyHistogram::default();
        for ns in 1..=100u64 {
            h.record(Duration::from_nanos(ns * 100));
        }
        let s = h.summary();
        assert_eq!((s.count, s.min_ns, s.max_ns), (100, 100, 10_000));
        assert_eq!(s.median_ns, 5_025);
        assert_eq!(s.p99_ns, 9_925);
    }

    /// Start a capture on loopback, send point packets (and junk), drain them,
    /// and stop: every valid packet arrives once, in order, stamped; the junk
    /// is counted; dropping the source joins the thread promptly.
    #[test]
    fn capture_thread_delivers_counts_and_stops() {
        let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
        opts.rx_timestamping = RxTimestamping::Software;
        opts.measure_latency = true;
        let mut cap = CaptureSource::spawn(&opts).expect("spawn");
        assert!(cap.is_live());
        let to = cap.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        for i in 0..200u16 {
            tx.send_to(&point_packet(i, 0, 96), to).unwrap();
            if i % 50 == 0 {
                tx.send_to(&[1, 2, 3], to).unwrap(); // short: refused
            }
            // Let the thread keep up: a small default socket buffer (Linux)
            // does not hold all of them.
            while i % 50 == 49
                && cap.capture_counts().received < u64::from(i / 50 + i + 2)
                && Instant::now() < deadline
            {
                std::thread::yield_now();
            }
        }
        let mut seen = Vec::new();
        while seen.len() < 200 && Instant::now() < deadline {
            cap.drain(64, &mut |dg| {
                let h = crate::protocol::parse_header(dg.data).unwrap();
                seen.push(h.udp_cnt);
                assert!(dg.rx_stamp.is_some(), "every datagram is stamped");
                if !cfg!(target_os = "linux") {
                    assert_eq!(dg.rx_stamp.unwrap().kind, RxStampKind::Thread);
                }
            })
            .unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(seen, (0..200).collect::<Vec<_>>());
        let c = cap.capture_counts();
        assert_eq!((c.received, c.rejected, c.ring_dropped), (204, 4, 0));
        let lat = cap.latency().expect("measured");
        assert_eq!(lat.count, 204);
        let t = Instant::now();
        drop(cap);
        assert!(t.elapsed() < Duration::from_millis(500), "stops promptly");
    }

    /// The capture thread records every datagram it receives, refused ones
    /// included, with its stamp kind.
    #[test]
    fn capture_thread_records_every_datagram() {
        let dir = std::env::temp_dir().join(format!("cu_mid360_cap_rec_{}", std::process::id()));
        let path = dir.with_extension("pcap");
        let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
        opts.record_pcap = Some(path.to_string_lossy().into_owned());
        let mut cap = CaptureSource::spawn(&opts).expect("spawn");
        let to = cap.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 0..30u16 {
            tx.send_to(&point_packet(i, 0, 96), to).unwrap();
        }
        tx.send_to(&[9; 5], to).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while cap.capture_counts().received < 31 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut n = 0;
        cap.drain(64, &mut |_| n += 1).unwrap();
        assert_eq!(n, 30);
        drop(cap); // writer flushes
        let mut r = crate::pcap::PcapReader::new(std::fs::File::open(&path).unwrap()).unwrap();
        let mut recorded = 0;
        while let Some(d) = r.next_udp(None).unwrap() {
            assert_eq!(d.rx_kind, Some(RxStampKind::Thread));
            recorded += 1;
        }
        let _ = std::fs::remove_file(&path);
        assert_eq!(recorded, 31, "valid and refused datagrams recorded");
    }

    /// A compressed recording by the capture thread, replayed.
    #[cfg(feature = "compress")]
    #[test]
    fn a_compressed_recording_replays_what_was_received() {
        let path = std::env::temp_dir().join(format!("cu_mid360_cap_{}.m36z", std::process::id()));
        let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
        opts.record_pcap = Some(path.to_string_lossy().into_owned());
        opts.record_compress = true;
        let mut cap = CaptureSource::spawn(&opts).expect("spawn");
        let to = cap.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 0..600u16 {
            tx.send_to(&point_packet(i, 0, 96), to).unwrap();
            if i % 50 == 0 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while cap.capture_counts().received < 600 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut live = Vec::new();
        cap.drain(1_000, &mut |d| {
            live.push((d.data.to_vec(), d.src, d.rx_stamp));
        })
        .unwrap();
        cap.close();
        assert!(cap.next_event().is_none(), "nothing was lost");
        assert_eq!(live.len(), 600);

        let replay = crate::PcapReplaySource::open(&path, Some(to.port()));
        std::fs::remove_file(&path).expect("clean up");
        let mut replay = replay.expect("open");
        let mut again = Vec::new();
        replay
            .drain(1_000, &mut |d| {
                again.push((d.data.to_vec(), d.src, d.rx_stamp));
            })
            .unwrap();
        assert!(again == live);
    }

    #[test]
    fn scheduling_keys_do_not_stop_the_capture() {
        // Usually refused in a container (no CAP_SYS_NICE): must warn, not fail.
        let mut opts = CaptureOptions::new(Stream::Imu, "127.0.0.1:0");
        opts.priority = Some(10);
        opts.cpu = Some(0);
        let mut cap = CaptureSource::spawn(&opts).expect("spawn");
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&imu_packet(0, 0, 0.0), cap.local_addr().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 256];
        loop {
            if cap.recv(&mut buf).unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "datagram arrives");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn a_refused_setting_is_reported() {
        let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
        opts.cpu = Some(1_000_000);
        let mut src = CaptureSource::spawn(&opts).expect("spawn");
        src.close(); // the thread has run
        let event = src.next_event().expect("reported");
        assert!(
            matches!(event, SourceEvent::SchedulingRefused { setting: "cpu", .. }),
            "{event}"
        );
        assert_eq!(src.next_event(), None, "once");
    }

    #[test]
    fn a_refused_recorder_setting_is_reported_and_it_still_records() {
        let path =
            std::env::temp_dir().join(format!("cu_mid360_sched_{}.pcap", std::process::id()));
        let mut opts = CaptureOptions::new(Stream::Points, "127.0.0.1:0");
        opts.record_pcap = Some(path.to_string_lossy().into_owned());
        opts.record_cpu = Some(1_000_000);
        let mut src = CaptureSource::spawn(&opts).expect("spawn");
        src.close(); // both threads have run
        let _ = std::fs::remove_file(&path);
        let event = src.next_event().expect("reported");
        let setting = "record_cpu";
        assert!(
            matches!(event, SourceEvent::SchedulingRefused { setting: s, .. } if s == setting),
            "{event}"
        );
        assert_eq!(src.next_event(), None, "recording went on");
    }

    /// A writer started from a real-time thread. Needs the right to be one: where
    /// that is refused it checks nothing, unless `MID360_TEST_REAL_TIME` is set (as
    /// in CI).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_recorder_does_not_inherit_real_time_scheduling() {
        use thread_priority::{ThreadSchedulePolicy, thread_schedule_policy};
        std::thread::spawn(|| {
            let (tx, events) = channel();
            schedule(&tx, ["priority", "cpu"], Some(10), None);
            if let Ok(refused) = events.try_recv() {
                let must = std::env::var_os("MID360_TEST_REAL_TIME").is_some();
                assert!(!must, "{refused}");
                return;
            }
            let policy = std::thread::spawn(move || {
                record_scheduling(&tx, None, None);
                thread_schedule_policy().unwrap()
            });
            let policy = policy.join().unwrap();
            assert!(matches!(policy, ThreadSchedulePolicy::Normal(_)));
            assert!(events.try_recv().is_err(), "nothing refused");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn ring_source_reports_backlog_and_overwrites() {
        let (mut p, c) = ring(4, 64);
        let mut src = RingSource::new(c);
        let a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        for i in 0..6u8 {
            p.push(&[i], a, Some(RxStamp::thread(u64::from(i))), None);
        }
        let mut got = Vec::new();
        let d = src.drain(3, &mut |dg| got.push(dg.data[0])).unwrap();
        assert_eq!(got, vec![2, 3, 4]);
        assert_eq!((d.delivered, d.backlog), (3, Some(1)));
        assert_eq!(src.capture_counts().ring_dropped, 2);
        assert!(!src.is_live());
    }
}
