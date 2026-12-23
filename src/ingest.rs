//! Ingest seam: a minimal trait over the UDP data sockets plus its sources.
//!
//! Why a seam at all: **testability** (task-layer mocks that inject
//! `WouldBlock` / wrong-dtype / short / happy datagrams without a NIC), a single
//! place to centralize `connect()` + `SO_RCVBUF` + receive-timestamp hardening,
//! and — since the timing/watchdog work — **file record and replay**:
//!
//! * [`AfInetSource`] — the live UDP socket (optionally with `SO_TIMESTAMPING`
//!   receive stamps on Linux).
//! * [`ScriptedSource`] — canned frames (and optional stamps) for tests.
//! * [`RecordingSource`] — wraps any source and appends every datagram to a
//!   Wireshark-readable pcap, or a compressed file (`compress` feature).
//! * [`PcapReplaySource`] — replays such a file (or an ordinary Wireshark
//!   capture of the lidar), unpaced or paced against a supplied clock.
//!
//! Alternate **capture** backends (AF_XDP, libpcap) remain explicit non-goals;
//! file replay is in because it is pure Rust and needs no privileges.
//!
//! The trait's core is a single `recv`; a `connect` lifecycle hook (default
//! no-op) lets a source be pinned to the lidar's 5-tuple *after* broadcast
//! discovery resolves the IP — mocks simply ignore it.

use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Instant;

#[cfg(feature = "copper")]
use cu29::prelude::*;

use crate::capture::record_scheduling;
#[cfg(feature = "compress")]
use crate::compress::{CompressedReader, CompressedWriter};
use crate::pcap::{PcapReader, PcapWriter, UdpDatagram};
use crate::ring::{RingConsumer, RingProducer, ring};
use crate::timebase::wall_now_ns;

/// SO_RCVBUF / recv-buffer target (~4 MiB), sized for the dominant point stream
/// (~2,100 pkt/s). Linux clamps to `net.core.rmem_max`; callers log the effective
/// size via [`AfInetSource::recv_buffer_size`].
pub const RECV_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Largest datagram the sources and capture rings carry (one Ethernet MTU; a
/// CartesianHigh point packet is 1,380 bytes).
pub const MAX_DATAGRAM: usize = 1500;

/// Which clock a receive stamp was taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "copper",
    derive(
        serde::Serialize,
        serde::Deserialize,
        cu29::bincode::Encode,
        cu29::bincode::Decode,
        Reflect
    )
)]
pub enum RxStampKind {
    /// Kernel software stamp, `CLOCK_REALTIME` (also what a replayed Wireshark
    /// capture's timestamps are taken to be).
    Software,
    /// Network-card hardware stamp, in the card's PTP hardware clock.
    Hardware,
    /// No kernel stamp was available: the capture thread's own read of
    /// `CLOCK_REALTIME` when it woke up for the datagram (see
    /// [`crate::capture`]). Same clock as [`Software`](Self::Software), a little
    /// later (scheduling latency).
    Thread,
}

impl RxStampKind {
    /// Compact code of an optional kind (0 none, 1 software, 2 hardware,
    /// 3 thread), used by the capture ring and the pcap recorder.
    pub(crate) const fn code(kind: Option<Self>) -> u8 {
        match kind {
            None => 0,
            Some(Self::Software) => 1,
            Some(Self::Hardware) => 2,
            Some(Self::Thread) => 3,
        }
    }

    /// The kind a [`code`](Self::code) names; `None` for 0 and unknown codes.
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Software),
            2 => Some(Self::Hardware),
            3 => Some(Self::Thread),
            _ => None,
        }
    }
}

/// A receive timestamp for one datagram: nanoseconds in the clock named by
/// [`kind`](Self::kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxStamp {
    /// Nanoseconds since that clock's epoch.
    pub ns: u64,
    /// Which clock `ns` is in.
    pub kind: RxStampKind,
}

impl RxStamp {
    /// A software (kernel `CLOCK_REALTIME`) stamp.
    #[must_use]
    pub const fn software(ns: u64) -> Self {
        Self {
            ns,
            kind: RxStampKind::Software,
        }
    }

    /// A hardware (NIC PTP clock) stamp.
    #[must_use]
    pub const fn hardware(ns: u64) -> Self {
        Self {
            ns,
            kind: RxStampKind::Hardware,
        }
    }

    /// A capture-thread wake-up stamp (`CLOCK_REALTIME`).
    #[must_use]
    pub const fn thread(ns: u64) -> Self {
        Self {
            ns,
            kind: RxStampKind::Thread,
        }
    }
}

/// Receive-timestamping mode for [`AfInetSource`] (config key `rx_timestamping`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "copper",
    derive(serde::Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum RxTimestamping {
    /// No receive stamps (default; today's behaviour).
    #[default]
    Off,
    /// Kernel software receive stamps (`SOF_TIMESTAMPING_RX_SOFTWARE`).
    Software,
    /// NIC hardware stamps (`SOF_TIMESTAMPING_RX_HARDWARE | RAW_HARDWARE`).
    /// Something else must have enabled stamping of all packets on the card
    /// (`ptp4l` may enable it for PTP packets only); falls back to the software stamp when none arrives
    /// ([`SourceEvent::NoHardwareStamps`]).
    Hardware,
}

/// A borrowed view of one received datagram. `'b` is the lifetime of the
/// **caller's recv buffer** — a `process()`-local stack array — deliberately
/// distinct from the cu29 output-message lifetime. The parser still receives
/// `&datagram.data[HEADER_LEN..]` with no copy; only owned/copied values
/// (coordinates, samples) ever reach the output message.
#[derive(Debug, Clone, Copy)]
pub struct Datagram<'b> {
    /// The UDP payload bytes received this cycle.
    pub data: &'b [u8],
    /// The datagram's source address — for diagnostics, not the IP-of-record.
    pub src: SocketAddr,
    /// The receive timestamp, when the source provides one (`None` with
    /// `rx_timestamping = off`, on non-Linux hosts, and for scripted frames
    /// without a stamp). A replayed datagram carries the stamp as recorded.
    pub rx_stamp: Option<RxStamp>,
    /// Set only by a **paced** replay: how long (ns, on the pacing clock) after
    /// its due time the datagram was released, so its stamp can be placed in
    /// copper time as `now − lag`. `None` for live sources and unpaced replay.
    pub replay_lag_ns: Option<u64>,
}

impl<'b> Datagram<'b> {
    /// A datagram without a receive stamp.
    #[must_use]
    pub const fn new(data: &'b [u8], src: SocketAddr) -> Self {
        Self {
            data,
            src,
            rx_stamp: None,
            replay_lag_ns: None,
        }
    }

    /// The same datagram carrying `rx_stamp`.
    #[must_use]
    pub const fn with_rx_stamp(mut self, rx_stamp: Option<RxStamp>) -> Self {
        self.rx_stamp = rx_stamp;
        self
    }
}

/// What one [`PacketSource::drain`] delivered and what it left behind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Drained {
    /// Datagrams handed to the sink.
    pub delivered: usize,
    /// Datagrams still waiting in the source after the drain, when the source
    /// can tell (a capture ring, a buffered replay, a script); `None` for a
    /// socket read directly or an unbuffered replay.
    pub backlog: Option<usize>,
}

/// The plain drain: hand `sink` up to `max` datagrams from `src.recv`,
/// stopping early when it has none; returns how many it handed over.
pub(crate) fn drain_by_recv<S: PacketSource + ?Sized>(
    src: &mut S,
    max: usize,
    sink: &mut dyn FnMut(&Datagram<'_>),
) -> io::Result<usize> {
    let mut buf = [0u8; MAX_DATAGRAM];
    let mut delivered = 0;
    while delivered < max
        && let Some(dg) = src.recv(&mut buf)?
    {
        sink(&dg);
        delivered += 1;
    }
    Ok(delivered)
}

/// A one-off problem in a source that does not stop it, for the caller to log:
/// see [`PacketSource::next_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceEvent {
    /// Receive stamps were asked for on a system without them (they need
    /// Linux): datagrams carry none.
    NoReceiveStamps,
    /// Hardware stamps were asked for and the network card supplied none:
    /// software stamps are used.
    NoHardwareStamps,
    /// A thread runs with its default scheduling: `setting` was refused, or
    /// needs Linux. `priority` and `cpu` are the capture thread's,
    /// `record_priority` and `record_cpu` the recorder's.
    SchedulingRefused {
        setting: &'static str,
        error: String,
    },
    /// The recording stopped: the file could not be written.
    RecordingFailed(String),
    /// The disk is too slow: this many records are missing from the recording so
    /// far. Reported at the first loss, and with the total at the end.
    RecordsDropped(u64),
    /// The replay ended early at a record that cannot be read.
    ReplayStopped(String),
    /// A compressed recording is not complete. Reported when first seen, and with
    /// the totals at the end.
    ReplayIncomplete {
        /// Records that never reached the file: the disk was too slow.
        lost_records: u64,
        /// Bytes skipped as damaged or cut short.
        skipped_bytes: u64,
        /// Blocks missing or damaged, by their numbers.
        missing_blocks: u64,
    },
}

impl std::fmt::Display for SourceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoReceiveStamps => {
                write!(f, "receive stamps need Linux; datagrams carry none")
            }
            Self::NoHardwareStamps => write!(
                f,
                "the network card supplied no hardware stamp; using software stamps (is ptp4l / hwstamp_ctl enabling RX stamping on this interface?)"
            ),
            Self::SchedulingRefused { setting, error } => {
                write!(f, "thread {setting} refused: {error}")
            }
            Self::RecordingFailed(e) => write!(f, "recording stopped: {e}"),
            Self::RecordsDropped(n) => write!(
                f,
                "the disk is too slow for the recording; {n} record(s) dropped so far"
            ),
            Self::ReplayStopped(e) => write!(f, "replay stopped: {e}"),
            Self::ReplayIncomplete {
                lost_records,
                skipped_bytes,
                missing_blocks,
            } => write!(
                f,
                "the recording is not complete: {lost_records} record(s) lost to a slow disk, {missing_blocks} block(s) missing or damaged, {skipped_bytes} byte(s) skipped so far"
            ),
        }
    }
}

/// Cumulative loss and provenance counters of a buffering source (a
/// [`crate::capture::CaptureSource`] or a buffered replay). All zero for sources that do not buffer. Tasks report the
/// change since their previous cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptureCounts {
    /// Datagrams the capture thread received.
    pub received: u64,
    /// Datagrams the capture thread refused: shorter than a data header, or of
    /// a data type the stream does not carry
    /// ([`classify_data`](crate::protocol::classify_data)).
    pub rejected: u64,
    /// Datagrams the capture thread refused because they were larger than a
    /// ring slot.
    pub oversize: u64,
    /// Datagrams the kernel dropped because the socket buffer was full
    /// (`SO_RXQ_OVFL`, Linux only).
    pub kernel_dropped: u64,
    /// Datagrams overwritten in the ring before a task read them.
    pub ring_dropped: u64,
    /// Datagrams stamped by the capture thread because the kernel stamp that
    /// was asked for was missing (`rx_timestamping` software or hardware).
    pub kernel_unstamped: u64,
    /// Datagrams in `hardware` mode that carried no hardware stamp (they used
    /// the software stamp instead).
    pub hw_fallback: u64,
    /// Receive errors other than timeouts.
    pub recv_errors: u64,
    /// Times the capture thread rebuilt its `recvmmsg` headers after
    /// truncated control data (see [`crate::capture`]; always 0 off Linux).
    pub cmsg_rebuilds: u64,
}

impl CaptureCounts {
    /// The counts accumulated since `earlier`.
    #[must_use]
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            received: self.received.saturating_sub(earlier.received),
            rejected: self.rejected.saturating_sub(earlier.rejected),
            oversize: self.oversize.saturating_sub(earlier.oversize),
            kernel_dropped: self.kernel_dropped.saturating_sub(earlier.kernel_dropped),
            ring_dropped: self.ring_dropped.saturating_sub(earlier.ring_dropped),
            kernel_unstamped: self
                .kernel_unstamped
                .saturating_sub(earlier.kernel_unstamped),
            hw_fallback: self.hw_fallback.saturating_sub(earlier.hw_fallback),
            recv_errors: self.recv_errors.saturating_sub(earlier.recv_errors),
            cmsg_rebuilds: self.cmsg_rebuilds.saturating_sub(earlier.cmsg_rebuilds),
        }
    }
}

/// A non-blocking source of datagrams. See the module docs for why the surface
/// is this small.
pub trait PacketSource: Send {
    /// Receive at most one datagram, non-blocking.
    ///
    /// * `Ok(None)` — no datagram this cycle. This folds in `WouldBlock` and, on
    ///   a `connect()`ed socket, the "peer not ready" errors a booting or absent
    ///   lidar raises (`ECONNREFUSED`/`ECONNRESET`/`TimedOut`) — all "no data",
    ///   never a hard error.
    /// * `Ok(Some(dg))` — one datagram borrowed from `buf`.
    /// * `Err(e)` — a genuine, unexpected I/O error.
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>>;

    /// Pin the source to the lidar's 5-tuple for kernel-side source filtering.
    /// Called once the lidar IP is known (from config, or after discovery /
    /// self-heal). Default: a no-op, so mocks need not implement it.
    fn connect(&mut self, _peer: SocketAddr) -> io::Result<()> {
        Ok(())
    }

    /// Whether datagrams come from a device on the network right now. `false`
    /// for replayed and scripted sources: a task must then send no control
    /// frames, and treats receive stamps as historical. Default: `true`.
    fn is_live(&self) -> bool {
        true
    }

    /// Hand up to `max` waiting datagrams to `sink`, oldest first, without
    /// blocking, and report how many are still waiting. Each datagram borrows a
    /// buffer only for the duration of the `sink` call.
    ///
    /// Default: call [`recv`](Self::recv) until it yields nothing or `max` is
    /// reached (backlog unknown), so every source drains.
    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        Ok(Drained {
            delivered: drain_by_recv(self, max, sink)?,
            backlog: None,
        })
    }

    /// The source's cumulative loss counters (default: all zero).
    fn capture_counts(&self) -> CaptureCounts {
        CaptureCounts::default()
    }

    /// Drop every datagram the source holds queued for the task (a capture
    /// ring's backlog; for [`AfInetSource`], the kernel buffer, read out under
    /// a count and time bound) and return how many. A task calls it at the end
    /// of `start()`, after a blocking re-provision, and again at the top of
    /// its next cycle, so it begins on fresh data: a batch task on any
    /// source, a plain task only on a buffering one (one that reports
    /// [`ring_slots`](Self::ring_slots)), so a plain task reading a socket
    /// directly keeps its kernel buffer. Default: nothing queued.
    fn discard_queued(&mut self) -> usize {
        0
    }

    /// How many datagrams the source can hold queued (a capture ring's
    /// slots), when it buffers at all. Default: `None`.
    fn ring_slots(&self) -> Option<usize> {
        None
    }

    /// The next problem to report, if any. The driver itself logs nothing: poll
    /// this until `None`, once per cycle and after [`close`](Self::close).
    /// Costs next to nothing when there is none. Default: `None`.
    fn next_event(&mut self) -> Option<SourceEvent> {
        None
    }

    /// Stop the source's threads and finish its recording, so that
    /// [`next_event`](Self::next_event) can report how that went. Dropping the
    /// source does the same, without the report. Default: nothing to do.
    fn close(&mut self) {}
}

/// Lets a boxed source be wrapped again (e.g. `RecordingSource<Box<dyn PacketSource>>`).
impl<P: PacketSource + ?Sized> PacketSource for Box<P> {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        (**self).recv(buf)
    }

    fn connect(&mut self, peer: SocketAddr) -> io::Result<()> {
        (**self).connect(peer)
    }

    fn is_live(&self) -> bool {
        (**self).is_live()
    }

    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        (**self).drain(max, sink)
    }

    fn capture_counts(&self) -> CaptureCounts {
        (**self).capture_counts()
    }

    fn discard_queued(&mut self) -> usize {
        (**self).discard_queued()
    }

    fn ring_slots(&self) -> Option<usize> {
        (**self).ring_slots()
    }

    fn next_event(&mut self) -> Option<SourceEvent> {
        (**self).next_event()
    }

    fn close(&mut self) {
        (**self).close();
    }
}

/// Drop the entries `ring` holds — as many as its backlog when called (what
/// arrives meanwhile stays) — through its ordinary `pop`, into a zero-length
/// buffer (no bytes copied). Returns how many were popped.
pub(crate) fn discard_ring(ring: &mut RingConsumer) -> usize {
    let mut popped = 0;
    for _ in 0..ring.backlog() {
        if ring.pop(&mut []).is_none() {
            break;
        }
        popped += 1;
    }
    popped
}

/// The "no data this cycle" errors: `WouldBlock` always; on a connect()ed
/// socket a booting/absent lidar surfaces ECONNREFUSED (Linux) / ECONNRESET,
/// and a read timeout as TimedOut. None of these are fatal — the stall
/// watchdog handles a persistently silent stream.
pub(crate) fn is_no_data(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::TimedOut
    )
}

/// Fold the [`is_no_data`] errors into `Ok(None)`.
fn fold_no_data<T>(r: io::Result<T>) -> io::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if is_no_data(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The production [`PacketSource`]: an AF_INET `UdpSocket` with a raised
/// `SO_RCVBUF`, optionally `connect()`ed to the lidar's 5-tuple for kernel-side
/// source pinning, and optionally (Linux) with `SO_TIMESTAMPING` receive stamps.
/// Works identically on Linux and macOS — no eBPF, no root.
pub struct AfInetSource {
    socket: UdpSocket,
    /// A problem not yet reported.
    event: Option<SourceEvent>,
    #[cfg(target_os = "linux")]
    rx_ts: Option<linux_rx::RxTimestamper>,
}

impl AfInetSource {
    /// Bind `bind` (e.g. `"0.0.0.0:56301"`), set non-blocking, and raise
    /// `SO_RCVBUF` to [`RECV_BUFFER_BYTES`] (best-effort — the kernel may clamp
    /// it; query [`recv_buffer_size`](Self::recv_buffer_size) for the effective
    /// value). The socket is **unconnected** — call [`connect`](PacketSource::connect)
    /// once the lidar IP is known to enable source filtering. No receive stamps.
    pub fn bind(bind: &str) -> io::Result<Self> {
        Self::bind_with(bind, RxTimestamping::Off)
    }

    /// Like [`bind`](Self::bind), additionally enabling receive timestamps.
    ///
    /// On Linux, `Software`/`Hardware` set `SO_TIMESTAMPING` (an error here is
    /// returned, since the caller asked for it). On other systems the stamps are
    /// always `None`; a non-`Off` mode reports
    /// [`SourceEvent::NoReceiveStamps`] and continues.
    pub fn bind_with(bind: &str, rx: RxTimestamping) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        // SO_RCVBUF via socket2; ignore failure (sizing is an optimization, not a
        // correctness requirement).
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(RECV_BUFFER_BYTES);
        #[cfg(target_os = "linux")]
        {
            let rx_ts = match rx {
                RxTimestamping::Off => None,
                mode => Some(linux_rx::RxTimestamper::enable(&socket, mode)?),
            };
            Ok(Self {
                socket,
                event: None,
                rx_ts,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let event = (rx != RxTimestamping::Off).then_some(SourceEvent::NoReceiveStamps);
            Ok(Self { socket, event })
        }
    }

    /// The bound socket.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// The effective `SO_RCVBUF` the kernel granted (may be below the request on
    /// Linux, and is conventionally reported doubled). For logging.
    pub fn recv_buffer_size(&self) -> io::Result<usize> {
        socket2::SockRef::from(&self.socket).recv_buffer_size()
    }

    /// The locally bound address (for the recorder's synthesised headers).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl PacketSource for AfInetSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        #[cfg(target_os = "linux")]
        if let Some(ts) = self.rx_ts.as_mut() {
            let r = ts.recv(&self.socket, buf);
            if ts.no_hw_stamp() {
                self.event = Some(SourceEvent::NoHardwareStamps);
            }
            return fold_no_data(r);
        }
        fold_no_data(
            self.socket
                .recv_from(buf)
                .map(|(n, src)| Datagram::new(&buf[..n], src)),
        )
    }

    fn connect(&mut self, peer: SocketAddr) -> io::Result<()> {
        // Re-points the already-bound socket at the lidar 5-tuple; no rebind, so
        // it is safe to call again after a self-heal re-provision.
        self.socket.connect(peer)
    }

    fn next_event(&mut self) -> Option<SourceEvent> {
        self.event.take()
    }

    /// Empties the kernel receive buffer: non-blocking reads until there is
    /// nothing left, at most 8,192 datagrams and 50 ms, so a flooding stream
    /// cannot hold start-up. Only
    /// the batch tasks call it on a socket (a plain task keeps its buffer, as
    /// unbuffered). Any error ends it.
    fn discard_queued(&mut self) -> usize {
        let deadline = std::time::Instant::now() + DISCARD_MAX_TIME;
        let mut buf = [0u8; 1_500];
        let mut discarded = 0;
        while discarded < DISCARD_MAX_DATAGRAMS && std::time::Instant::now() < deadline {
            match self.socket.recv_from(&mut buf) {
                Ok(_) => discarded += 1,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        discarded
    }
}

/// Most datagrams `AfInetSource::discard_queued` reads in one call: more
/// than a 4 MiB receive buffer holds of the lidar's datagrams.
const DISCARD_MAX_DATAGRAMS: usize = 8_192;
/// Longest `AfInetSource::discard_queued` reads in one call.
const DISCARD_MAX_TIME: std::time::Duration = std::time::Duration::from_millis(50);

/// Linux `SO_TIMESTAMPING` receive path, through nix's safe `recvmsg` /
/// control-message API (no `unsafe` here). Not compiled on other systems.
#[cfg(target_os = "linux")]
pub(crate) mod linux_rx {
    use std::io::{self, IoSliceMut};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        self, ControlMessageOwned, MsgFlags, SockaddrStorage, TimestampingFlag, Timestamps, sockopt,
    };
    use nix::sys::time::{TimeSpec, TimeValLike};

    use super::{Datagram, RxStamp, RxTimestamping};

    pub(crate) struct RxTimestamper {
        mode: RxTimestamping,
        /// Control-message buffer, allocated once here and reused per recv.
        cmsg: Vec<u8>,
        missing_hw: bool,
        reported_no_hw: bool,
    }

    /// Turn on `SO_TIMESTAMPING` for `mode` (not `Off`). Software stamps are
    /// always requested so `hardware` can fall back.
    pub(crate) fn enable_timestamping(socket: &UdpSocket, mode: RxTimestamping) -> io::Result<()> {
        let mut flags = TimestampingFlag::SOF_TIMESTAMPING_RX_SOFTWARE
            | TimestampingFlag::SOF_TIMESTAMPING_SOFTWARE;
        if mode == RxTimestamping::Hardware {
            flags |= TimestampingFlag::SOF_TIMESTAMPING_RX_HARDWARE
                | TimestampingFlag::SOF_TIMESTAMPING_RAW_HARDWARE;
        }
        socket::setsockopt(socket, sockopt::Timestamping, &flags).map_err(io::Error::from)
    }

    /// The stamp `mode` asks for out of the kernel's `t`: in hardware mode the
    /// card's stamp, else (or when the card gave none) the software stamp.
    /// The flag says a hardware stamp was wanted but missing.
    pub(crate) fn pick_stamp(mode: RxTimestamping, t: &Timestamps) -> (Option<RxStamp>, bool) {
        if mode == RxTimestamping::Hardware {
            if let Some(ns) = timespec_ns(&t.hw_raw) {
                return (Some(RxStamp::hardware(ns)), false);
            }
            return (timespec_ns(&t.system).map(RxStamp::software), true);
        }
        (timespec_ns(&t.system).map(RxStamp::software), false)
    }

    impl RxTimestamper {
        pub(crate) fn enable(socket: &UdpSocket, mode: RxTimestamping) -> io::Result<Self> {
            enable_timestamping(socket, mode)?;
            Ok(Self {
                mode,
                cmsg: nix::cmsg_space!(Timestamps),
                missing_hw: false,
                reported_no_hw: false,
            })
        }

        pub(crate) fn recv<'b>(
            &mut self,
            socket: &UdpSocket,
            buf: &'b mut [u8],
        ) -> io::Result<Datagram<'b>> {
            let (n, src, stamps) = {
                let mut iov = [IoSliceMut::new(&mut buf[..])];
                let msg = socket::recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut iov,
                    Some(&mut self.cmsg),
                    MsgFlags::empty(),
                )
                .map_err(io::Error::from)?;
                let mut stamps = None;
                if let Ok(cmsgs) = msg.cmsgs() {
                    for c in cmsgs {
                        if let ControlMessageOwned::ScmTimestampsns(t) = c {
                            stamps = Some(t);
                        }
                    }
                }
                (
                    msg.bytes,
                    SocketAddr::V4(sockaddr_v4(msg.address.as_ref())),
                    stamps,
                )
            };
            let n = n.min(buf.len());
            let stamp = stamps.and_then(|t| self.pick(&t));
            Ok(Datagram::new(&buf[..n], src).with_rx_stamp(stamp))
        }

        /// Choose the stamp the mode asks for; in hardware mode fall back to the
        /// software stamp when the card supplied none.
        fn pick(&mut self, t: &Timestamps) -> Option<RxStamp> {
            let (stamp, hw_missing) = pick_stamp(self.mode, t);
            self.missing_hw |= hw_missing;
            stamp
        }

        /// Whether a hardware stamp was missing; true once.
        pub(crate) fn no_hw_stamp(&mut self) -> bool {
            let first = self.missing_hw && !self.reported_no_hw;
            self.reported_no_hw |= first;
            first
        }
    }

    /// A received datagram's IPv4 source address (unspecified if none).
    pub(crate) fn sockaddr_v4(addr: Option<&SockaddrStorage>) -> SocketAddrV4 {
        addr.and_then(|a| a.as_sockaddr_in())
            .map_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), |s| {
                SocketAddrV4::from(*s)
            })
    }

    /// A non-zero, non-negative `timespec` as nanoseconds.
    fn timespec_ns(t: &TimeSpec) -> Option<u64> {
        u64::try_from(t.num_nanoseconds())
            .ok()
            .filter(|&ns| ns != 0)
    }
}

/// A scripted [`PacketSource`]: each `recv` pops the next queued frame, or yields
/// `None` (idle / `WouldBlock`) once the queue is empty. Used by the `lidar`/`imu`
/// task tests, and — being public — by **out-of-crate integration tests** that
/// drive a task (via `Mid360Lidar::with_source` et al.) with canned
/// datagrams, no NIC required. This is the public face of the ingest seam.
pub struct ScriptedSource {
    queue: std::collections::VecDeque<(Vec<u8>, Option<RxStamp>)>,
}

impl ScriptedSource {
    /// Build a source that replays `frames` in order (no receive stamps), then
    /// reports idle forever.
    pub fn new(frames: Vec<Vec<u8>>) -> Self {
        Self {
            queue: frames.into_iter().map(|f| (f, None)).collect(),
        }
    }

    /// Like [`new`](Self::new), but each frame carries a scripted receive stamp.
    pub fn with_stamps(frames: Vec<(Vec<u8>, Option<RxStamp>)>) -> Self {
        Self {
            queue: frames.into(),
        }
    }
}

impl PacketSource for ScriptedSource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        match self.queue.pop_front() {
            Some((frame, stamp)) => {
                // A real socket would truncate an oversize datagram too, but a test
                // that scripts a frame larger than the task's recv buffer is almost
                // certainly a mistake (silent truncation would mask the regression
                // it's trying to pin). Catch it in debug builds.
                debug_assert!(
                    frame.len() <= buf.len(),
                    "ScriptedSource frame ({} B) exceeds recv buffer ({} B)",
                    frame.len(),
                    buf.len()
                );
                let n = frame.len().min(buf.len());
                buf[..n].copy_from_slice(&frame[..n]);
                Ok(Some(
                    Datagram::new(&buf[..n], "127.0.0.1:56300".parse().unwrap())
                        .with_rx_stamp(stamp),
                ))
            }
            None => Ok(None),
        }
    }

    fn is_live(&self) -> bool {
        false
    }

    /// As the default, but reports the frames still queued as the backlog.
    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        Ok(Drained {
            delivered: drain_by_recv(self, max, sink)?,
            backlog: Some(self.queue.len()),
        })
    }
}

pub(crate) fn v4_or_unspecified(a: SocketAddr) -> SocketAddrV4 {
    match a {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(v6) => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, v6.port()),
    }
}

/// A stamp of this kind is in the wall clock (`CLOCK_REALTIME`).
const fn is_wall_clock(kind: RxStampKind) -> bool {
    matches!(kind, RxStampKind::Software | RxStampKind::Thread)
}

/// Raw-recorder ring: about 1 s of the ~2,100 pkt/s point stream (~3 MiB,
/// allocated once when recording starts).
const RECORD_SLOTS: usize = 2048;
/// How long the recorder's writer sleeps when its ring is empty.
const RECORD_IDLE: std::time::Duration = std::time::Duration::from_millis(5);
/// How often it looks for data that waits to be written.
const RECORD_FLUSH: std::time::Duration = std::time::Duration::from_secs(1);

/// The format of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordFormat {
    Pcap,
    #[cfg(feature = "compress")]
    Compressed,
}

impl RecordFormat {
    /// An error if this build cannot compress.
    pub(crate) fn new(compress: bool) -> io::Result<Self> {
        match compress {
            false => Ok(Self::Pcap),
            #[cfg(feature = "compress")]
            true => Ok(Self::Compressed),
            #[cfg(not(feature = "compress"))]
            true => Err(needs_compress("a compressed recording")),
        }
    }
}

/// How to record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RecordOptions {
    pub format: RecordFormat,
    /// `SCHED_FIFO` priority of the writer thread, `None` = normal.
    pub priority: Option<u8>,
    /// CPU to pin the writer thread to, `None` = that of the thread it is
    /// started from.
    pub cpu: Option<usize>,
}

impl From<RecordFormat> for RecordOptions {
    fn from(format: RecordFormat) -> Self {
        Self {
            format,
            priority: None,
            cpu: None,
        }
    }
}

#[cfg(not(feature = "compress"))]
fn needs_compress(what: &str) -> io::Error {
    io::Error::new(
        ErrorKind::Unsupported,
        format!("{what} needs the `compress` feature of cu-mid360"),
    )
}

/// The writer thread's output.
enum RecordWriter<W: Write> {
    Pcap(PcapWriter<W>),
    #[cfg(feature = "compress")]
    Compressed(Box<CompressedWriter<W>>),
}

impl<W: Write> RecordWriter<W> {
    fn new(out: W, format: RecordFormat) -> io::Result<Self> {
        Ok(match format {
            RecordFormat::Pcap => Self::Pcap(PcapWriter::new(out)?),
            #[cfg(feature = "compress")]
            RecordFormat::Compressed => Self::Compressed(Box::new(CompressedWriter::new(out)?)),
        })
    }

    fn write(
        &mut self,
        record_ns: u64,
        rx: Option<RxStamp>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> io::Result<()> {
        match self {
            Self::Pcap(w) => w.write_udp_stamped(record_ns, rx, src, dst, payload),
            #[cfg(feature = "compress")]
            Self::Compressed(w) => w.write_udp_stamped(record_ns, rx, src, dst, payload),
        }
    }

    /// `n` records are missing before the next one.
    fn records_lost(&mut self, n: u64) {
        match self {
            Self::Pcap(_) => {
                let _ = n; // A pcap has no place for it.
            }
            #[cfg(feature = "compress")]
            Self::Compressed(w) => w.records_lost(n),
        }
    }

    /// About once a second: write what has waited since the last call.
    fn write_if_idle(&mut self) -> io::Result<()> {
        match self {
            Self::Pcap(_) => Ok(()),
            #[cfg(feature = "compress")]
            Self::Compressed(w) => w.write_if_idle(),
        }
    }

    fn finish(self) -> io::Result<()> {
        match self {
            Self::Pcap(w) => w.into_inner().flush(),
            #[cfg(feature = "compress")]
            Self::Compressed(w) => w.finish().map(drop),
        }
    }
}

/// A recording being replayed.
enum RecordReader {
    Pcap(PcapReader<Box<dyn Read + Send>>),
    #[cfg(feature = "compress")]
    Compressed(Box<CompressedReader<Box<dyn Read + Send>>>),
}

impl RecordReader {
    /// Tells the format by the first bytes.
    fn new(mut reader: impl Read + Send + 'static) -> io::Result<Self> {
        #[cfg(feature = "compress")]
        use crate::compress::{START, is_compressed};
        #[cfg(not(feature = "compress"))]
        const START: usize = 4;
        #[cfg(not(feature = "compress"))]
        let is_compressed = |start: &[u8]| start == b"M36Z";

        let mut start = Vec::with_capacity(START);
        reader.by_ref().take(START as u64).read_to_end(&mut start)?;
        let compressed = is_compressed(&start);
        let whole: Box<dyn Read + Send> = Box::new(io::Cursor::new(start).chain(reader));
        if compressed {
            #[cfg(feature = "compress")]
            return Ok(Self::Compressed(Box::new(CompressedReader::new(whole)?)));
            #[cfg(not(feature = "compress"))]
            return Err(needs_compress("replaying a compressed recording"));
        }
        Ok(Self::Pcap(PcapReader::new(whole)?))
    }

    fn next_udp(&mut self, dst_port: Option<u16>) -> io::Result<Option<UdpDatagram<'_>>> {
        match self {
            Self::Pcap(r) => r.next_udp(dst_port),
            #[cfg(feature = "compress")]
            Self::Compressed(r) => r.next_udp(dst_port),
        }
    }

    /// Lost records, skipped bytes and missing blocks so far. A pcap cannot tell.
    fn missing(&self) -> [u64; 3] {
        match self {
            Self::Pcap(_) => [0; 3],
            #[cfg(feature = "compress")]
            Self::Compressed(r) => [r.lost_records(), r.skipped_bytes(), r.missing_blocks()],
        }
    }

    fn current(&self) -> Option<UdpDatagram<'_>> {
        match self {
            Self::Pcap(r) => r.current(),
            #[cfg(feature = "compress")]
            Self::Compressed(r) => r.current(),
        }
    }
}

/// The raw recorder: pcap (ns timestamps, synthesised Ethernet/IPv4/UDP headers
/// — Wireshark opens it), used by a capture thread and by [`RecordingSource`].
///
/// [`push`](Self::push) copies a datagram into a ring of [`MAX_DATAGRAM`]-byte
/// slots allocated up front (no allocation, lock or log per datagram); a
/// writer thread owns the output, compresses if asked, and polls the ring. If the writer falls a
/// whole ring behind, the oldest records are overwritten and counted. A
/// write error stops the recording, never the caller. Both are sent to `events`. [`finish`](Self::finish) — or dropping it — lets
/// the writer empty the ring, flush and exit.
///
/// Every record time is `CLOCK_REALTIME` at capture: a software or
/// capture-thread stamp as it is, else (a hardware stamp, or none) the wall
/// clock when the datagram was queued. The datagram's own stamp goes into the
/// record's stamp trailer ([`PcapWriter::write_udp_stamped`]).
///
/// A recording never replaces a file: see [`create`](Self::create).
pub(crate) struct PcapRecorder {
    ring: RingProducer,
    /// Datagrams `push` could not queue (larger than a slot).
    oversize: u64,
    /// Records overwritten in the ring, as last seen by the writer.
    overwritten: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    writer: Option<JoinHandle<()>>,
    /// The file being written (`None` for another kind of writer).
    path: Option<PathBuf>,
    events: Sender<SourceEvent>,
}

/// Create `path`, or the first free numbered name next to it. Creating is
/// atomic, so two recorders never share a file.
fn create_numbered(path: &Path) -> io::Result<(File, PathBuf)> {
    let mut name = path.to_path_buf();
    for n in 1u32.. {
        match File::create_new(&name) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let mut next = path.file_stem().unwrap_or_default().to_os_string();
                next.push(format!("-{n}"));
                if let Some(ext) = path.extension() {
                    next.push(".");
                    next.push(ext);
                }
                name.set_file_name(next);
            }
            file => return Ok((file?, name)),
        }
    }
    Err(io::Error::from(ErrorKind::AlreadyExists))
}

impl PcapRecorder {
    /// Record into a new file at `path`, or, if that exists, at the first free
    /// `name-1.pcap`, `name-2.pcap`, … next to it. `local` is written as every
    /// record's destination.
    pub(crate) fn create(
        path: impl AsRef<Path>,
        local: SocketAddrV4,
        options: RecordOptions,
        events: Sender<SourceEvent>,
    ) -> io::Result<Self> {
        let (file, path) = create_numbered(path.as_ref())?;
        let file = BufWriter::with_capacity(64 * 1024, file);
        let mut rec = Self::new(file, local, options, RECORD_SLOTS, events)?;
        rec.path = Some(path);
        Ok(rec)
    }

    /// The file being written.
    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Record into `out` through a ring of `slots` records.
    pub(crate) fn new(
        out: impl Write + Send + 'static,
        local: SocketAddrV4,
        options: RecordOptions,
        slots: usize,
        events: Sender<SourceEvent>,
    ) -> io::Result<Self> {
        // The file header is written here, so an unwritable file fails now.
        let mut file = RecordWriter::new(out, options.format)?;
        let (ring, mut cons) = ring(slots, MAX_DATAGRAM);
        let overwritten = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let (lost, stop, report) = (overwritten.clone(), done.clone(), events.clone());
        let writer = std::thread::Builder::new()
            .name("mid360-pcap".to_string())
            .spawn(move || {
                record_scheduling(&report, options.priority, options.cpu);
                let failed = |e: io::Error| {
                    let _ = report.send(SourceEvent::RecordingFailed(e.to_string()));
                };
                let mut buf = [0u8; MAX_DATAGRAM];
                let mut noted = 0;
                let mut flushed = Instant::now();
                loop {
                    // Read `stop` first: once set, one more pass empties the ring.
                    let last = stop.load(Ordering::Acquire);
                    while let Some(e) = cons.pop(&mut buf) {
                        let dropped = cons.dropped();
                        if dropped > noted {
                            file.records_lost(dropped - noted);
                            noted = dropped;
                        }
                        // A datagram without a wall-clock stamp carries its
                        // recording time in `aux`.
                        let record_ns = match (e.stamp, e.aux) {
                            (Some(s), _) if is_wall_clock(s.kind) => s.ns,
                            (_, Some(at)) => at,
                            (_, None) => 0,
                        };
                        let payload = &buf[..e.len];
                        if let Err(e) = file.write(record_ns, e.stamp, e.src, local, payload) {
                            return failed(e);
                        }
                    }
                    if cons.dropped() > 0 && lost.swap(cons.dropped(), Ordering::Relaxed) == 0 {
                        let _ = report.send(SourceEvent::RecordsDropped(cons.dropped()));
                    }
                    if last {
                        break;
                    }
                    if flushed.elapsed() >= RECORD_FLUSH {
                        flushed = Instant::now();
                        if let Err(e) = file.write_if_idle() {
                            return failed(e);
                        }
                    }
                    std::thread::sleep(RECORD_IDLE);
                }
                if let Err(e) = file.finish() {
                    failed(e);
                }
            })?;
        Ok(Self {
            ring,
            oversize: 0,
            overwritten,
            done,
            writer: Some(writer),
            path: None,
            events,
        })
    }

    /// Queue one datagram for recording. One without a wall-clock stamp (a
    /// hardware stamp, or none) is recorded at the wall-clock time now; its own
    /// stamp, if any, goes into the record's trailer, so a replay yields it.
    pub(crate) fn push(&mut self, data: &[u8], src: SocketAddrV4, stamp: Option<RxStamp>) {
        let recorded_at = (!stamp.is_some_and(|s| is_wall_clock(s.kind))).then(wall_now_ns);
        if !self.ring.push(data, src, stamp, recorded_at) {
            self.oversize += 1;
        }
    }

    /// [`stop`](Self::stop), returning the records lost.
    #[cfg(test)]
    pub(crate) fn finish(mut self) -> u64 {
        self.stop();
        self.overwritten.load(Ordering::Relaxed) + self.oversize
    }

    /// Let the writer empty the ring, flush and exit, and report the records
    /// lost (overwritten or larger than a slot). Dropping does the same.
    pub(crate) fn stop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(w) = self.writer.take() {
            let _ = w.join();
            let lost = self.overwritten.load(Ordering::Relaxed) + self.oversize;
            if lost > 0 {
                let _ = self.events.send(SourceEvent::RecordsDropped(lost));
            }
        }
    }
}

impl Drop for PcapRecorder {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Wraps a [`PacketSource`] and records every datagram it yields — through
/// [`recv`](PacketSource::recv) or [`drain`](PacketSource::drain) — into a
/// pcap, through a writer thread fed by a 2,048-record ring that overwrites
/// the oldest record if the disk falls behind; the source is
/// never blocked. Every record time is in one clock, `CLOCK_REALTIME`: the
/// datagram's software or capture-thread stamp, else (a hardware stamp, or
/// none) the wall-clock time of recording; the datagram's own stamp and its
/// kind are kept in the record (see [`crate::pcap`]), and a replay hands them
/// back. Dropping the source (task `stop()` does) lets the writer drain its
/// ring, flush and exit.
pub struct RecordingSource<S: PacketSource> {
    inner: S,
    recorder: PcapRecorder,
    events: Receiver<SourceEvent>,
}

impl<S: PacketSource> RecordingSource<S> {
    /// Record `inner` into a new file at `path`. An existing file is never
    /// replaced: the recording then goes to the first free `name-1.pcap`,
    /// `name-2.pcap`, … next to it ([`path`](Self::path) tells which).
    /// `local` is the host address written as the destination of every record.
    pub fn create(inner: S, path: impl AsRef<Path>, local: SocketAddr) -> io::Result<Self> {
        Self::create_as(inner, path, local, RecordFormat::Pcap.into())
    }

    /// [`create`](Self::create), but compressed (see [`crate::compress`]). The
    /// writer thread does the work.
    #[cfg(feature = "compress")]
    pub fn create_compressed(
        inner: S,
        path: impl AsRef<Path>,
        local: SocketAddr,
    ) -> io::Result<Self> {
        Self::create_as(inner, path, local, RecordFormat::Compressed.into())
    }

    pub(crate) fn create_as(
        inner: S,
        path: impl AsRef<Path>,
        local: SocketAddr,
        options: RecordOptions,
    ) -> io::Result<Self> {
        let (tx, events) = channel();
        Ok(Self {
            inner,
            recorder: PcapRecorder::create(path, v4_or_unspecified(local), options, tx)?,
            events,
        })
    }

    /// The file being written (`None` after [`to_writer`](Self::to_writer)).
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.recorder.path()
    }

    /// Record `inner` into any writer (tests record into memory).
    pub fn to_writer(
        inner: S,
        out: impl Write + Send + 'static,
        local: SocketAddr,
    ) -> io::Result<Self> {
        let (tx, events) = channel();
        Ok(Self {
            inner,
            recorder: PcapRecorder::new(
                out,
                v4_or_unspecified(local),
                RecordFormat::Pcap.into(),
                RECORD_SLOTS,
                tx,
            )?,
            events,
        })
    }
}

/// The recorder's tap on one datagram.
fn tap(recorder: &mut PcapRecorder, dg: &Datagram<'_>) {
    recorder.push(dg.data, v4_or_unspecified(dg.src), dg.rx_stamp);
}

impl<S: PacketSource> PacketSource for RecordingSource<S> {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        let dg = self.inner.recv(buf)?;
        if let Some(d) = dg.as_ref() {
            tap(&mut self.recorder, d);
        }
        Ok(dg)
    }

    fn connect(&mut self, peer: SocketAddr) -> io::Result<()> {
        self.inner.connect(peer)
    }

    fn is_live(&self) -> bool {
        self.inner.is_live()
    }

    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        let recorder = &mut self.recorder;
        self.inner.drain(max, &mut |dg| {
            tap(recorder, dg);
            sink(dg);
        })
    }

    fn capture_counts(&self) -> CaptureCounts {
        self.inner.capture_counts()
    }

    fn discard_queued(&mut self) -> usize {
        self.inner.discard_queued()
    }

    fn ring_slots(&self) -> Option<usize> {
        self.inner.ring_slots()
    }

    fn next_event(&mut self) -> Option<SourceEvent> {
        self.inner
            .next_event()
            .or_else(|| self.events.try_recv().ok())
    }

    fn close(&mut self) {
        self.inner.close();
        self.recorder.stop();
    }
}

/// Replays the UDP datagrams of a recording: a compressed one
/// (`compress` feature), or a classic pcap (as written by
/// [`RecordingSource`], or an ordinary Wireshark capture of the lidar) as a
/// [`PacketSource`]. Each datagram carries the receive stamp the recording
/// kept for it, of its original kind and value (none if it had none); a
/// foreign capture's record times are taken as [`RxStampKind::Software`]
/// stamps. A merged file (several streams, e.g. a Wireshark capture) is fine:
/// the port filter picks one stream.
///
/// * A reader plus a destination-port filter (`dst_port`, e.g. 56301
///   for points) and optional pacing.
/// * **Unpaced** by default: one datagram per `recv` as fast as the caller
///   polls. [`paced`](Self::paced) instead releases each datagram once the
///   supplied clock has advanced by its record-time offset from the first one
///   (record times are all `CLOCK_REALTIME`, whatever clock the stamps are in).
/// * At end of file (or a truncated tail, or a corrupt record, reported as
///   [`SourceEvent::ReplayStopped`])
///   it reports idle forever.
pub struct PcapReplaySource {
    reader: RecordReader,
    dst_port: Option<u16>,
    /// The reader's current datagram is held back by pacing.
    pending: bool,
    pacing: Option<Pacing>,
    finished: bool,
    /// A problem not yet reported.
    event: Option<SourceEvent>,
    /// `RecordReader::missing`, as last reported.
    missing: [u64; 3],
    /// A capture ring between the paced release and [`drain`](PacketSource::drain)
    /// (see [`buffered`](PcapReplaySource::buffered)), and its slots.
    buffer: Option<(RingProducer, RingConsumer)>,
    buffer_slots: Option<usize>,
}

/// Pacing state. Only the clock's *elapsed* time is used, so its epoch does not
/// matter.
struct Pacing {
    now_ns: Box<dyn FnMut() -> u64 + Send>,
    /// `(first capture ts, clock at first release)`.
    anchor: Option<(u64, u64)>,
}

impl PcapReplaySource {
    /// Open the recording at `path`. `dst_port = None` replays every UDP datagram.
    pub fn open(path: impl AsRef<Path>, dst_port: Option<u16>) -> io::Result<Self> {
        Self::from_reader(File::open(path)?, dst_port)
    }

    /// Replay a capture from any reader (tests use an in-memory cursor).
    pub fn from_reader(
        reader: impl Read + Send + 'static,
        dst_port: Option<u16>,
    ) -> io::Result<Self> {
        Ok(Self {
            reader: RecordReader::new(reader)?,
            dst_port,
            pending: false,
            pacing: None,
            finished: false,
            event: None,
            missing: [0; 3],
            buffer: None,
            buffer_slots: None,
        })
    }

    /// Release datagrams against `now_ns`, any clock in nanoseconds (a
    /// simulation passes its own): the first goes out on the first `recv`; each
    /// later one only once the clock has advanced by at least its
    /// capture-time offset from the first.
    #[must_use]
    pub fn paced(mut self, now_ns: impl FnMut() -> u64 + Send + 'static) -> Self {
        self.pacing = Some(Pacing {
            now_ns: Box::new(now_ns),
            anchor: None,
        });
        self
    }

    /// [`paced`](Self::paced) against real time (a monotonic clock started now).
    #[must_use]
    pub fn paced_realtime(self) -> Self {
        let t0 = std::time::Instant::now();
        self.paced(move || u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX))
    }

    /// Pass paced datagrams through a capture ring of `slots` entries, as a
    /// live [`CaptureSource`](crate::CaptureSource) does: each [`drain`](PacketSource::drain) first
    /// moves every datagram that has come due into the ring (overwriting, and
    /// counting, the oldest when it is full), then hands out up to `max` from
    /// it and reports the rest as the backlog. Only affects `drain` of a
    /// [`paced`](Self::paced) replay; `recv` is unchanged.
    #[must_use]
    pub fn buffered(mut self, slots: usize) -> Self {
        self.buffer = Some(ring(slots, MAX_DATAGRAM));
        self.buffer_slots = Some(slots.max(1));
        self
    }

    /// True once the end of the capture has been reached and nothing is pending.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished && !self.pending
    }
}

impl PacketSource for PcapReplaySource {
    fn recv<'b>(&mut self, buf: &'b mut [u8]) -> io::Result<Option<Datagram<'b>>> {
        if !self.pending && !self.finished {
            match self.reader.next_udp(self.dst_port) {
                Ok(Some(_)) => self.pending = true,
                Ok(None) => self.finished = true,
                Err(e) if e.kind() == ErrorKind::InvalidData => {
                    self.event = Some(SourceEvent::ReplayStopped(e.to_string()));
                    self.finished = true;
                }
                Err(e) => return Err(e),
            }
            let missing = self.reader.missing();
            if missing != self.missing && (self.finished || self.missing == [0; 3]) {
                self.missing = missing;
                self.event = Some(SourceEvent::ReplayIncomplete {
                    lost_records: missing[0],
                    skipped_bytes: missing[1],
                    missing_blocks: missing[2],
                });
            }
        }
        let Some(d) = self.reader.current().filter(|_| self.pending) else {
            return Ok(None);
        };
        let mut replay_lag_ns = None;
        if let Some(p) = self.pacing.as_mut() {
            let now = (p.now_ns)();
            let (ts0, clk0) = *p.anchor.get_or_insert((d.ts_ns, now));
            let (elapsed, due) = (now.saturating_sub(clk0), d.ts_ns.saturating_sub(ts0));
            if elapsed < due {
                return Ok(None); // not due yet
            }
            replay_lag_ns = Some(elapsed - due);
        }
        self.pending = false;
        let n = d.payload.len().min(buf.len());
        buf[..n].copy_from_slice(&d.payload[..n]);
        Ok(Some(Datagram {
            data: &buf[..n],
            src: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(d.src_ip), d.src_port)),
            rx_stamp: d.rx_kind.map(|kind| RxStamp { ns: d.rx_ns, kind }),
            replay_lag_ns,
        }))
    }

    fn is_live(&self) -> bool {
        false
    }

    fn drain(&mut self, max: usize, sink: &mut dyn FnMut(&Datagram<'_>)) -> io::Result<Drained> {
        let clock_now = self.pacing.as_mut().map(|p| (p.now_ns)());
        let (Some(now), Some((mut prod, mut cons))) = (clock_now, self.buffer.take()) else {
            // Unbuffered or unpaced: the default, one `recv` per datagram.
            return Ok(Drained {
                delivered: drain_by_recv(self, max, sink)?,
                backlog: None,
            });
        };
        let mut buf = [0u8; MAX_DATAGRAM];
        // Everything due by now enters the ring, remembering its due time on the
        // pacing clock so the lag can be computed when it is handed out.
        let pumped = loop {
            match self.recv(&mut buf) {
                Ok(Some(dg)) => {
                    let due = dg.replay_lag_ns.map(|lag| now.saturating_sub(lag));
                    prod.push(dg.data, v4_or_unspecified(dg.src), dg.rx_stamp, due);
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let mut delivered = 0;
        while delivered < max
            && let Some(e) = cons.pop(&mut buf)
        {
            sink(&Datagram {
                data: &buf[..e.len],
                src: SocketAddr::V4(e.src),
                rx_stamp: e.stamp,
                replay_lag_ns: e.aux.map(|due| now.saturating_sub(due)),
            });
            delivered += 1;
        }
        let backlog = Some(cons.backlog());
        self.buffer = Some((prod, cons));
        pumped.map(|()| Drained { delivered, backlog })
    }

    fn capture_counts(&self) -> CaptureCounts {
        CaptureCounts {
            ring_dropped: self.buffer.as_ref().map_or(0, |(_, c)| c.dropped()),
            ..CaptureCounts::default()
        }
    }

    /// Drops what the buffer ring holds (what has not come due stays in the
    /// file, released on schedule).
    fn discard_queued(&mut self) -> usize {
        self.buffer.as_mut().map_or(0, |(_, c)| discard_ring(c))
    }

    fn ring_slots(&self) -> Option<usize> {
        self.buffer_slots
    }

    fn next_event(&mut self) -> Option<SourceEvent> {
        self.event.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A settable nanosecond clock for the paced-replay tests.
    #[derive(Clone, Default)]
    struct MockNs(Arc<AtomicU64>);

    impl MockNs {
        fn set_value(&self, ns: u64) {
            self.0.store(ns, Ordering::Relaxed);
        }
    }

    fn mock_clock() -> (impl FnMut() -> u64 + 'static, MockNs) {
        let m = MockNs::default();
        let c = m.clone();
        (move || c.0.load(Ordering::Relaxed), m)
    }

    #[test]
    fn af_inet_source_binds_sets_rcvbuf_and_reads_nothing_when_idle() {
        let src = AfInetSource::bind("127.0.0.1:0").expect("bind ephemeral");
        // The kernel granted *some* receive buffer (often clamped/doubled).
        assert!(src.recv_buffer_size().expect("rcvbuf readable") > 0);
        let mut src = src;
        let mut buf = [0u8; 64];
        // Nothing was sent → non-blocking recv is "no data", not an error.
        assert!(src.recv(&mut buf).expect("recv ok").is_none());
    }

    /// A direct socket's `discard_queued` empties the kernel buffer (what a
    /// batch task calls at start).
    #[test]
    fn af_inet_source_discards_what_is_queued() {
        let mut rx = AfInetSource::bind("127.0.0.1:0").expect("bind rx");
        let to = rx.local_addr().expect("local addr");
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        for i in 0..20u8 {
            tx.send_to(&[i; 1_380], to).expect("send");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(rx.discard_queued(), 20);
        let mut buf = [0u8; 1_500];
        assert!(rx.recv(&mut buf).expect("recv ok").is_none(), "empty");
        assert_eq!(rx.discard_queued(), 0, "nothing left");
        tx.send_to(b"after", to).expect("send");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let dg = rx.recv(&mut buf).expect("recv ok").expect("delivered");
        assert_eq!(dg.data, b"after");
    }

    #[test]
    fn af_inet_source_delivers_a_sent_datagram() {
        let mut rx = AfInetSource::bind("127.0.0.1:0").expect("bind rx");
        // Discover the bound port to send to it.
        let rx_addr = {
            // Reach the inner socket's local addr via a throwaway recv buffer trick:
            // bind a sender and connect to rx's address.
            socket2::SockRef::from(&rx.socket)
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
        };
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        tx.send_to(b"hello", rx_addr).expect("send");
        // Give the loopback datagram a moment, then read it.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut buf = [0u8; 64];
        let dg = rx
            .recv(&mut buf)
            .expect("recv ok")
            .expect("a datagram arrived");
        assert_eq!(dg.data, b"hello");
    }

    /// Send `payload` to `rx` until it arrives — on Linux, until it arrives
    /// *stamped* — or a 2 s deadline passes. Linux turns on RX stamping through a
    /// static key flipped from a deferred work item (`net_enable_timestamp`), so
    /// a datagram arriving within moments of the `setsockopt` can go unstamped;
    /// production only loses stamps on the first packets after bind. Returns the
    /// wall clock before the first send, and what arrived.
    fn send_until_received(
        rx: &mut AfInetSource,
        tx: &UdpSocket,
        payload: &[u8],
    ) -> (u64, Vec<u8>, SocketAddr, Option<RxStamp>) {
        use std::time::{Duration, Instant};
        let to = rx.local_addr().expect("local addr");
        let first_send = wall_now_ns();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 64];
        while Instant::now() < deadline {
            tx.send_to(payload, to).expect("send");
            let sent = Instant::now();
            while sent.elapsed() < Duration::from_millis(20) {
                match rx.recv(&mut buf).expect("recv ok") {
                    Some(dg) if dg.rx_stamp.is_some() || !cfg!(target_os = "linux") => {
                        return (first_send, dg.data.to_vec(), dg.src, dg.rx_stamp);
                    }
                    Some(_) => {} // unstamped during warm-up: send again
                    None => std::thread::yield_now(),
                }
            }
        }
        panic!("no (stamped) datagram within 2 s");
    }

    /// Software stamps over loopback: on Linux the kernel must stamp the datagram
    /// near the wall clock; elsewhere the stamp is `None` by design.
    #[test]
    fn software_rx_timestamping_stamps_on_linux_and_is_none_elsewhere() {
        let mut rx =
            AfInetSource::bind_with("127.0.0.1:0", RxTimestamping::Software).expect("bind rx");
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        let (before, data, src, stamp) = send_until_received(&mut rx, &tx, b"stamp me");
        assert_eq!(data, b"stamp me");
        assert_eq!(src, tx.local_addr().unwrap());
        if cfg!(target_os = "linux") {
            let s = stamp.expect("Linux software stamp");
            assert_eq!(s.kind, RxStampKind::Software);
            let after = wall_now_ns();
            assert!(
                s.ns + 1_000_000 >= before && s.ns <= after,
                "stamp {} outside [{before}, {after}]",
                s.ns
            );
        } else {
            assert!(stamp.is_none());
        }
        // Idle after the datagram.
        let mut buf = [0u8; 64];
        assert!(rx.recv(&mut buf).expect("recv ok").is_none());
    }

    /// Hardware mode on loopback (no NIC stamping): must fall back to software
    /// stamps on Linux rather than yield nothing.
    #[test]
    fn hardware_rx_timestamping_falls_back_to_software_on_loopback() {
        let mut rx =
            AfInetSource::bind_with("127.0.0.1:0", RxTimestamping::Hardware).expect("bind rx");
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        let (_, _, _, stamp) = send_until_received(&mut rx, &tx, b"x");
        if cfg!(target_os = "linux") {
            assert_eq!(
                stamp.map(|s| s.kind),
                Some(RxStampKind::Software),
                "loopback has no hardware stamps → software fallback"
            );
        } else {
            assert!(stamp.is_none());
        }
    }

    #[test]
    fn only_sockets_are_live() {
        assert!(AfInetSource::bind("127.0.0.1:0").unwrap().is_live());
        let scripted: Box<dyn PacketSource> = Box::new(ScriptedSource::new(vec![]));
        assert!(!scripted.is_live(), "forwarded through Box");
        let rec =
            RecordingSource::to_writer(scripted, Vec::new(), "0.0.0.0:1".parse().unwrap()).unwrap();
        assert!(!rec.is_live(), "forwarded through the recorder");
        let replay = PcapReplaySource::from_reader(io::Cursor::new(record(vec![])), None).unwrap();
        assert!(!replay.is_live());
    }

    #[test]
    fn scripted_source_carries_scripted_stamps() {
        let mut src = ScriptedSource::with_stamps(vec![
            (vec![1, 2], Some(RxStamp::software(42))),
            (vec![3], None),
            (vec![4], Some(RxStamp::hardware(7))),
        ]);
        let mut buf = [0u8; 8];
        assert_eq!(
            src.recv(&mut buf).unwrap().unwrap().rx_stamp,
            Some(RxStamp::software(42))
        );
        assert_eq!(src.recv(&mut buf).unwrap().unwrap().rx_stamp, None);
        assert_eq!(
            src.recv(&mut buf).unwrap().unwrap().rx_stamp,
            Some(RxStamp::hardware(7))
        );
        assert!(src.recv(&mut buf).unwrap().is_none());
    }

    /// 50 frames whose stamps cycle software / none / hardware.
    fn scripted_frames() -> Vec<(Vec<u8>, Option<RxStamp>)> {
        (0u64..50)
            .map(|i| {
                let len = 1 + (i as usize * 29) % 1400;
                let frame: Vec<u8> = (0..len).map(|b| (b as u64 ^ i) as u8).collect();
                let ns = 1_700_000_000_000_000_000 + i * 480_017;
                let stamp = match i % 3 {
                    0 => Some(RxStamp::software(ns)),
                    1 => None,
                    _ => Some(RxStamp::hardware(ns)),
                };
                (frame, stamp)
            })
            .collect()
    }

    /// An in-memory writer the test keeps a handle on.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn record(frames: Vec<(Vec<u8>, Option<RxStamp>)>) -> Vec<u8> {
        let local: SocketAddr = "192.168.1.5:56301".parse().unwrap();
        let out = Shared::default();
        let mut rec =
            RecordingSource::to_writer(ScriptedSource::with_stamps(frames), out.clone(), local)
                .expect("recorder");
        let mut buf = [0u8; 1500];
        while rec.recv(&mut buf).expect("recv").is_some() {}
        drop(rec); // joins the writer
        std::mem::take(&mut *out.0.lock().unwrap())
    }

    #[test]
    fn record_then_replay_round_trips_datagrams_and_stamps() {
        let frames = scripted_frames();
        let bytes = record(frames.clone());
        let mut replay =
            PcapReplaySource::from_reader(io::Cursor::new(bytes), Some(56301)).expect("replay");
        let mut buf = [0u8; 1500];
        for (i, (frame, stamp)) in frames.iter().enumerate() {
            let dg = replay
                .recv(&mut buf)
                .expect("recv")
                .unwrap_or_else(|| panic!("datagram {i} missing"));
            assert_eq!(dg.data, &frame[..], "datagram {i} bytes");
            assert_eq!(dg.rx_stamp, *stamp, "datagram {i} stamp and its kind");
            assert_eq!(dg.replay_lag_ns, None, "unpaced");
            assert_eq!(dg.src, "127.0.0.1:56300".parse::<SocketAddr>().unwrap());
        }
        assert!(replay.recv(&mut buf).expect("recv").is_none());
        assert!(replay.is_finished());
    }

    #[test]
    fn replay_filters_by_destination_port() {
        let bytes = record(scripted_frames());
        let mut replay =
            PcapReplaySource::from_reader(io::Cursor::new(bytes), Some(56401)).expect("replay");
        let mut buf = [0u8; 1500];
        assert!(replay.recv(&mut buf).expect("recv").is_none());
        assert!(replay.is_finished());
    }

    #[test]
    fn paced_replay_releases_against_the_supplied_clock() {
        // Three frames 1 ms apart in capture time.
        let frames: Vec<_> = (0u64..3)
            .map(|i| {
                (
                    vec![i as u8],
                    Some(RxStamp::software(5_000_000_000 + i * 1_000_000)),
                )
            })
            .collect();
        let bytes = record(frames);
        let (clock, mock) = mock_clock();
        mock.set_value(100);
        let mut replay = PcapReplaySource::from_reader(io::Cursor::new(bytes), None)
            .expect("replay")
            .paced(clock);
        let mut buf = [0u8; 8];
        // First is released immediately and anchors the pacing.
        let dg = replay.recv(&mut buf).unwrap().unwrap();
        assert_eq!((dg.data, dg.replay_lag_ns), (&[0u8][..], Some(0)));
        // Second is due 1 ms later on the supplied clock.
        assert!(replay.recv(&mut buf).unwrap().is_none());
        mock.set_value(100 + 999_999);
        assert!(replay.recv(&mut buf).unwrap().is_none());
        mock.set_value(100 + 1_000_000);
        let dg = replay.recv(&mut buf).unwrap().unwrap();
        assert_eq!((dg.data, dg.replay_lag_ns), (&[1u8][..], Some(0)));
        // A late poll releases the overdue one at once, 8 ms late.
        mock.set_value(100 + 10_000_000);
        let dg = replay.recv(&mut buf).unwrap().unwrap();
        assert_eq!((dg.data, dg.replay_lag_ns), (&[2u8][..], Some(8_000_000)));
        assert!(replay.recv(&mut buf).unwrap().is_none());
        assert!(replay.is_finished());
    }

    #[test]
    fn buffered_paced_replay_drains_through_a_ring_like_a_live_capture() {
        // Ten frames 1 ms apart; a 3-slot ring.
        let frames: Vec<_> = (0u64..10)
            .map(|i| {
                (
                    vec![i as u8],
                    Some(RxStamp::software(9_000_000 + i * 1_000_000)),
                )
            })
            .collect();
        let bytes = record(frames);
        let (clock, mock) = mock_clock();
        mock.set_value(500);
        let mut replay = PcapReplaySource::from_reader(io::Cursor::new(bytes), None)
            .expect("replay")
            .paced(clock)
            .buffered(3);
        let mut got = Vec::new();
        let mut take = |r: &mut PcapReplaySource, max| {
            let mut v = Vec::new();
            let d = r
                .drain(max, &mut |dg| v.push((dg.data[0], dg.replay_lag_ns)))
                .unwrap();
            got.extend(v.iter().map(|x| x.0));
            (v, d)
        };
        // At the anchor only frame 0 is due.
        let (v, d) = take(&mut replay, 8);
        assert_eq!((v, d.backlog), (vec![(0, Some(0))], Some(0)));
        // 1.5 ms later frame 1 is due, 0.5 ms ago.
        mock.set_value(500 + 1_500_000);
        let (v, _) = take(&mut replay, 8);
        assert_eq!(v, vec![(1, Some(500_000))]);
        // The loop stalls 20 ms: frames 2..=9 come due, the ring keeps the
        // newest three and counts five overwritten; a drain of 2 leaves 1.
        mock.set_value(500 + 20_000_000);
        let (v, d) = take(&mut replay, 2);
        assert_eq!(v.iter().map(|x| x.0).collect::<Vec<_>>(), vec![7, 8]);
        assert_eq!(v[0].1, Some(13_000_000), "lag from its own due time");
        assert_eq!((d.delivered, d.backlog), (2, Some(1)));
        assert_eq!(replay.capture_counts().ring_dropped, 5);
        let (v, d) = take(&mut replay, 8);
        assert_eq!((v.len(), d.backlog), (1, Some(0)));
        assert_eq!(got, vec![0, 1, 7, 8, 9]);
        assert!(replay.is_finished());
    }

    #[test]
    fn recording_failure_disables_recording_but_keeps_the_stream() {
        /// A writer that accepts the global header then fails.
        struct Failing(usize);
        impl Write for Failing {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("disk full"));
                }
                self.0 -= 1;
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let src = ScriptedSource::new(vec![vec![1], vec![2], vec![3]]);
        let mut rec = RecordingSource::to_writer(src, Failing(1), "0.0.0.0:1".parse().unwrap())
            .expect("header written");
        let mut buf = [0u8; 8];
        for want in 1..=3u8 {
            assert_eq!(rec.recv(&mut buf).unwrap().unwrap().data, &[want]);
        }
        drop(rec); // the writer already stopped; closing must not hang or panic
    }

    #[test]
    fn a_failed_recording_is_reported_and_the_data_goes_on() {
        /// Takes the global header, then is full.
        struct Full(bool);
        impl Write for Full {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(io::Error::from(ErrorKind::StorageFull));
                }
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let inner = ScriptedSource::new(vec![vec![1], vec![2]]);
        let local = "127.0.0.1:1".parse().unwrap();
        let mut src = RecordingSource::to_writer(inner, Full(false), local).expect("source");
        let mut buf = [0u8; 8];
        assert!(src.recv(&mut buf).unwrap().is_some());
        src.close();
        let event = src.next_event().expect("reported");
        assert!(matches!(event, SourceEvent::RecordingFailed(_)), "{event}");
        assert_eq!(src.next_event(), None, "once");
        assert!(src.recv(&mut buf).unwrap().is_some());
    }

    #[test]
    fn a_full_recorder_drops_the_oldest_and_counts_them_without_blocking() {
        /// Passes the global header, then blocks every write until released.
        struct Gate(Arc<AtomicBool>, usize, Shared);
        impl Write for Gate {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.1 += 1;
                while self.1 > 1 && !self.0.load(Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                self.2.write(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let open = Arc::new(AtomicBool::new(false));
        let out = Shared::default();
        let gate = Gate(open.clone(), 0, out.clone());
        let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1);
        let (tx, events) = channel();
        let mut rec =
            PcapRecorder::new(gate, local, RecordFormat::Pcap.into(), 2, tx).expect("recorder");
        for i in 0..10u8 {
            rec.push(&[i], local, None);
        }
        // Two in the ring, at most one in the blocked writer: the rest were
        // overwritten.
        open.store(true, Ordering::Release);
        let dropped = rec.finish();
        assert!((7..=8).contains(&dropped), "dropped {dropped}");
        let last = events.try_iter().last();
        assert_eq!(last, Some(SourceEvent::RecordsDropped(dropped)));
        let bytes = std::mem::take(&mut *out.0.lock().unwrap());
        let mut r = crate::pcap::PcapReader::new(&bytes[..]).expect("pcap");
        let mut written = Vec::new();
        while let Some(d) = r.next_udp(None).unwrap() {
            assert_eq!(d.rx_kind, None, "unstamped datagrams are recorded as such");
            written.push(d.payload[0]);
        }
        assert_eq!(
            written.len() as u64 + dropped,
            10,
            "every record written or counted"
        );
        assert_eq!(written[written.len() - 2..], [8, 9], "the newest survive");
    }

    /// A recording mixing hardware stamps (a NIC clock near zero), software
    /// and thread stamps and unstamped datagrams keeps every record time in one
    /// clock (the wall clock while recording), so a paced replay releases each
    /// record on schedule and hands back its original stamp (finding 6).
    #[test]
    fn recording_keeps_one_clock_and_paced_replay_restores_the_original_stamps() {
        use std::time::Duration;
        let out = Shared::default();
        let local = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 5), 56301);
        let lidar = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 3), 56300);
        let mut rec = PcapRecorder::new(
            out.clone(),
            local,
            RecordFormat::Pcap.into(),
            64,
            channel().0,
        )
        .expect("recorder");
        let start = wall_now_ns();
        let mut sent = Vec::new();
        for i in 0..24u64 {
            std::thread::sleep(Duration::from_millis(1));
            let w = wall_now_ns();
            let stamp = match i % 4 {
                0 => Some(RxStamp::hardware(3_000 + i * 1_000_000)),
                1 => Some(RxStamp::software(w - 20_000)),
                2 => Some(RxStamp::thread(w)),
                _ => None,
            };
            rec.push(&[i as u8], lidar, stamp);
            sent.push(stamp);
        }
        let end = wall_now_ns();
        assert_eq!(rec.finish(), 0);
        let bytes = std::mem::take(&mut *out.0.lock().unwrap());
        let mut r = crate::pcap::PcapReader::new(&bytes[..]).expect("pcap");
        let mut times = Vec::new();
        while let Some(d) = r.next_udp(None).unwrap() {
            assert!(
                (start - 1_000_000..=end).contains(&d.ts_ns),
                "record {} at {} is outside the recording [{start}, {end}]",
                d.payload[0],
                d.ts_ns
            );
            times.push(d.ts_ns);
        }
        assert_eq!(times.len(), 24);
        let (clock, mock) = mock_clock();
        let mut replay = PcapReplaySource::from_reader(io::Cursor::new(bytes), None)
            .expect("replay")
            .paced(clock);
        let mut buf = [0u8; 8];
        let mut got = Vec::new();
        let step = 100_000;
        let mut now = 0;
        while got.len() < 24 && now < end - start + 10_000_000 {
            mock.set_value(now);
            while let Some(dg) = replay.recv(&mut buf).unwrap() {
                let i = usize::from(dg.data[0]);
                let due = times[i] - times[0];
                assert!(
                    now >= due && now < due + step,
                    "record {i} released at {now}, due at {due}"
                );
                assert_eq!(dg.rx_stamp, sent[i], "record {i}: original stamp");
                got.push(i);
            }
            now += step;
        }
        assert_eq!(got, (0..24).collect::<Vec<_>>(), "every record, in order");
    }

    #[test]
    fn a_recorded_buffered_replay_still_drains_through_its_ring() {
        let frames: Vec<_> = (0u64..10)
            .map(|i| (vec![i as u8], Some(RxStamp::software(1_000 + i * 1_000))))
            .collect();
        let (clock, mock) = mock_clock();
        let replay = PcapReplaySource::from_reader(io::Cursor::new(record(frames.clone())), None)
            .expect("replay")
            .paced(clock)
            .buffered(16);
        let out = Shared::default();
        let mut rec =
            RecordingSource::to_writer(replay, out.clone(), "0.0.0.0:1".parse().unwrap()).unwrap();
        let mut got = Vec::new();
        let d = rec.drain(1, &mut |dg| got.push(dg.data[0])).unwrap();
        assert_eq!((d.delivered, d.backlog), (1, Some(0)));
        mock.set_value(1_000_000);
        let d = rec.drain(4, &mut |dg| got.push(dg.data[0])).unwrap();
        assert_eq!(
            (d.delivered, d.backlog),
            (4, Some(5)),
            "the ring's backlog shows through"
        );
        while rec
            .drain(8, &mut |dg| got.push(dg.data[0]))
            .unwrap()
            .delivered
            > 0
        {}
        drop(rec);
        assert_eq!(got, (0..10).collect::<Vec<u8>>());
        let bytes = std::mem::take(&mut *out.0.lock().unwrap());
        let mut r = crate::pcap::PcapReader::new(&bytes[..]).expect("pcap");
        let mut n = 0;
        while r.next_udp(None).unwrap().is_some() {
            n += 1;
        }
        assert_eq!(n, 10, "every drained datagram was recorded");
    }

    /// Each record is in a compressed recording or counted there as lost.
    #[cfg(feature = "compress")]
    #[test]
    fn a_compressed_recording_counts_what_a_slow_disk_lost() {
        /// Blocks the writer from the first block on, until released.
        struct Gate(Arc<AtomicBool>, usize, Shared);
        impl Write for Gate {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.1 += 1;
                while self.1 > 1 && !self.0.load(Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                self.2.write(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let open = Arc::new(AtomicBool::new(false));
        let out = Shared::default();
        let gate = Gate(open.clone(), 0, out.clone());
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let options = RecordFormat::Compressed.into();
        let mut rec = PcapRecorder::new(gate, to, options, 300, channel().0).unwrap();
        for i in 0..2_000u16 {
            rec.push(&i.to_le_bytes(), to, None);
            if i % 100 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        open.store(true, Ordering::Release);
        let dropped = rec.finish();
        assert!(dropped > 0);
        let file = std::mem::take(&mut *out.0.lock().unwrap());
        let mut r = CompressedReader::new(&file[..]).unwrap();
        let mut n = 0;
        while r.next_udp(None).unwrap().is_some() {
            n += 1;
        }
        assert_eq!((r.lost_records(), n + dropped), (dropped, 2_000));
    }

    /// What a slow disk lost is in the compressed recording, and a replay tells.
    #[cfg(feature = "compress")]
    #[test]
    fn a_replay_reports_an_incomplete_recording() {
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let mut w = CompressedWriter::new(Vec::new()).unwrap();
        w.records_lost(5);
        for ns in 0..2 {
            w.write_udp_stamped(ns, None, to, to, b"x").unwrap();
        }
        let mut file = w.finish().unwrap();
        file.extend([0; 10]);
        let mut replay = PcapReplaySource::from_reader(io::Cursor::new(file), None).unwrap();
        let mut buf = [0; 10];
        let incomplete = |lost_records, skipped_bytes| {
            Some(SourceEvent::ReplayIncomplete {
                lost_records,
                skipped_bytes,
                missing_blocks: 0,
            })
        };
        assert!(replay.recv(&mut buf).unwrap().is_some());
        assert_eq!(replay.next_event(), incomplete(5, 0));
        assert!(replay.recv(&mut buf).unwrap().is_some());
        assert_eq!(replay.next_event(), None);
        assert!(replay.recv(&mut buf).unwrap().is_none());
        assert_eq!(replay.next_event(), incomplete(5, 10));
        assert!(replay.recv(&mut buf).unwrap().is_none());
        assert_eq!(replay.next_event(), None);
    }

    /// The last datagrams of a stream that stops reach the file without a stop
    /// of the recorder.
    #[cfg(feature = "compress")]
    #[test]
    fn a_compressed_recording_does_not_wait_for_more_data() {
        let path = std::env::temp_dir().join(format!("cu_mid360_idle_{}.m36z", std::process::id()));
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let options = RecordFormat::Compressed.into();
        let mut rec = PcapRecorder::create(&path, to, options, channel().0).unwrap();
        rec.push(b"last words", to, None);
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let found = loop {
            let mut r = CompressedReader::new(File::open(&path).unwrap());
            if let Ok(r) = r.as_mut()
                && r.next_udp(None).unwrap().is_some()
            {
                break true;
            }
            if Instant::now() > deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        drop(rec);
        std::fs::remove_file(&path).unwrap();
        assert!(found);
    }
}
