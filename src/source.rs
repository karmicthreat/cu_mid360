//! Where a task's datagrams come from: the source its config names, or one
//! injected with `with_source`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex, PoisonError};

use cu29::prelude::*;

use crate::capture::{CaptureOptions, CaptureSource, Stream};
use crate::config::{Mid360Config, parse_bind};
use crate::control::{LIDAR_IMU_PORT, LIDAR_POINT_PORT};
use crate::ingest::{
    AfInetSource, PacketSource, PcapReplaySource, RECV_BUFFER_BYTES, RecordFormat, RecordOptions,
    RecordingSource, RxTimestamping,
};

/// A task's [`PacketSource`] and how it behaves over stop and start.
pub(crate) struct TaskSource {
    stream: Stream,
    /// Never locked: the `Mutex` only makes the task `Sync`, which Copper's
    /// `reflect` feature asks of it, without asking it of every source.
    source: Option<Mutex<Box<dyn PacketSource>>>,
    /// Given to `with_source`: it cannot be reopened, so `stop()` keeps it.
    injected: bool,
    stopped: bool,
}

impl TaskSource {
    /// `injected`, or (if `None`) the source `cfg` names for `stream`.
    pub(crate) fn new(
        cfg: &Mid360Config,
        stream: Stream,
        injected: Option<Box<dyn PacketSource>>,
    ) -> CuResult<Self> {
        let mut s = Self {
            stream,
            injected: injected.is_some(),
            source: injected.map(Mutex::new),
            stopped: false,
        };
        s.open(cfg)?;
        Ok(s)
    }

    /// Open the source the config names, unless there is one already, and pin it
    /// to a configured `lidar_ip` (a discovered one is pinned by the lidar task).
    fn open(&mut self, cfg: &Mid360Config) -> CuResult<()> {
        if self.source.is_none() {
            let who = self.stream.name();
            self.source =
                Some(open_source(cfg, self.stream).map(Mutex::new).map_err(|e| {
                    CuError::new_with_cause(&format!("mid360: open {who} source"), e)
                })?);
            if let Some(ip) = cfg.lidar_ip {
                self.pin(ip);
            }
        }
        Ok(())
    }

    /// For `start()`: after a [`stop`](Self::stop), open the source again.
    /// Returns whether it had been stopped, so the caller starts its stream
    /// state over.
    pub(crate) fn start(&mut self, cfg: &Mid360Config) -> CuResult<bool> {
        self.open(cfg)?;
        Ok(std::mem::take(&mut self.stopped))
    }

    /// For `stop()`: close the source, which releases its port and finishes its
    /// recording. An injected source is kept.
    pub(crate) fn stop(&mut self, ctx: &CuContext) {
        self.stopped = true;
        if !self.injected
            && let Some(src) = self.source.take()
        {
            let mut src = src.into_inner().unwrap_or_else(PoisonError::into_inner);
            src.close();
            log_events(ctx, self.stream.name(), src.as_mut());
        }
    }

    /// The source; `None` only between `stop()` and `start()`.
    pub(crate) fn get(&mut self) -> Option<&mut Box<dyn PacketSource>> {
        self.source
            .as_mut()
            .map(|s| s.get_mut().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn is_live(&mut self) -> bool {
        self.get().is_some_and(|s| s.is_live())
    }

    /// Accept datagrams from the lidar at `ip` only (the kernel filters). A
    /// failure leaves the socket open to any sender.
    pub(crate) fn pin(&mut self, ip: Ipv4Addr) {
        let port = match self.stream {
            Stream::Points => LIDAR_POINT_PORT,
            Stream::Imu => LIDAR_IMU_PORT,
            Stream::State => return,
        };
        let (who, peer) = (self.stream.name(), SocketAddr::from((ip, port)));
        let Some(src) = self.get() else {
            return;
        };
        match src.connect(peer) {
            Ok(()) => debug!("mid360 {}: source pinned to {}", who, peer),
            Err(e) => warning!(
                "mid360 {}: connect() to {} failed (continuing unconnected): {}",
                who,
                peer,
                e.to_string()
            ),
        }
    }
}

/// Log what `src` has to report.
pub(crate) fn log_events(ctx: &CuContext, who: &str, src: &mut dyn PacketSource) {
    while let Some(e) = src.next_event() {
        warning!(ctx, "mid360 {}: {}", who, e.to_string());
    }
}

/// Build the source a task reads from, per its config:
///
/// * `replay_pcap` set → a [`PcapReplaySource`] filtered on the stream's port (paced
///   against real time if `replay_pace`, and then, for a
///   task with `capture_thread`, buffered in a capture ring so it drains like a
///   live capture); no socket.
/// * otherwise, `capture_thread` set → a [`CaptureSource`]: a capture thread
///   reading the socket into a ring (`ring_slots`, `capture_priority`,
///   `capture_cpu`), which also does the recording;
/// * otherwise → an [`AfInetSource`] on the stream's bind address.
///
/// A replay or plain socket is wrapped in a [`RecordingSource`] when
/// `record_pcap` is set.
fn open_source(cfg: &Mid360Config, stream: Stream) -> io::Result<Box<dyn PacketSource>> {
    let who = stream.name();
    let (bind, rx) = match stream {
        Stream::Points => (&cfg.point_bind, cfg.rx_timestamping),
        Stream::Imu => (&cfg.imu_bind, cfg.rx_timestamping),
        // Nothing reads receive stamps on the state plane.
        Stream::State => (&cfg.state_bind, RxTimestamping::Off),
    };
    let bind_addr = parse_bind(bind)?;
    let slots = cfg.ring_slots.unwrap_or(stream.default_ring_slots());
    let (source, local): (Box<dyn PacketSource>, SocketAddr) = match cfg.replay_pcap.as_deref() {
        Some(path) => {
            let mut replay = PcapReplaySource::open(path, Some(bind_addr.port()))?;
            if cfg.replay_pace {
                // (A simulation that wants sim-time pacing
                // builds the source itself with `paced(its_clock)` and passes it
                // to `with_source`.)
                replay = replay.paced_realtime();
                if cfg.capture_thread {
                    replay = replay.buffered(slots);
                }
            }
            debug!("mid360 {}: replaying {}", who, path);
            (Box::new(replay), bind_addr)
        }
        None if cfg.capture_thread => {
            let cap = CaptureSource::spawn(&CaptureOptions {
                stream,
                bind: bind.clone(),
                rx_timestamping: rx,
                ring_slots: slots,
                record_pcap: cfg.record_pcap.clone(),
                record_compress: cfg.record_compress,
                record_priority: cfg.record_priority,
                record_cpu: cfg.record_cpu,
                priority: cfg.capture_priority,
                cpu: cfg.capture_cpu,
                measure_latency: false,
            })?;
            log_effective_rcvbuf(cap.socket(), who);
            if let Some(path) = cap.record_path() {
                info!(
                    "mid360 {}: recording to {}",
                    who,
                    path.display().to_string()
                );
            }
            return Ok(Box::new(cap));
        }
        None => {
            let sock = AfInetSource::bind_with(bind, rx)?;
            log_effective_rcvbuf(sock.socket(), who);
            let local = sock.local_addr().unwrap_or(bind_addr);
            (Box::new(sock), local)
        }
    };
    match cfg.record_pcap.as_deref() {
        Some(path) => {
            let rec = RecordingSource::create_as(
                source,
                path,
                local,
                RecordOptions {
                    format: RecordFormat::new(cfg.record_compress)?,
                    priority: cfg.record_priority,
                    cpu: cfg.record_cpu,
                },
            )?;
            if let Some(path) = rec.path() {
                info!(
                    "mid360 {}: recording to {}",
                    who,
                    path.display().to_string()
                );
            }
            Ok(Box::new(rec))
        }
        None => Ok(source),
    }
}

/// Log the effective `SO_RCVBUF` the kernel granted for `socket`, attributing it
/// to `who` (`"lidar"`/`"imu"`/`"health"`). A grant materially below the request
/// ([`RECV_BUFFER_BYTES`]) means the kernel clamped it to `net.core.rmem_max`,
/// which risks drops at the ~2,100 pkt/s point rate — so it warns rather than
/// hiding it at `debug!`. (Linux reports the value doubled and counts headers, so
/// the comparison is intentionally against the raw request, not 2×.)
fn log_effective_rcvbuf(socket: &UdpSocket, who: &str) {
    let eff = socket2::SockRef::from(socket)
        .recv_buffer_size()
        .unwrap_or(0);
    if eff < RECV_BUFFER_BYTES {
        warning!(
            "mid360 {}: SO_RCVBUF clamped to {} bytes (< requested {}); raise net.core.rmem_max for headroom at ~2,100 pkt/s",
            who,
            eff,
            RECV_BUFFER_BYTES
        );
    } else {
        debug!("mid360 {}: SO_RCVBUF effective {} bytes", who, eff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::ScriptedSource;
    use crate::test_support::{imu_packet, point_packet};

    const STREAMS: [Stream; 3] = [Stream::Points, Stream::Imu, Stream::State];

    /// A config with every stream on `addr`, by capture thread or plain socket.
    fn config(addr: SocketAddr, capture_thread: bool) -> Mid360Config {
        Mid360Config {
            point_bind: addr.to_string(),
            imu_bind: addr.to_string(),
            state_bind: addr.to_string(),
            capture_thread,
            ..Mid360Config::from_component(None).expect("defaults")
        }
    }

    fn ctx() -> CuContext {
        CuContext::new_mock_clock().0
    }

    fn free_addr() -> SocketAddr {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("addr")
    }

    /// Send one packet of `stream` to `addr` and wait until `src` delivers it.
    fn deliver(src: &mut TaskSource, addr: SocketAddr) {
        let packet = match src.stream {
            Stream::Imu => imu_packet(0, 0, 1.0),
            _ => point_packet(0, 0, 96),
        };
        let tx = UdpSocket::bind("127.0.0.1:0").expect("bind");
        tx.send_to(&packet, addr).expect("send");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut buf = [0u8; 1500];
        while src
            .get()
            .expect("open")
            .recv(&mut buf)
            .expect("recv")
            .is_none()
        {
            assert!(std::time::Instant::now() < deadline, "delivered");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    #[test]
    fn stop_frees_the_port_and_start_opens_it_again() {
        for stream in STREAMS {
            for capture_thread in [false, true] {
                let addr = free_addr();
                let cfg = config(addr, capture_thread);
                let mut src = TaskSource::new(&cfg, stream, None).expect("open");
                assert!(!src.start(&cfg).expect("start"), "nothing to start over");
                deliver(&mut src, addr);
                src.stop(&ctx());
                assert!(src.get().is_none());
                drop(UdpSocket::bind(addr).expect("the port is free"));
                assert!(src.start(&cfg).expect("start"), "stream state starts over");
                deliver(&mut src, addr);
            }
        }
    }

    #[test]
    fn an_injected_source_survives_a_stop() {
        let cfg = config(free_addr(), false);
        let frames = vec![point_packet(0, 0, 96)];
        let injected = Box::new(ScriptedSource::new(frames));
        let mut src = TaskSource::new(&cfg, Stream::Points, Some(injected)).expect("inject");
        src.stop(&ctx());
        assert!(src.start(&cfg).expect("start"));
        let mut buf = [0u8; 1500];
        assert!(src.get().unwrap().recv(&mut buf).unwrap().is_some());
    }

    #[test]
    fn a_restart_or_a_new_run_never_replaces_a_recording() {
        for capture_thread in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "cu_mid360-rec-{}-{capture_thread}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).expect("temp dir");
            let addr = free_addr();
            let mut cfg = config(addr, capture_thread);
            cfg.record_pcap = Some(dir.join("run.pcap").to_string_lossy().into_owned());
            for _run in 0..2 {
                let mut src = TaskSource::new(&cfg, Stream::Points, None).expect("open");
                deliver(&mut src, addr);
                src.stop(&ctx());
                src.start(&cfg).expect("start");
                deliver(&mut src, addr);
            }
            for name in ["run.pcap", "run-1.pcap", "run-2.pcap", "run-3.pcap"] {
                let file = std::fs::File::open(dir.join(name)).expect(name);
                let mut r = crate::pcap::PcapReader::new(file).expect("pcap");
                assert!(r.next_udp(None).expect("read").is_some(), "{name} has data");
                assert!(r.next_udp(None).expect("read").is_none(), "{name}: one run");
            }
            std::fs::remove_dir_all(&dir).expect("clean up");
        }
    }
}
