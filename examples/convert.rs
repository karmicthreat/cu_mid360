//! Compresses a pcap recording, or turns a compressed one back into a pcap for
//! Wireshark. It looks at the input to see which.
//!
//!   cargo run --release --features compress --example convert -- IN OUT
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::SocketAddrV4;

use cu_mid360::RxStamp;
use cu_mid360::compress::{CompressedReader, CompressedWriter, START, is_compressed};
use cu_mid360::pcap::{PcapReader, PcapWriter, UdpDatagram};

type Parts<'a> = (u64, Option<RxStamp>, SocketAddrV4, SocketAddrV4, &'a [u8]);

fn parts<'a>(d: &UdpDatagram<'a>) -> Parts<'a> {
    (
        d.ts_ns,
        d.rx_kind.map(|kind| RxStamp { ns: d.rx_ns, kind }),
        SocketAddrV4::new(d.src_ip.into(), d.src_port),
        SocketAddrV4::new(d.dst_ip.into(), d.dst_port),
        d.payload,
    )
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(from), Some(to), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: convert IN OUT");
        std::process::exit(2);
    };
    let input = File::open(&from)?;
    let mut start = Vec::new();
    File::open(&from)?
        .take(START as u64)
        .read_to_end(&mut start)?;
    let compressed = is_compressed(&start);
    // Never replaces a file.
    let out = BufWriter::new(File::create_new(&to)?);
    let mut n = 0u64;
    if compressed {
        let (mut r, mut w) = (CompressedReader::new(input)?, PcapWriter::new(out)?);
        while let Some(d) = r.next_udp(None)? {
            let (ns, rx, src, dst, data) = parts(&d);
            w.write_udp_stamped(ns, rx, src, dst, data)?;
            n += 1;
        }
        w.into_inner().flush()?;
        if r.lost_records() + r.skipped_bytes() + r.missing_blocks() > 0 {
            eprintln!(
                "{from} is not complete: {} record(s) lost to a slow disk, {} block(s) missing or damaged, {} byte(s) skipped",
                r.lost_records(),
                r.missing_blocks(),
                r.skipped_bytes()
            );
        }
    } else {
        let (mut r, mut w) = (PcapReader::new(input)?, CompressedWriter::new(out)?);
        while let Some(d) = r.next_udp(None)? {
            let (ns, rx, src, dst, data) = parts(&d);
            w.write_udp_stamped(ns, rx, src, dst, data)?;
            n += 1;
        }
        w.finish()?;
    }
    let size = |p: &str| std::fs::metadata(p).map(|m| m.len());
    println!("{n} datagrams, {} -> {} bytes", size(&from)?, size(&to)?);
    Ok(())
}
