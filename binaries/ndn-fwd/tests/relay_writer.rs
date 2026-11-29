//! SHAPES-RING §3.5, a relay ring's writer: the forwarder's own writer face of a ring (a local
//! reader's copy of a channel it carries) is **pinned** as a sink of the route, and its writer
//! demotes a slow local reader after **`RING_HOLD_MAX / 2` = 1 s** (`RingTiming::relay_writer()`,
//! `RING_RELAY_HOLD_MAX`: under the receivers' 3 s silence bound, channel.md §13.12 item 83), so
//! that one slow local app is demoted before the source lane gives up on the whole sink after
//! `STREAM_HOLD_MAX` = 10 s (`stream_stalled`, `stream_demoted`).
//!
//! The test shortens both clocks' shared base to run in seconds: the relay writer's bound is 400 ms
//! here (production: 1 s, the half of the ring's 2 s, which the test does not shorten: the lane
//! bound stays what it is, so the invariant tested is the ORDER of the two bounds, never a timing
//! of the machine). A slow audience reader never reads; a fast one and a link-like sink drain.
#![cfg(all(target_os = "linux", feature = "spsc-shm"))]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_engine::side::SideId;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_shm::{RingConfig, RingFace, RingTiming};
use ndn_packet::Name;
use ndn_transport::side_header::{SideHeader, SideKind};
use ndn_transport::{FaceError, FaceId, FaceKind, SideClass, SideRefused, Transport};

const ID: u64 = 0x5E1A_7000_0000_0001;
const SECRET: [u8; 32] = [0x77; 32];
const FRAMES: usize = 120;

fn frame(tag: u8) -> Bytes {
    let mut v = SideHeader::new(SideClass::Stream, SideKind::Data, ID)
        .expect("DATA on its class")
        .encode()
        .to_vec();
    v.resize(64, tag);
    Bytes::from(v)
}

/// The route's source: a face with a channel stream lane the test feeds, as a link's is.
struct Src(Arc<Mutex<VecDeque<Bytes>>>);

impl Transport for Src {
    fn id(&self) -> FaceId {
        FaceId(1)
    }
    fn kind(&self) -> FaceKind {
        FaceKind::App
    }
    fn side_frame_max(&self) -> usize {
        10_000
    }
    fn side_stream_lane(&self) -> bool {
        true
    }
    async fn recv_side_stream(&self) -> Result<Bytes, FaceError> {
        loop {
            if let Some(f) = self.0.lock().unwrap().pop_front() {
                return Ok(f);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
        Ok(())
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }
}

/// A sink that drains at once, as a link whose peer reads.
struct Sink(Arc<Mutex<Vec<Bytes>>>);

impl Transport for Sink {
    fn id(&self) -> FaceId {
        FaceId(2)
    }
    fn kind(&self) -> FaceKind {
        FaceKind::App
    }
    fn side_frame_max(&self) -> usize {
        10_000
    }
    fn forward_side(&self, frame: Bytes, _class: SideClass) -> Result<(), SideRefused> {
        self.0.lock().unwrap().push(frame);
        Ok(())
    }
    async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
        Ok(())
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }
}

/// The forwarder's writer face of the ring, shared with the test (which reads its counters).
struct Writer(Arc<RingFace>);

impl Transport for Writer {
    fn id(&self) -> FaceId {
        self.0.id()
    }
    fn kind(&self) -> FaceKind {
        self.0.kind()
    }
    fn side_frame_max(&self) -> usize {
        self.0.side_frame_max()
    }
    fn side_carries(&self, class: SideClass) -> bool {
        self.0.side_carries(class)
    }
    fn side_room(&self, class: SideClass) -> bool {
        self.0.side_room(class)
    }
    fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.0.forward_side(frame, class)
    }
    async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
        Ok(())
    }
    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_writer_demotes_a_slow_local_reader_before_the_lane_demotes_the_sink() {
    let ring: Name = format!("/ndn-ring/relay-writer/{}", std::process::id())
        .parse()
        .unwrap();
    let timing = RingTiming {
        hold_max: Duration::from_millis(400),
        ..RingTiming::relay_writer()
    };
    let writer = Arc::new(
        RingFace::offer_with(
            FaceId(20),
            &ring,
            &SECRET,
            1_200,
            &RingConfig {
                timing,
                ..RingConfig::default()
            },
        )
        .await
        .expect("the ring is offered"),
    );
    // A slow local reader that never reads, and a fast one that drains.
    let _slow = RingFace::attach(FaceId(21), &ring, &SECRET)
        .await
        .expect("the slow reader attaches");
    let fast = Arc::new(
        RingFace::attach(FaceId(22), &ring, &SECRET)
            .await
            .expect("the fast reader attaches"),
    );
    let fast_got = Arc::new(Mutex::new(Vec::<Bytes>::new()));
    {
        let (fast, got) = (Arc::clone(&fast), Arc::clone(&fast_got));
        tokio::spawn(async move {
            while let Ok(item) = fast.recv_stream().await {
                if let ndn_face_shm::StreamItem::Frame(f) = item {
                    got.lock().unwrap().push(Bytes::from(f));
                }
            }
        });
    }

    // The engine: the source's stream lane, a link-like sink, and the ring's writer as a pinned sink.
    let queue = Arc::new(Mutex::new(VecDeque::new()));
    let link = Arc::new(Mutex::new(Vec::new()));
    let (engine, _shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(Src(Arc::clone(&queue)))
        .face(Sink(Arc::clone(&link)))
        .face(Writer(Arc::clone(&writer)))
        .build()
        .await
        .expect("engine build");
    let side = engine.side();
    side.install(SideId(ID), FaceId(1), FaceId(2), Duration::from_secs(300))
        .expect("the link sink");
    side.install_pinned(SideId(ID), FaceId(1), FaceId(20))
        .expect("the ring's writer is pinned");

    let started = Instant::now();
    for i in 0..FRAMES {
        queue.lock().unwrap().push_back(frame(i as u8));
    }
    let end = Instant::now() + Duration::from_secs(20);
    while link.lock().unwrap().len() < FRAMES {
        assert!(
            Instant::now() < end,
            "the link sink got {} of {FRAMES} frames; side: {:?}",
            link.lock().unwrap().len(),
            side.stats()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = started.elapsed();
    let stats = side.stats();

    // The slow reader was demoted by the ring's writer, at ITS bound, and the lane never gave up
    // on a sink: the link and the fast reader lost nothing and were never made lossy.
    assert_eq!(
        writer.stats().readers_demoted,
        1,
        "the relay ring's writer demoted the slow reader ({stats:?})"
    );
    assert!(
        stats.stream_held >= 1,
        "the lane waited for the ring: {stats:?}"
    );
    assert_eq!(
        (stats.stream_stalled, stats.stream_demoted, stats.sink_full),
        (0, 0, 0),
        "the lane waited, and did not give up on a sink: {stats:?} after {took:?}"
    );
    let order = |frames: &[Bytes]| {
        frames
            .iter()
            .map(|f| *f.last().unwrap())
            .collect::<Vec<_>>()
    };
    let want: Vec<u8> = (0..FRAMES).map(|i| i as u8).collect();
    assert_eq!(
        order(&link.lock().unwrap()),
        want,
        "the link sink, in order"
    );
    let end = Instant::now() + Duration::from_secs(10);
    while fast_got.lock().unwrap().len() < FRAMES && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        order(&fast_got.lock().unwrap()),
        want,
        "the fast local reader, in order"
    );
}
