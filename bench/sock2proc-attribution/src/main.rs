use std::{
    env,
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    time::Instant,
};

use sock2proc::{NetworkProtocol, find_process_name};

struct Probe {
    _receiver: UdpSocket,
    _sender: UdpSocket,
    source: SocketAddr,
    destination: SocketAddr,
}

fn udp_probe(connected: bool) -> Probe {
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    let destination = receiver.local_addr().expect("receiver address");
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
    if connected {
        sender.connect(destination).expect("connect sender");
        sender.send(b"bench").expect("send probe");
    } else {
        sender.send_to(b"bench", destination).expect("send probe");
    }
    let source = sender.local_addr().expect("sender address");
    Probe {
        _receiver: receiver,
        _sender: sender,
        source,
        destination,
    }
}

struct TcpProbe {
    _listener: TcpListener,
    _sender: TcpStream,
    _receiver: TcpStream,
    source: SocketAddr,
    destination: SocketAddr,
}

fn tcp_probe() -> TcpProbe {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TCP listener");
    let destination = listener.local_addr().expect("TCP listener address");
    let sender = TcpStream::connect(destination).expect("connect TCP sender");
    let (receiver, _) = listener.accept().expect("accept TCP sender");
    let source = sender.local_addr().expect("TCP sender address");
    TcpProbe {
        _listener: listener,
        _sender: sender,
        _receiver: receiver,
        source,
        destination,
    }
}

fn option_value(name: &str, default: &str) -> String {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next().unwrap_or_else(|| default.to_owned());
        }
    }
    default.to_owned()
}

fn nearest_rank_p95_index(sample_count: usize) -> usize {
    assert!(sample_count > 0, "p95 requires at least one sample");
    sample_count - sample_count / 20 - 1
}

fn report<F>(
    label: &str,
    expected: Option<&str>,
    calls_per_round: usize,
    rounds: usize,
    mut lookup: F,
) where
    F: FnMut() -> Option<String>,
{
    for _ in 0..30 {
        let _ = lookup();
    }

    let mut samples = Vec::with_capacity(rounds);
    let mut matching_results = 0usize;
    for _ in 0..rounds {
        let start = Instant::now();
        for _ in 0..calls_per_round {
            if lookup().as_deref() == expected {
                matching_results += 1;
            }
        }
        samples.push(start.elapsed().as_nanos() as f64 / calls_per_round as f64);
    }
    samples.sort_by(f64::total_cmp);

    let median = samples[samples.len() / 2];
    let p95 = samples[nearest_rank_p95_index(samples.len())];
    println!(
        "{label}: matched={matching_results}/{} rounds={rounds} median_round_mean_us={:.1} p95_round_mean_us={:.1} lookups_per_sec={:.0}",
        calls_per_round * rounds,
        median / 1000.0,
        p95 / 1000.0,
        1_000_000_000.0 / median,
    );
}

fn report_parallel(
    threads: usize,
    calls_per_thread: usize,
    rounds: usize,
    expected: &str,
    source: SocketAddr,
    destination: SocketAddr,
) {
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        std::thread::scope(|scope| {
            let handles = (0..threads)
                .map(|_| {
                    let expected = expected.to_owned();
                    scope.spawn(move || {
                        for _ in 0..calls_per_thread {
                            let path = find_process_name(
                                Some(source),
                                Some(destination),
                                NetworkProtocol::UDP,
                            );
                            assert_eq!(path.as_deref(), Some(expected.as_str()));
                        }
                    })
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().expect("benchmark worker");
            }
        });
        samples.push(
            start.elapsed().as_nanos() as f64 / (threads * calls_per_thread) as f64,
        );
    }
    samples.sort_by(f64::total_cmp);

    let median = samples[samples.len() / 2];
    let p95 = samples[nearest_rank_p95_index(samples.len())];
    println!(
        "candidate_parallel_{threads}t: calls_per_thread={calls_per_thread} rounds={rounds} median_round_mean_us={:.1} p95_round_mean_us={:.1} lookups_per_sec={:.0}",
        median / 1000.0,
        p95 / 1000.0,
        1_000_000_000.0 / median,
    );
}

fn main() {
    let calls_per_round = option_value("--calls", "100")
        .parse::<usize>()
        .expect("--calls must be an integer");
    let rounds = option_value("--rounds", "7")
        .parse::<usize>()
        .expect("--rounds must be an integer");
    let noise_socket_count = option_value("--noise-sockets", "0")
        .parse::<usize>()
        .expect("--noise-sockets must be an integer");
    let threads = option_value("--threads", "1,4,8,16")
        .split(',')
        .map(|item| {
            item.parse::<usize>()
                .expect("thread count must be an integer")
        })
        .collect::<Vec<_>>();
    assert!(calls_per_round > 0 && rounds > 0 && threads.iter().all(|n| *n > 0));

    let expected = env::args_os()
        .next()
        .expect("argv[0]")
        .to_string_lossy()
        .into_owned();
    println!(
        "host={} calls_per_round={calls_per_round} rounds={rounds} noise_udp_sockets={noise_socket_count} expected_process_name={expected}",
        std::env::consts::ARCH,
    );

    let _noise_sockets = (0..noise_socket_count)
        .map(|_| UdpSocket::bind("127.0.0.1:0").expect("bind noise UDP socket"))
        .collect::<Vec<_>>();

    let connected = udp_probe(true);
    let unconnected = udp_probe(false);
    let tcp = tcp_probe();
    let missing_source = {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind temporary socket");
        let source = socket.local_addr().expect("temporary source address");
        drop(socket);
        source
    };
    let missing_receiver =
        UdpSocket::bind("127.0.0.1:0").expect("bind missing receiver");
    let missing_destination = missing_receiver
        .local_addr()
        .expect("missing receiver address");

    report(
        "connected_tcp_hit",
        Some(&expected),
        calls_per_round,
        rounds,
        || {
            find_process_name(
                Some(tcp.source),
                Some(tcp.destination),
                NetworkProtocol::TCP,
            )
        },
    );
    report(
        "connected_udp_hit",
        Some(&expected),
        calls_per_round,
        rounds,
        || {
            find_process_name(
                Some(connected.source),
                Some(connected.destination),
                NetworkProtocol::UDP,
            )
        },
    );
    report(
        "unconnected_sendto_hit",
        Some(&expected),
        calls_per_round,
        rounds,
        || {
            find_process_name(
                Some(unconnected.source),
                Some(unconnected.destination),
                NetworkProtocol::UDP,
            )
        },
    );
    report("missing_tuple", None, calls_per_round, rounds, || {
        find_process_name(
            Some(missing_source),
            Some(missing_destination),
            NetworkProtocol::UDP,
        )
    });

    for thread_count in threads {
        report_parallel(
            thread_count,
            calls_per_round,
            rounds,
            &expected,
            connected.source,
            connected.destination,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::nearest_rank_p95_index;

    #[test]
    fn nearest_rank_p95_uses_ceiling_rank() {
        assert_eq!(nearest_rank_p95_index(1), 0);
        assert_eq!(nearest_rank_p95_index(7), 6);
        assert_eq!(nearest_rank_p95_index(20), 18);
        assert_eq!(nearest_rank_p95_index(100), 94);
    }
}
