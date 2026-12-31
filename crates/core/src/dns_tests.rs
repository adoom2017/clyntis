use super::*;

#[test]
fn restores_valid_fake_entries_alongside_legacy_url_label() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    let valid_ip = resolver.fake_address("persist.test", false).unwrap();
    let mut entries = resolver.export_fake();
    entries.push((
        r"https\:\/\/im.dingtalk.com".into(),
        "198.18.0.35".parse().unwrap(),
    ));
    let next = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    next.import_fake(&entries).unwrap();
    assert_eq!(next.original(valid_ip).as_deref(), Some("persist.test"));
    assert_eq!(next.export_fake().len(), 1);
    assert_eq!(
        next.fake_address("new.test", false).unwrap(),
        "198.18.0.36".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn url_label_in_wire_query_cannot_poison_fake_ip_profile() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    let name = Name::from_labels([b"https://im".as_slice(), b"dingtalk", b"com"]).unwrap();
    let mut query = Message::new();
    query
        .set_id(87)
        .add_query(Query::query(name, RecordType::A));
    let response =
        Message::from_vec(&resolver.answer(&query.to_vec().unwrap()).await.unwrap()).unwrap();
    assert_eq!(response.id(), 87);
    assert_eq!(response.response_code(), ResponseCode::FormErr);
    assert!(resolver.export_fake().is_empty());
}
use hickory_proto::rr::rdata::SOA;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn request(name: &str, id: u16) -> Message {
    let mut request = Message::new();
    request
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    request
}

#[tokio::test]
async fn dot_uses_dns_tcp_framing_inside_tls_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let query = request("dot.test.", 77);
    let mut response = query.clone();
    response.set_message_type(hickory_proto::op::MessageType::Response);
    let expected = query.to_vec().unwrap();
    let reply = response.to_vec().unwrap();
    let (client, mut server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        let length = server.read_u16().await.unwrap() as usize;
        let mut received = vec![0; length];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        server.write_u16(reply.len() as u16).await.unwrap();
        server.write_all(&reply).await.unwrap();
    });
    let received = Resolver::exchange_stream(client, &query).await.unwrap();
    assert_eq!(received.id(), 77);
    task.await.unwrap();
}

/// A policy server reachable only at home (a LAN resolver) must not make
/// its names unresolvable elsewhere, nor slow every lookup by its timeout:
/// the plain nameservers answer, after a short head start the first time and
/// at once once the server is known to be silent on this network.
#[tokio::test]
async fn silent_policy_nameserver_falls_back_without_waiting_it_out() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = Dns {
            ipv6: false,
            nameserver: vec![udp.local_addr().unwrap().to_string()],
            ..Dns::default()
        };
        config.nameserver_policy.insert(
            "*.home.test".into(),
            clyntis_config::Strings::One(silent.local_addr().unwrap().to_string()),
        );
        let resolver = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
        resolver
            .configure(
                &Default::default(),
                None,
                &crate::resources::Resources::default(),
            )
            .unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut b).await.unwrap();
                let mut reply = Message::from_vec(&b[..n]).unwrap();
                let name = reply.queries()[0].name().clone();
                reply.set_message_type(MessageType::Response);
                reply.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A("192.0.2.10".parse().unwrap())),
                ));
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        let expected: SocketAddr = "192.0.2.10:1443".parse().unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            resolver.lookup("bit.home.test", 1443).await.unwrap()[0],
            expected
        );
        let first = started.elapsed();
        assert!(
            first < Duration::from_secs(2),
            "first lookup took {first:?}"
        );
        let started = std::time::Instant::now();
        assert_eq!(
            resolver.lookup("nas.home.test", 1443).await.unwrap()[0],
            expected
        );
        let second = started.elapsed();
        assert!(
            second < Duration::from_millis(300),
            "second lookup took {second:?}"
        );
        drop(silent);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn policy_proxy_resolver_hosts_and_fake_persistence() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap().to_string();
        let mut config = Dns {
            ipv6: false,
            nameserver: vec!["127.0.0.1:1".into()],
            proxy_server_nameserver: vec![address.clone()],
            ..Dns::default()
        };
        config.nameserver_policy.insert(
            "+.policy.test".into(),
            clyntis_config::Strings::One(address),
        );
        let hooks: clyntis_platform::Hooks = Arc::new(clyntis_platform::DefaultHooks);
        let resolver = Resolver::new(config.clone(), hooks.clone());
        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert(
            "local.test".into(),
            clyntis_config::Strings::One("192.0.2.8".into()),
        );
        hosts.insert(
            "alias.test".into(),
            clyntis_config::Strings::One("local.test".into()),
        );
        resolver
            .configure(&hosts, None, &crate::resources::Resources::default())
            .unwrap();
        let server = tokio::spawn(async move {
            let mut b = [0u8; 4096];
            for _ in 0..2 {
                let (n, peer) = udp.recv_from(&mut b).await.unwrap();
                let mut reply = Message::from_vec(&b[..n]).unwrap();
                let name = reply.queries()[0].name().clone();
                reply.set_message_type(MessageType::Response);
                reply.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A("192.0.2.9".parse().unwrap())),
                ));
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        assert_eq!(
            resolver.lookup("x.policy.test", 443).await.unwrap()[0],
            "192.0.2.9:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolver.lookup_proxy("node.other.test", 443).await.unwrap()[0],
            "192.0.2.9:443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolver.lookup("alias.test", 80).await.unwrap()[0],
            "192.0.2.8:80".parse::<SocketAddr>().unwrap()
        );
        let host_answer = Message::from_vec(
            &resolver
                .answer(&request("local.test", 1).to_vec().unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            host_answer.answers()[0].data(),
            &RData::A(A("192.0.2.8".parse().unwrap()))
        );
        let fake = resolver.fake_address("persist.test", false).unwrap();
        let saved = resolver.export_fake();
        let next = Resolver::new(config, hooks);
        next.import_fake(&saved).unwrap();
        assert_eq!(next.original(fake).as_deref(), Some("persist.test"));
        assert_eq!(next.fake_address("persist.test", false).unwrap(), fake);
        assert_ne!(next.fake_address("new.test", false).unwrap(), fake);
        // Saved under another fake-ip-range (or fake-ip-range6): dropped, and
        // the rest still restored, so changing a range does not stop the core.
        next.import_fake(&[
            ("old.test".into(), "8.8.8.8".parse().unwrap()),
            ("old6.test".into(), "fdfe:dcba:9875::5".parse().unwrap()),
            ("tun-peer4.test".into(), "198.18.0.2".parse().unwrap()),
            ("tun-res4.test".into(), "198.18.0.3".parse().unwrap()),
            (
                "tun-peer6.test".into(),
                "fdfe:dcba:9876::2".parse().unwrap(),
            ),
            ("tun-res6.test".into(), "fdfe:dcba:9876::3".parse().unwrap()),
            ("persist.test".into(), fake),
        ])
        .unwrap();
        assert_eq!(next.original("8.8.8.8".parse().unwrap()), None);
        assert_eq!(next.original("198.18.0.2".parse().unwrap()), None);
        assert_eq!(next.original("198.18.0.3".parse().unwrap()), None);
        assert_eq!(next.original("fdfe:dcba:9876::2".parse().unwrap()), None);
        assert_eq!(next.original("fdfe:dcba:9876::3".parse().unwrap()), None);
        assert_eq!(next.original(fake).as_deref(), Some("persist.test"));
        assert_ne!(
            next.fake_address("fresh4.test", false).unwrap(),
            "198.18.0.2".parse::<IpAddr>().unwrap()
        );
        assert_ne!(
            next.fake_address("fresh6.test", true).unwrap(),
            "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap()
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lookup_and_bootstrap_accept_names_without_final_dot() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = udp.local_addr().unwrap().to_string();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![address.clone()],
            default_nameserver: vec![address],
            ipv6: false,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        for _ in 0..2 {
            let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut reply = Message::from_vec(&buffer[..n]).unwrap();
            let name = reply.queries()[0].name().clone();
            reply.set_message_type(MessageType::Response);
            reply.add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A("192.0.2.9".parse().unwrap())),
            ));
            udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(
            resolver.lookup("echo.test", 443).await.unwrap(),
            vec!["192.0.2.9:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.bootstrap("dns.test", 853).await.unwrap(),
            "192.0.2.9:853".parse::<SocketAddr>().unwrap()
        );
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cache_preserves_negative_answers_ttls_and_query_flags() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for negative in [false, true] {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let config = Dns {
                nameserver: vec![udp.local_addr().unwrap().to_string()],
                enhanced_mode: "redir-host".into(),
                ipv6: false,
                ..Dns::default()
            };
            let count = Arc::new(AtomicUsize::new(0));
            let received = count.clone();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let mut buffer = [0; 4096];
                loop {
                    let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
                    let mut reply = Message::from_vec(&buffer[..n]).unwrap();
                    received.fetch_add(1, Ordering::Relaxed);
                    reply
                        .set_message_type(MessageType::Response)
                        .set_recursion_available(true);
                    if negative {
                        reply.set_response_code(ResponseCode::NXDomain);
                        reply.add_name_server(Record::from_rdata(
                            Name::from_ascii("test").unwrap(),
                            60,
                            RData::SOA(SOA::new(
                                Name::from_ascii("ns.test").unwrap(),
                                Name::from_ascii("hostmaster.test").unwrap(),
                                1,
                                60,
                                60,
                                60,
                                10,
                            )),
                        ));
                    } else {
                        reply.add_answer(Record::from_rdata(
                            reply.queries()[0].name().clone(),
                            30,
                            RData::A(A("192.0.2.1".parse().unwrap())),
                        ));
                    }
                    udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }));
            let resolver = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
            for id in [10, 20] {
                let reply = Message::from_vec(
                    &resolver
                        .answer(&request("cache.test", id).to_vec().unwrap())
                        .await
                        .unwrap(),
                )
                .unwrap();
                assert_eq!(reply.id(), id);
                assert_eq!(
                    reply.response_code(),
                    if negative {
                        ResponseCode::NXDomain
                    } else {
                        ResponseCode::NoError
                    }
                );
                assert_eq!(reply.name_servers().len(), usize::from(negative));
            }
            assert_eq!(count.load(Ordering::Relaxed), 1);
            assert_eq!(resolver.lookup("cache.test", 80).await.is_err(), negative);
            assert_eq!(count.load(Ordering::Relaxed), 1);
            for entry in resolver.cache.lock().unwrap().entries.values_mut() {
                entry.inserted -= Duration::from_secs(2);
            }
            let reply = Message::from_vec(
                &resolver
                    .answer(&request("cache.test", 30).to_vec().unwrap())
                    .await
                    .unwrap(),
            )
            .unwrap();
            let ttl = if negative {
                reply.name_servers()[0].ttl()
            } else {
                reply.answers()[0].ttl()
            };
            assert_eq!(ttl, if negative { 58 } else { 28 });
            let mut different = request("cache.test", 40);
            different.set_checking_disabled(true);
            resolver.answer(&different.to_vec().unwrap()).await.unwrap();
            assert_eq!(count.load(Ordering::Relaxed), 2);
            for entry in resolver.cache.lock().unwrap().entries.values_mut() {
                let now = Instant::now();
                entry.expires = now;
                entry.stale_expires = now;
            }
            resolver
                .answer(&request("cache.test", 50).to_vec().unwrap())
                .await
                .unwrap();
            assert_eq!(count.load(Ordering::Relaxed), 3);
            drop(server);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exhausted_fake_pools_fail_without_overflow_or_mapping_reuse() {
    for (v4, v6) in [
        (
            "255.255.255.254/31",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
        ),
        (
            "255.255.255.255/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ),
    ] {
        let resolver = Resolver::new(
            Dns {
                fake_ip_range: v4.parse().unwrap(),
                fake_ip_range6: v6.parse().unwrap(),
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        for kind in [RecordType::A, RecordType::AAAA] {
            let mut query = request("exhausted.test", 1);
            query.queries_mut()[0].set_query_type(kind);
            let response =
                Message::from_vec(&resolver.answer(&query.to_vec().unwrap()).await.unwrap())
                    .unwrap();
            assert_eq!(response.response_code(), ResponseCode::ServFail);
        }
    }
    let resolver = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/30".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let allocated = resolver.fake_address("first.test", false).unwrap();
    assert!(resolver.fake_address("second.test", false).is_err());
    assert_eq!(resolver.original(allocated).as_deref(), Some("first.test"));
    assert_eq!(
        resolver.fake_address("first.test", false).unwrap(),
        allocated
    );
}

#[test]
fn default_fake_ip_pools_skip_tun_slash30_and_slash126_reserved_subnets() {
    let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
    assert_eq!(
        resolver.fake_address("v4.example", false).unwrap(),
        "198.18.0.4".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        resolver.fake_address("v6.example", true).unwrap(),
        "fdfe:dcba:9876::4".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn fake_ip_capacity_evicts_the_least_recently_queried_without_reusing_addresses() {
    let resolver = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/29".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_fake_capacity(3);
    let a = resolver.fake_address("a.test", false).unwrap();
    let b = resolver.fake_address("b.test", false).unwrap();
    let c = resolver.fake_address("c.test", false).unwrap();
    // Queried again: now the most recent, so b goes first.
    assert_eq!(resolver.fake_address("a.test", false).unwrap(), a);
    let d = resolver.fake_address("d.test", false).unwrap();
    assert_eq!(resolver.original(b), None);
    assert_eq!(resolver.original(a).as_deref(), Some("a.test"));
    // b's address is not handed out while unused ones remain.
    assert!(![a, b, c].contains(&d));
    let names: Vec<_> = resolver.export_fake().into_iter().map(|e| e.0).collect();
    assert_eq!(names, ["c.test", "d.test", "a.test"]);
    // The pool (offsets 2..=6) wraps around past live mappings, many times.
    for i in 0..50 {
        let ip = resolver.fake_address(&format!("n{i}.test"), false).unwrap();
        assert_eq!(resolver.original(ip), Some(format!("n{i}.test")));
        assert_eq!(resolver.export_fake().len(), 3);
    }
    // Restoring more than the capacity keeps the most recent.
    let next = Resolver::new(
        Dns {
            fake_ip_range: "198.18.0.0/29".parse().unwrap(),
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    next.set_fake_capacity(2);
    next.import_fake(&resolver.export_fake()).unwrap();
    let kept: Vec<_> = next.export_fake().into_iter().map(|e| e.0).collect();
    assert_eq!(kept, ["n48.test", "n49.test"]);
}

/// A hosts entry (a LAN address for one network) wins over the same short
/// name in the tailnet; other tailnet names still resolve to 100.x.
#[tokio::test]
async fn hosts_entries_win_over_tailnet_names() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_tailnet_names(Some(Arc::new(|host: &str| {
        matches!(host, "pi5" | "nas").then(|| "100.104.16.87".parse().unwrap())
    })));
    let mut hosts = std::collections::BTreeMap::new();
    hosts.insert(
        "pi5".into(),
        clyntis_config::Strings::One("192.168.2.99".into()),
    );
    resolver
        .configure(&hosts, None, &crate::resources::Resources::default())
        .unwrap();
    assert_eq!(
        resolver.lookup("PI5.", 22).await.unwrap(),
        vec!["192.168.2.99:22".parse().unwrap()]
    );
    assert_eq!(
        resolver.lookup("nas", 22).await.unwrap(),
        vec!["100.104.16.87:22".parse().unwrap()]
    );
}

/// Answers every query on `udp` with `code` after `delay`, adding `answer`
/// to A queries; AAAA queries go unanswered unless `answer_aaaa`.
fn serve(
    udp: tokio::net::UdpSocket,
    code: ResponseCode,
    delay: Duration,
    answer: Option<&'static str>,
    answer_aaaa: bool,
) -> tokio_util::task::AbortOnDropHandle<()> {
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let udp = Arc::new(udp);
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut reply = Message::from_vec(&buffer[..n]).unwrap();
            let query = reply.queries()[0].clone();
            if query.query_type() == RecordType::AAAA && !answer_aaaa {
                continue;
            }
            reply.set_message_type(MessageType::Response);
            reply.set_response_code(code);
            if let (Some(ip), RecordType::A) = (answer, query.query_type()) {
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(ip.parse().unwrap())),
                ));
            }
            let udp = udp.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
            });
        }
    }))
}

#[tokio::test]
async fn failing_upstream_does_not_win_over_a_working_one() {
    for code in [ResponseCode::ServFail, ResponseCode::Refused] {
        let broken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let working = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::new(
            Dns {
                nameserver: vec![
                    broken.local_addr().unwrap().to_string(),
                    working.local_addr().unwrap().to_string(),
                ],
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        let _broken = serve(broken, code, Duration::ZERO, None, true);
        let _working = serve(
            working,
            ResponseCode::NoError,
            Duration::from_millis(100),
            Some("192.0.2.20"),
            true,
        );
        let addresses =
            tokio::time::timeout(Duration::from_secs(5), resolver.lookup("up.test", 443))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            addresses,
            vec!["192.0.2.20:443".parse::<SocketAddr>().unwrap()],
            "{code}"
        );
    }
}

#[tokio::test]
async fn only_failing_upstreams_still_report_the_failure() {
    let broken = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![broken.local_addr().unwrap().to_string()],
            ipv6: false,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let _broken = serve(broken, ResponseCode::ServFail, Duration::ZERO, None, true);
    let error = tokio::time::timeout(Duration::from_secs(5), resolver.lookup("down.test", 443))
        .await
        .unwrap()
        .unwrap_err();
    assert!(format!("{error:#}").contains("rejected"), "{error:#}");
}

#[tokio::test]
async fn unanswered_aaaa_does_not_delay_an_ipv4_answer() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(
        Dns {
            nameserver: vec![udp.local_addr().unwrap().to_string()],
            ipv6: true,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    let _server = serve(
        udp,
        ResponseCode::NoError,
        Duration::ZERO,
        Some("192.0.2.30"),
        false,
    );
    let started = std::time::Instant::now();
    let addresses = tokio::time::timeout(Duration::from_secs(5), resolver.lookup("v4.test", 443))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        addresses,
        vec!["192.0.2.30:443".parse::<SocketAddr>().unwrap()]
    );
    let took = started.elapsed();
    assert!(took < Duration::from_secs(1), "lookup took {took:?}");
}

#[tokio::test]
async fn fake_ip_returns_nodata_for_https_and_svcb_without_upstream() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = udp.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_server = hits.clone();
    let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            hits_server.fetch_add(1, Ordering::SeqCst);
            let mut reply = Message::from_vec(&buf[..n]).unwrap();
            reply
                .set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError);
            udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    }));

    async fn query_type(resolver: &Resolver, name: &str, kind: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(42)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        let bytes = msg.to_vec().unwrap();
        Message::from_vec(&resolver.answer(&bytes).await.unwrap()).unwrap()
    }

    // 1. In fake-ip mode, HTTPS and SVCB return NODATA without hitting upstream.
    let fake_resolver = Resolver::new(
        Dns {
            enhanced_mode: "fake-ip".into(),
            nameserver: vec![upstream_addr.clone()],
            fake_ip_filter: vec!["excluded.test".into()],
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    for kind in [RecordType::HTTPS, RecordType::SVCB] {
        let reply = query_type(&fake_resolver, "pbs.twimg.com.", kind).await;
        assert_eq!(reply.response_code(), ResponseCode::NoError);
        assert!(reply.answers().is_empty());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. Excluded hosts in fake-ip-filter still forward HTTPS to upstream.
    let reply = query_type(&fake_resolver, "excluded.test.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. In redir-host mode, HTTPS forwards to upstream, except hosts-mapped names.
    let mut hosts = std::collections::BTreeMap::new();
    hosts.insert(
        "pinned.test".into(),
        clyntis_config::Strings::One("127.0.0.1".into()),
    );
    let redir_resolver = Resolver::new(
        Dns {
            enhanced_mode: "redir-host".into(),
            nameserver: vec![upstream_addr],
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    redir_resolver
        .configure(&hosts, None, &crate::resources::Resources::default())
        .unwrap();
    let reply = query_type(&redir_resolver, "pinned.test.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert!(reply.answers().is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let reply = query_type(&redir_resolver, "pbs.twimg.com.", RecordType::HTTPS).await;
    assert_eq!(reply.response_code(), ResponseCode::NoError);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn fake_ip_original_refreshes_lru_and_prevents_eviction() {
    let resolver = Resolver::new(
        Dns::default(),
        std::sync::Arc::new(clyntis_platform::DefaultHooks),
    );
    resolver.set_fake_capacity(3);
    let ip_a = resolver.fake_address("a.test", false).unwrap();
    let ip_b = resolver.fake_address("b.test", false).unwrap();
    let ip_c = resolver.fake_address("c.test", false).unwrap();

    let gen_before = resolver.fake_generation();
    assert_eq!(resolver.original(ip_a).as_deref(), Some("a.test"));
    assert_eq!(resolver.fake_generation(), gen_before);

    let ip_d = resolver.fake_address("d.test", false).unwrap();
    assert_eq!(resolver.original(ip_a).as_deref(), Some("a.test"));
    assert_eq!(resolver.original(ip_b), None);
    assert_eq!(resolver.original(ip_c).as_deref(), Some("c.test"));
    assert_eq!(resolver.original(ip_d).as_deref(), Some("d.test"));
}

#[tokio::test]
async fn pooled_doh_and_dot_connections_expire_after_idle_ttl() {
    let now = Instant::now();
    let expired_at = now - POOL_IDLE_TTL - Duration::from_secs(1);
    let fresh_at = now - Duration::from_secs(5);

    // 1. DoT pool discards expired connections on pop and returns fresh ones.
    let dot_pool: ConnPool<clyntis_protocol::BoxStream> = ConnPool::default();
    let dot_key = "tls://1.1.1.1:853";
    let (c1, _s1) = tokio::io::duplex(64);
    dot_pool.push_at(dot_key, Box::new(c1), expired_at);
    assert!(dot_pool.pop_at(dot_key, now).is_none());
    assert_eq!(dot_pool.len_for(dot_key), 0);

    let (c_old, _s_old) = tokio::io::duplex(64);
    let (c_fresh, _s_fresh) = tokio::io::duplex(64);
    dot_pool.push_at(dot_key, Box::new(c_old), expired_at);
    dot_pool.push_at(dot_key, Box::new(c_fresh), fresh_at);
    assert!(dot_pool.pop_at(dot_key, now).is_some());
    assert_eq!(dot_pool.len_for(dot_key), 0);

    // 2. DoH pool discards expired connections on pop_or_enter_handshake.
    let doh_pool: ConnPool<DohConn> = ConnPool::default();
    let doh_key = "https://1.1.1.1/dns-query";
    let (doh_client, _doh_server) = tokio::io::duplex(1024);
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(hyper_util::rt::TokioIo::new(doh_client))
        .await
        .unwrap();
    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn));
    doh_pool.push_at(
        doh_key,
        DohConn::Http1 {
            sender,
            _driver: driver,
        },
        expired_at,
    );
    match doh_pool.pop_or_enter_handshake_at(doh_key, now) {
        AcquireConn::Lead(guard) => {
            assert_eq!(doh_pool.len_for(doh_key), 0);
            guard.finish_ok();
        }
        AcquireConn::Conn(_) => panic!("expired DoH connection must not be reused"),
        AcquireConn::Wait(_) => panic!("unexpected inflight waiter"),
    }

    // 3. Resolver::clear_idle_pools clears DoH/DoT pools without wiping DNS cache.
    let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
    resolver.seed_test_cache_entry();
    assert_eq!(resolver.cache_entry_count(), 1);
    let (dot_c, _dot_s) = tokio::io::duplex(64);
    resolver.dot_pool.push(dot_key, Box::new(dot_c));
    let (doh_c2, _doh_s2) = tokio::io::duplex(1024);
    let (sender2, conn2) = hyper::client::conn::http1::Builder::new()
        .handshake(hyper_util::rt::TokioIo::new(doh_c2))
        .await
        .unwrap();
    resolver.doh_pool.push(
        doh_key,
        DohConn::Http1 {
            sender: sender2,
            _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn2)),
        },
    );
    assert_eq!(resolver.dot_pool.len_for(dot_key), 1);
    assert_eq!(resolver.doh_pool.len_for(doh_key), 1);

    resolver.clear_idle_pools();
    assert_eq!(resolver.dot_pool.len_for(dot_key), 0);
    assert_eq!(resolver.doh_pool.len_for(doh_key), 0);
    assert_eq!(resolver.cache_entry_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn hung_pooled_dot_and_doh_connections_timeout_and_retry_fresh() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // --- DoT: 4 hung pooled streams must time out once (POOLED_QUERY_TIMEOUT) and dial fresh ---
    let dot_pool: ConnPool<clyntis_protocol::BoxStream> = ConnPool::default();
    let dot_key = "tls://hung.test:853";
    let mut _hung_dot_servers = Vec::new();
    for _ in 0..MAX_POOLED_CONNS_PER_KEY {
        let (client, server) = tokio::io::duplex(4096);
        _hung_dot_servers.push(server);
        dot_pool.push(dot_key, Box::new(client));
    }

    let dot_dials = Arc::new(AtomicUsize::new(0));
    let mut dot_server_tasks = Vec::new();
    let start = tokio::time::Instant::now();
    let q1 = request("hung-dot.test.", 501);
    let reply = Resolver::query_dot_with(&dot_pool, dot_key, &q1, POOLED_QUERY_TIMEOUT, || {
        let dials = Arc::clone(&dot_dials);
        let (client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok(len) = server.read_u16().await else {
                    break;
                };
                let mut req_buf = vec![0; len as usize];
                if server.read_exact(&mut req_buf).await.is_err() {
                    break;
                }
                let mut msg = Message::from_vec(&req_buf).unwrap();
                msg.set_message_type(MessageType::Response);
                let out = msg.to_vec().unwrap();
                server.write_u16(out.len() as u16).await.unwrap();
                server.write_all(&out).await.unwrap();
            }
        });
        dot_server_tasks.push(task);
        async move {
            dials.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(client) as clyntis_protocol::BoxStream)
        }
    })
    .await
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(reply.id(), 501);
    assert_eq!(dot_dials.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= POOLED_QUERY_TIMEOUT && elapsed < POOLED_QUERY_TIMEOUT * 2,
        "expected single pooled timeout retry, took {elapsed:?}"
    );

    // Follow-up DoT query immediately reuses the fresh connection from the pool back (LIFO).
    let start2 = tokio::time::Instant::now();
    let q2 = request("fresh-dot.test.", 502);
    let reply2 =
        Resolver::query_dot_with(&dot_pool, dot_key, &q2, POOLED_QUERY_TIMEOUT, || async {
            dot_dials.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("should have reused fresh pooled DoT connection")
        })
        .await
        .unwrap();
    assert_eq!(reply2.id(), 502);
    assert_eq!(dot_dials.load(Ordering::SeqCst), 1);
    assert!(start2.elapsed() < Duration::from_millis(100));
    drop(dot_pool);
    for t in dot_server_tasks {
        t.await.unwrap();
    }

    // --- DoH: 4 hung pooled connections must time out once (POOLED_QUERY_TIMEOUT) and dial fresh ---
    let doh_pool: ConnPool<DohConn> = ConnPool::default();
    let doh_key = "https://hung.test/dns-query";
    let uri: http::Uri = doh_key.parse().unwrap();
    let mut _hung_doh_servers = Vec::new();
    for _ in 0..MAX_POOLED_CONNS_PER_KEY {
        let (client, server) = tokio::io::duplex(8192);
        let srv = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let service = hyper::service::service_fn(
                |_req: hyper::Request<hyper::body::Incoming>| async move {
                    std::future::pending::<
                        std::result::Result<
                            hyper::Response<http_body_util::Full<bytes::Bytes>>,
                            hyper::Error,
                        >,
                    >()
                    .await
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await;
        }));
        _hung_doh_servers.push(srv);
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(hyper_util::rt::TokioIo::new(client))
            .await
            .unwrap();
        doh_pool.push(
            doh_key,
            DohConn::Http1 {
                sender,
                _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn)),
            },
        );
    }

    let doh_dials = Arc::new(AtomicUsize::new(0));
    let doh_servers = Arc::new(Mutex::new(Vec::new()));
    let make_fresh_doh = {
        let dials = Arc::clone(&doh_dials);
        let servers = Arc::clone(&doh_servers);
        move || {
            let dials = Arc::clone(&dials);
            let servers = Arc::clone(&servers);
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client, server) = tokio::io::duplex(8192);
                let srv = tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        |req: hyper::Request<hyper::body::Incoming>| async move {
                            use http_body_util::BodyExt;
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let mut msg = Message::from_vec(&body).unwrap();
                            msg.set_message_type(MessageType::Response);
                            let resp = hyper::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                    msg.to_vec().unwrap(),
                                )))
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                        .await;
                });
                servers.lock().unwrap().push(srv);
                let (sender, conn) = hyper::client::conn::http1::Builder::new()
                    .handshake(hyper_util::rt::TokioIo::new(client))
                    .await
                    .unwrap();
                Ok(DohConn::Http1 {
                    sender,
                    _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn)),
                })
            }
        }
    };

    let start = tokio::time::Instant::now();
    let q3 = request("hung-doh.test.", 601);
    let wire3 = q3.to_vec().unwrap();
    let reply3 = Resolver::query_doh_with(
        &doh_pool,
        doh_key,
        &uri,
        &wire3,
        &q3,
        POOLED_QUERY_TIMEOUT,
        make_fresh_doh.clone(),
    )
    .await
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(reply3.id(), 601);
    assert_eq!(doh_dials.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= POOLED_QUERY_TIMEOUT && elapsed < POOLED_QUERY_TIMEOUT * 2,
        "expected single pooled DoH timeout retry, took {elapsed:?}"
    );

    // Follow-up DoH query immediately reuses the fresh connection (LIFO).
    let start2 = tokio::time::Instant::now();
    let q4 = request("fresh-doh.test.", 602);
    let wire4 = q4.to_vec().unwrap();
    let reply4 = Resolver::query_doh_with(
        &doh_pool,
        doh_key,
        &uri,
        &wire4,
        &q4,
        POOLED_QUERY_TIMEOUT,
        || async {
            doh_dials.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("should have reused fresh pooled DoH connection")
        },
    )
    .await
    .unwrap();
    assert_eq!(reply4.id(), 602);
    assert_eq!(doh_dials.load(Ordering::SeqCst), 1);
    assert!(start2.elapsed() < Duration::from_millis(100));

    drop(doh_pool);
    let servers: Vec<_> = doh_servers.lock().unwrap().drain(..).collect();
    for srv in servers {
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn bootstrap_dispatches_by_scheme_and_continues_on_errors() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        // Bind a UDP socket whose port is given to `tls://` in default-nameserver.
        // A broken bootstrap that sends raw UDP to `tls://` would hit this socket.
        let udp_trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_trap_port = udp_trap.local_addr().unwrap().port();
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits_task = Arc::clone(&udp_hits);
        let _trap_task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while udp_trap.recv_from(&mut buf).await.is_ok() {
                udp_hits_task.fetch_add(1, Ordering::SeqCst);
            }
        }));

        // Bind a working DNS-over-TCP server as the final bootstrap server.
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let saw_edns = Arc::new(AtomicBool::new(false));
        let saw_edns_task = Arc::clone(&saw_edns);
        let _tcp_task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap() as usize;
            let mut req_buf = vec![0u8; len];
            stream.read_exact(&mut req_buf).await.unwrap();
            let req = Message::from_vec(&req_buf).unwrap();
            if let Some(edns) = req.extensions()
                && edns.max_payload() == EDNS0_UDP_PAYLOAD
            {
                saw_edns_task.store(true, Ordering::SeqCst);
            }
            let mut reply = req.clone();
            let qname = reply.queries()[0].name().clone();
            reply
                .set_message_type(MessageType::Response)
                .set_recursion_available(true);
            reply.add_answer(Record::from_rdata(
                qname,
                60,
                RData::A(A("192.0.2.77".parse().unwrap())),
            ));
            let wire = reply.to_vec().unwrap();
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();
        }));

        // Find a closed TCP port for failing `https://` bootstrap entry.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let resolver = Resolver::new(
            Dns {
                default_nameserver: vec![
                    // Non-IP hostname: must skip cleanly, not abort.
                    "https://non-literal.example/dns-query".into(),
                    // Malformed quic URL: must skip cleanly, not abort.
                    "quic://".into(),
                    // Unreachable HTTPS bootstrap server: must fail & continue.
                    format!("https://127.0.0.1:{closed_port}/dns-query"),
                    // TLS server on UDP-only port: must NOT send plaintext UDP!
                    format!("tls://127.0.0.1:{udp_trap_port}"),
                    // Working TCP bootstrap server.
                    format!("tcp://{tcp_addr}"),
                ],
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );

        let resolved = resolver.bootstrap("doh.upstream.test", 443).await.unwrap();
        assert_eq!(resolved, "192.0.2.77:443".parse::<SocketAddr>().unwrap());
        assert!(
            saw_edns.load(Ordering::SeqCst),
            "bootstrap query must carry EDNS0 OPT ({EDNS0_UDP_PAYLOAD}B)"
        );
        assert_eq!(
            udp_hits.load(Ordering::SeqCst),
            0,
            "bootstrap must never send plaintext UDP to tls:// servers"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exchange_policy_slow_policy_not_beaten_by_fast_public_nxdomain() {
    tokio::time::timeout(Duration::from_secs(10), async {
        // Slow LAN/VPN policy server: 700ms latency (slower than old 500ms head start).
        let policy_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let policy_addr = policy_udp.local_addr().unwrap().to_string();
        let _policy_srv = serve(
            policy_udp,
            ResponseCode::NoError,
            Duration::from_millis(700),
            Some("10.10.0.42"),
            true,
        );

        // Fast public nameserver returning NXDOMAIN immediately, counting every leaked query.
        let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let public_addr = public_udp.local_addr().unwrap().to_string();
        let public_hits = Arc::new(AtomicUsize::new(0));
        let public_hits_srv = Arc::clone(&public_hits);
        let _public_srv = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = public_udp.recv_from(&mut buf).await.unwrap();
                public_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut reply = Message::from_vec(&buf[..n]).unwrap();
                reply
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::NXDomain);
                let _ = public_udp.send_to(&reply.to_vec().unwrap(), peer).await;
            }
        }));

        let mut config = Dns {
            ipv6: false,
            nameserver: vec![public_addr],
            ..Dns::default()
        };
        config.nameserver_policy.insert(
            "*.corp.test".into(),
            clyntis_config::Strings::One(policy_addr.clone()),
        );
        let resolver = Resolver::new(config, Arc::new(clyntis_platform::DefaultHooks));
        resolver
            .configure(
                &Default::default(),
                None,
                &crate::resources::Resources::default(),
            )
            .unwrap();

        // 1. First query (unknown reachability): waits for slow policy server,
        //    never leaks to public DNS, never gets beaten by public NXDOMAIN.
        let addrs = resolver.lookup("intranet.corp.test", 443).await.unwrap();
        assert_eq!(addrs, vec!["10.10.0.42:443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(
            public_hits.load(Ordering::SeqCst),
            0,
            "internal domain must not leak to public nameserver while policy server responds"
        );
        assert_eq!(
            resolver
                .reachable
                .lock()
                .unwrap()
                .get(&vec![policy_addr.clone()])
                .copied(),
            Some(true)
        );

        // 2. Even if previously marked unreachable (`Some(false)`), a fast public
        //    NXDOMAIN must NOT beat an active slow policy server or poison the cache.
        resolver
            .reachable
            .lock()
            .unwrap()
            .insert(vec![policy_addr.clone()], false);
        let addrs2 = resolver.lookup("vpn.corp.test", 443).await.unwrap();
        assert_eq!(
            addrs2,
            vec!["10.10.0.42:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver
                .reachable
                .lock()
                .unwrap()
                .get(&vec![policy_addr])
                .copied(),
            Some(true)
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn edns0_opt_echoing_and_ecs_attachment_and_override() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Synthesized responses in answer() echo EDNS0 OPT (1232B) iff request carried OPT.
        let synth_resolver = Resolver::new(
            Dns {
                enhanced_mode: "fake-ip".into(),
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        let mut hosts = std::collections::BTreeMap::new();
        hosts.insert(
            "pinned.local".into(),
            clyntis_config::Strings::One("192.0.2.5".into()),
        );
        synth_resolver
            .configure(&hosts, None, &crate::resources::Resources::default())
            .unwrap();

        for (name, kind) in [
            ("fake.example.", RecordType::A),
            ("fake.example.", RecordType::AAAA),
            ("fake.example.", RecordType::HTTPS),
            ("pinned.local.", RecordType::A),
        ] {
            let mut req_no_edns = Message::new();
            req_no_edns
                .set_id(10)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
            let resp_no_edns = Message::from_vec(
                &synth_resolver
                    .answer(&req_no_edns.to_vec().unwrap())
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert!(
                resp_no_edns.extensions().is_none(),
                "must not add OPT when client sent none ({name} {kind})"
            );

            let mut req_edns = req_no_edns.clone();
            let mut client_edns = Edns::new();
            client_edns.set_max_payload(4096);
            req_edns.set_edns(client_edns);
            let resp_edns = Message::from_vec(
                &synth_resolver
                    .answer(&req_edns.to_vec().unwrap())
                    .await
                    .unwrap(),
            )
            .unwrap();
            let opt = resp_edns
                .extensions()
                .as_ref()
                .unwrap_or_else(|| panic!("expected echoed OPT for {name} {kind}"));
            assert_eq!(opt.max_payload(), EDNS0_UDP_PAYLOAD);
            assert_eq!(opt.version(), 0);
        }

        // 2. Capture upstream queries to inspect EDNS0 + ECS option code 8.
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::<(Option<u16>, Option<ClientSubnet>)>::new()));
        let seen_srv = Arc::clone(&seen);
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                let req = Message::from_vec(&buf[..n]).unwrap();
                let payload = req.extensions().as_ref().map(Edns::max_payload);
                let ecs = req
                    .extensions()
                    .as_ref()
                    .and_then(|e| e.option(EdnsCode::Subnet))
                    .and_then(|opt| match opt {
                        EdnsOption::Subnet(s) => Some(*s),
                        _ => None,
                    });
                seen_srv.lock().unwrap().push((payload, ecs));
                let mut reply = Message::new();
                let q = req.queries()[0].clone();
                reply
                    .set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .add_query(q.clone())
                    .add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A("192.0.2.88".parse().unwrap())),
                    ));
                if req.extensions().is_some() {
                    reply.set_edns(make_edns0());
                }
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        }));

        // 2a. ecs configured (with non-zero host bits .77 that must be masked to .0),
        //     ecs_override = false.
        let ecs_resolver = Resolver::new(
            Dns {
                nameserver: vec![addr.clone()],
                enhanced_mode: "redir-host".into(),
                ipv6: false,
                ecs: Some("198.51.100.77/24".into()),
                ecs_override: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );

        // Client with NO EDNS0/ECS: outbound gets 198.51.100.0/24 (scope 0),
        // client receives clean non-EDNS0 reply.
        let q1 = request("ecs-none.test.", 101);
        let r1 =
            Message::from_vec(&ecs_resolver.answer(&q1.to_vec().unwrap()).await.unwrap()).unwrap();
        assert!(r1.extensions().is_none());
        assert_eq!(
            seen.lock().unwrap().pop().unwrap(),
            (
                Some(EDNS0_UDP_PAYLOAD),
                Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0))
            )
        );

        // Client WITH existing ECS 203.0.113.0/24 and ecs_override = false: preserved!
        let mut q2 = request("ecs-keep.test.", 102);
        let mut edns2 = make_edns0();
        let client_ecs = ClientSubnet::new("203.0.113.0".parse().unwrap(), 24, 0);
        edns2.options_mut().insert(EdnsOption::Subnet(client_ecs));
        q2.set_edns(edns2);
        let r2 =
            Message::from_vec(&ecs_resolver.answer(&q2.to_vec().unwrap()).await.unwrap()).unwrap();
        assert!(r2.extensions().is_some());
        assert_eq!(
            seen.lock().unwrap().pop().unwrap().1,
            Some(client_ecs),
            "ecs_override=false must preserve client ECS"
        );

        // 2b. ecs_override = true with IPv6 ECS replaces existing client ECS.
        let override_resolver = Resolver::new(
            Dns {
                nameserver: vec![addr],
                enhanced_mode: "redir-host".into(),
                ipv6: false,
                ecs: Some("2001:db8:abcd:9999::1/48".into()),
                ecs_override: true,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        let mut q3 = request("ecs-override.test.", 103);
        let mut edns3 = make_edns0();
        edns3.options_mut().insert(EdnsOption::Subnet(client_ecs));
        q3.set_edns(edns3);
        override_resolver
            .answer(&q3.to_vec().unwrap())
            .await
            .unwrap();
        assert_eq!(
            seen.lock().unwrap().pop().unwrap().1,
            Some(ClientSubnet::new("2001:db8:abcd::".parse().unwrap(), 48, 0)),
            "ecs_override=true must replace client ECS and zero host bits"
        );

        // 3. cache_key distinguishes different ECS subnets and DNSSEC DO bit.
        let mut k_a = request("key.test.", 1);
        let mut e_a = make_edns0();
        e_a.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "1.2.3.0".parse().unwrap(),
                24,
                0,
            )));
        k_a.set_edns(e_a);
        let mut k_b = request("key.test.", 2);
        let mut e_b = make_edns0();
        e_b.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "5.6.7.0".parse().unwrap(),
                24,
                0,
            )));
        k_b.set_edns(e_b);
        assert_ne!(cache_key(&k_a).unwrap(), cache_key(&k_b).unwrap());

        let mut k_do = request("key.test.", 3);
        let mut e_do = make_edns0();
        e_do.set_dnssec_ok(true);
        k_do.set_edns(e_do);
        assert_ne!(
            cache_key(&request("key.test.", 4)).unwrap(),
            cache_key(&k_do).unwrap()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fake_ip_filter_mode_blacklist_and_whitelist() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap().to_string();
        let _server = serve(
            udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("192.0.2.99"),
            true,
        );

        async fn answer_a(resolver: &Resolver, name: &str) -> std::net::Ipv4Addr {
            let q = request(name, 7).to_vec().unwrap();
            let msg = Message::from_vec(&resolver.answer(&q).await.unwrap()).unwrap();
            match msg.answers()[0].data() {
                RData::A(ip) => ip.0,
                other => panic!("unexpected rdata: {other:?}"),
            }
        }

        // Blacklist mode (default): matching domains bypass Fake-IP.
        let blacklist = Resolver::new(
            Dns {
                enhanced_mode: "fake-ip".into(),
                nameserver: vec![addr.clone()],
                fake_ip_filter: vec!["*.direct.test".into()],
                fake_ip_filter_mode: clyntis_config::FakeIpFilterMode::Blacklist,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        assert_eq!(
            answer_a(&blacklist, "a.direct.test.").await,
            "192.0.2.99".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert!(
            blacklist
                .config
                .fake_ip_range
                .contains(&answer_a(&blacklist, "other.example.").await)
        );

        // Whitelist mode: ONLY matching domains get Fake-IP; others resolve real IPs.
        let whitelist = Resolver::new(
            Dns {
                enhanced_mode: "fake-ip".into(),
                nameserver: vec![addr],
                fake_ip_filter: vec!["*.fake.test".into()],
                fake_ip_filter_mode: clyntis_config::FakeIpFilterMode::Whitelist,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        assert!(
            whitelist
                .config
                .fake_ip_range
                .contains(&answer_a(&whitelist, "a.fake.test.").await)
        );
        assert_eq!(
            answer_a(&whitelist, "other.example.").await,
            "192.0.2.99".parse::<std::net::Ipv4Addr>().unwrap()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fallback_and_fallback_filter_domain_ipcidr_and_geoip() {
    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn encode_ld(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }
    // Build a minimal V2Ray geoip.dat containing CN = 1.2.3.0/24.
    let mut cidr_msg = Vec::new();
    encode_ld(1, &[1, 2, 3, 0], &mut cidr_msg);
    encode_varint(2 << 3, &mut cidr_msg);
    encode_varint(24, &mut cidr_msg);
    let mut entry_msg = Vec::new();
    encode_ld(1, b"CN", &mut entry_msg);
    encode_ld(2, &cidr_msg, &mut entry_msg);
    let mut geoip_dat = Vec::new();
    encode_ld(1, &entry_msg, &mut geoip_dat);

    let dir = std::env::temp_dir().join(format!("clyntis-dns-fb-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("geoip.dat"), &geoip_dat).unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_udp.local_addr().unwrap().to_string();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let primary_hits_srv = Arc::clone(&primary_hits);
        let _primary_srv = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = primary_udp.recv_from(&mut buf).await.unwrap();
                primary_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut reply = Message::from_vec(&buf[..n]).unwrap();
                let qname = reply.queries()[0].name().clone();
                let host = qname.to_ascii().trim_end_matches('.').to_ascii_lowercase();
                let ip = match host.as_str() {
                    "polluted.test" => "240.0.0.1",
                    "cn.test" => "1.2.3.4",
                    "foreign.test" => "8.8.8.8",
                    _ => "192.0.2.1",
                };
                reply
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A(ip.parse().unwrap())),
                    ));
                primary_udp
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        }));

        let fallback_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_udp.local_addr().unwrap().to_string();
        let _fallback_srv = serve(
            fallback_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("198.51.100.10"),
            true,
        );

        let cfg = clyntis_config::Config {
            directory: dir.clone(),
            geodata_mode: true,
            ..Default::default()
        };
        let resources = Arc::new(crate::resources::Resources::default())
            .with_cached_geo(&cfg, &["GEOIP,CN,DIRECT".into()]);

        let resolver = Resolver::new(
            Dns {
                enhanced_mode: "redir-host".into(),
                nameserver: vec![primary_addr],
                fallback: vec![fallback_addr],
                fallback_filter: clyntis_config::FallbackFilter {
                    geoip: true,
                    geoip_code: "CN".into(),
                    geosite: vec![],
                    ipcidr: vec!["240.0.0.0/4".into()],
                    domain: vec!["+.google.test".into()],
                },
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        resolver
            .configure(&Default::default(), None, &resources)
            .unwrap();

        // 1. Domain match goes straight to fallback without hitting primary.
        assert_eq!(
            resolver.lookup("www.google.test", 443).await.unwrap(),
            vec!["198.51.100.10:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(primary_hits.load(Ordering::SeqCst), 0);

        // 2. Primary IP matching `ipcidr` (240.0.0.1) triggers fallback.
        assert_eq!(
            resolver.lookup("polluted.test", 443).await.unwrap(),
            vec!["198.51.100.10:443".parse::<SocketAddr>().unwrap()]
        );

        // 3. Primary IP in GeoIP `CN` (1.2.3.4) stays with primary.
        assert_eq!(
            resolver.lookup("cn.test", 443).await.unwrap(),
            vec!["1.2.3.4:443".parse::<SocketAddr>().unwrap()]
        );

        // 4. Primary IP outside GeoIP `CN` (8.8.8.8) triggers fallback.
        assert_eq!(
            resolver.lookup("foreign.test", 443).await.unwrap(),
            vec!["198.51.100.10:443".parse::<SocketAddr>().unwrap()]
        );
    })
    .await
    .unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn direct_nameserver_and_system_hosts_support() {
    // 1. System hosts file parser handles comments, aliases, IPv4+IPv6, and bad lines.
    let parsed = parse_hosts_file(
        "# comment line\n\
         127.0.0.1 localhost local.dev. # inline comment\n\
         ::1 LOCALHOST\n\
         not-an-ip ignored.test\n\
         192.168.1.50 nas.lan\n",
    );
    assert_eq!(
        parsed.get("localhost").map(clyntis_config::Strings::values),
        Some(vec!["127.0.0.1".into(), "::1".into()])
    );
    assert_eq!(
        parsed.get("local.dev").map(clyntis_config::Strings::values),
        Some(vec!["127.0.0.1".into()])
    );
    assert_eq!(
        parsed.get("nas.lan").map(clyntis_config::Strings::values),
        Some(vec!["192.168.1.50".into()])
    );
    assert!(!parsed.contains_key("ignored.test"));

    // 2. direct-nameserver is used for lookup_direct/lookup while answer() uses nameserver.
    tokio::time::timeout(Duration::from_secs(5), async {
        let primary_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_udp.local_addr().unwrap().to_string();
        let _primary_srv = serve(
            primary_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("192.0.2.11"),
            true,
        );

        let direct_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_udp.local_addr().unwrap().to_string();
        let _direct_srv = serve(
            direct_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("198.51.100.22"),
            true,
        );

        let resolver = Resolver::new(
            Dns {
                enhanced_mode: "redir-host".into(),
                nameserver: vec![primary_addr.clone()],
                direct_nameserver: vec![direct_addr],
                use_system_hosts: true,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        assert_eq!(
            resolver.lookup_direct("split.test", 443).await.unwrap(),
            vec!["198.51.100.22:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.lookup("split.test", 443).await.unwrap(),
            vec!["198.51.100.22:443".parse::<SocketAddr>().unwrap()]
        );
        let ans = Message::from_vec(
            &resolver
                .answer(&request("split.test.", 55).to_vec().unwrap())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            ans.answers()[0].data(),
            &RData::A(A("192.0.2.11".parse().unwrap()))
        );

        // When direct-nameserver is empty, lookup_direct falls back to nameserver.
        let fallback_direct = Resolver::new(
            Dns {
                nameserver: vec![primary_addr],
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        assert_eq!(
            fallback_direct
                .lookup_direct("fallback-direct.test", 80)
                .await
                .unwrap(),
            vec!["192.0.2.11:80".parse::<SocketAddr>().unwrap()]
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_and_h3_url_parsing_dispatch_and_doh_polishes() {
    // 1. URL parsing for quic:// (default port 853) and h3:// (default port 443, /dns-query).
    let doq_default = parse_doq_server("quic://1.1.1.1").unwrap();
    assert_eq!(doq_default.host, "1.1.1.1");
    assert_eq!(doq_default.port, 853);

    let doq_custom = parse_doq_server("quic://dns.adguard-dns.com:8853").unwrap();
    assert_eq!(doq_custom.host, "dns.adguard-dns.com");
    assert_eq!(doq_custom.port, 8853);

    let doq_v6 = parse_doq_server("quic://[2606:4700:4700::1111]").unwrap();
    assert_eq!(doq_v6.host, "2606:4700:4700::1111");
    assert_eq!(doq_v6.port, 853);

    assert!(parse_doq_server("udp://1.1.1.1").is_err());
    assert!(parse_doq_server("quic://").is_err());

    let (h3_t1, h3_a1, h3_p1) = parse_doh3_server("h3://1.1.1.1").unwrap();
    assert_eq!(h3_t1.host, "1.1.1.1");
    assert_eq!(h3_t1.port, 443);
    assert_eq!(h3_a1, "1.1.1.1");
    assert_eq!(h3_p1, "/dns-query");

    let (h3_t2, h3_a2, h3_p2) = parse_doh3_server("h3://dns.google:8443/custom?x=1").unwrap();
    assert_eq!(h3_t2.host, "dns.google");
    assert_eq!(h3_t2.port, 8443);
    assert_eq!(h3_a2, "dns.google:8443");
    assert_eq!(h3_p2, "/custom?x=1");

    assert!(parse_doh3_server("quic://1.1.1.1").is_err());

    // 2. Dispatch of quic:// and h3:// sends QUIC v1 Initial datagrams over UDP.
    tokio::time::timeout(Duration::from_secs(5), async {
        let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
        for scheme in ["quic://", "h3://"] {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            let url = if scheme == "h3://" {
                format!("{scheme}{addr}/dns-query")
            } else {
                format!("{scheme}{addr}")
            };
            let q = request("quic-dispatch.test.", 0x4321);
            let recv_fut = async {
                let mut buf = [0u8; 2048];
                let (n, _) = udp.recv_from(&mut buf).await.unwrap();
                buf[..n].to_vec()
            };
            let query_fut = resolver.query_upstream(&url, &q);
            let packet = tokio::select! {
                pkt = recv_fut => pkt,
                res = query_fut => panic!("{scheme} unexpectedly finished before sending packet: {res:?}"),
            };
            assert!(packet.len() >= 1200, "{scheme} QUIC Initial must be padded");
            assert_ne!(packet[0] & 0x80, 0, "{scheme} must send QUIC long header");
            assert_eq!(
                &packet[1..5],
                &1u32.to_be_bytes(),
                "{scheme} must use QUIC v1"
            );
        }

        // 3. query_doh zeroes DNS query ID on the wire (RFC 8484 §4.1) and restores
        //    the caller's ID; prefer_h3 gracefully falls back to HTTP/1.1 DoH.
        let closed_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_udp.local_addr().unwrap().port();
        drop(closed_udp);
        let doh_url = format!("https://127.0.0.1:{closed_port}/dns-query");

        let (doh_client, doh_server) = tokio::io::duplex(8192);
        let seen_wire_id = Arc::new(AtomicUsize::new(usize::MAX));
        let seen_wire_id_srv = Arc::clone(&seen_wire_id);
        let srv_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(
                move |req: hyper::Request<hyper::body::Incoming>| {
                    let seen_wire_id_srv = Arc::clone(&seen_wire_id_srv);
                    async move {
                        use http_body_util::BodyExt;
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let mut msg = Message::from_vec(&body).unwrap();
                        seen_wire_id_srv.store(msg.id() as usize, Ordering::SeqCst);
                        let qname = msg.queries()[0].name().clone();
                        msg.set_message_type(MessageType::Response)
                            .add_answer(Record::from_rdata(
                                qname,
                                60,
                                RData::A(A("192.0.2.44".parse().unwrap())),
                            ));
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(
                                msg.to_vec().unwrap(),
                            )))
                            .unwrap();
                        Ok::<_, hyper::Error>(resp)
                    }
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(doh_server), service)
                .await;
        });
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(hyper_util::rt::TokioIo::new(doh_client))
            .await
            .unwrap();
        let doh_resolver = Resolver::new(
            Dns {
                prefer_h3: true,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        doh_resolver.doh_pool.push(
            &doh_url,
            DohConn::Http1 {
                sender,
                _driver: tokio_util::task::AbortOnDropHandle::new(tokio::spawn(conn)),
            },
        );
        let orig_q = request("doh-zero-id.test.", 0xbeef);
        let resp = doh_resolver.query_upstream(&doh_url, &orig_q).await.unwrap();
        assert_eq!(
            seen_wire_id.load(Ordering::SeqCst),
            0,
            "DoH wire query ID must be zeroed (RFC 8484 §4.1)"
        );
        assert_eq!(resp.id(), 0xbeef);
        assert_eq!(
            resp.answers()[0].data(),
            &RData::A(A("192.0.2.44".parse().unwrap()))
        );
        drop(doh_resolver);
        srv_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn clear_cache_preserves_max_bytes_and_raw_udp_ignores_mismatched_packets() {
    // 1. clear_cache() preserves configured max_bytes ceiling.
    let resolver = Resolver::new(Dns::default(), Arc::new(clyntis_platform::DefaultHooks));
    resolver.set_max_bytes(4096);
    resolver.seed_test_cache_entry();
    assert_eq!(resolver.cache_entry_count(), 1);
    resolver.clear_cache();
    assert_eq!(resolver.cache_entry_count(), 0);
    assert_eq!(resolver.cache.lock().unwrap().max_bytes, 4096);

    // 2. raw_udp ignores spoofed/mismatched UDP replies and accepts the genuine one.
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();

            // Send spoofed packet 1: wrong transaction ID.
            let mut bad_id = req.clone();
            bad_id
                .set_id(req.id().wrapping_add(1))
                .set_message_type(MessageType::Response);
            udp.send_to(&bad_id.to_vec().unwrap(), peer).await.unwrap();

            // Send spoofed packet 2: right ID, wrong question.
            let mut bad_q = Message::new();
            bad_q
                .set_id(req.id())
                .set_message_type(MessageType::Response)
                .add_query(Query::query(
                    Name::from_ascii("evil.spoof.").unwrap(),
                    RecordType::A,
                ));
            udp.send_to(&bad_q.to_vec().unwrap(), peer).await.unwrap();

            // Send genuine matching reply.
            let mut good = req.clone();
            let qname = good.queries()[0].name().clone();
            good.set_message_type(MessageType::Response)
                .add_answer(Record::from_rdata(
                    qname,
                    60,
                    RData::A(A("192.0.2.123".parse().unwrap())),
                ));
            udp.send_to(&good.to_vec().unwrap(), peer).await.unwrap();
        }));

        let q = request("spoof-guard.test.", 0x1234);
        let resp = resolver.raw_udp(addr, &q).await.unwrap();
        assert_eq!(resp.id(), 0x1234);
        assert_eq!(
            resp.answers()[0].data(),
            &RData::A(A("192.0.2.123".parse().unwrap()))
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dot_singleflight_coalesces_cold_handshakes_and_handles_cancel_or_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let spawn_dot_server = |mut server: tokio::io::DuplexStream| {
        tokio::spawn(async move {
            loop {
                let Ok(len) = server.read_u16().await else {
                    break;
                };
                let mut req_buf = vec![0; len as usize];
                if server.read_exact(&mut req_buf).await.is_err() {
                    break;
                }
                let mut reply = Message::from_vec(&req_buf).unwrap();
                let qname = reply.queries()[0].name().clone();
                reply
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A("192.0.2.66".parse().unwrap())),
                    ));
                let out = reply.to_vec().unwrap();
                if server.write_u16(out.len() as u16).await.is_err() {
                    break;
                }
                if server.write_all(&out).await.is_err() {
                    break;
                }
            }
        })
    };

    // 1. Concurrent cold burst on `query_dot_with` performs 1 handshake and reuses the TLS stream.
    let pool: Arc<ConnPool<clyntis_protocol::BoxStream>> = Arc::new(ConnPool::default());
    let server_key = "tls://dot-singleflight.test:853";
    let handshakes = Arc::new(AtomicUsize::new(0));
    let servers = Arc::new(Mutex::new(Vec::new()));
    let (lead_started_tx, lead_started_rx) = tokio::sync::watch::channel(false);

    let mut tasks = Vec::new();
    for (idx, id) in [401u16, 402u16].into_iter().enumerate() {
        let pool = Arc::clone(&pool);
        let handshakes = Arc::clone(&handshakes);
        let servers = Arc::clone(&servers);
        let mut lead_started_rx = lead_started_rx.clone();
        let lead_started_tx = lead_started_tx.clone();
        tasks.push(tokio::spawn(async move {
            if idx != 0 {
                let _ = lead_started_rx.wait_for(|v| *v).await;
            }
            let q = request("dot-burst.test.", id);
            Resolver::query_dot_with(&pool, server_key, &q, POOLED_QUERY_TIMEOUT, || {
                let handshakes = Arc::clone(&handshakes);
                let servers = Arc::clone(&servers);
                let lead_started_tx = lead_started_tx.clone();
                async move {
                    handshakes.fetch_add(1, Ordering::SeqCst);
                    let _ = lead_started_tx.send(true);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let (client, server) = tokio::io::duplex(4096);
                    servers.lock().unwrap().push(spawn_dot_server(server));
                    Ok(Box::new(client) as clyntis_protocol::BoxStream)
                }
            })
            .await
            .unwrap()
            .id()
        }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        ids.push(t.await.unwrap());
    }
    ids.sort_unstable();
    assert_eq!(ids, vec![401, 402]);
    assert_eq!(handshakes.load(Ordering::SeqCst), 1);
    assert_eq!(pool.len_for(server_key), 1);
    drop(pool);
    let server_tasks: Vec<_> = servers.lock().unwrap().drain(..).collect();
    for s in server_tasks {
        s.await.unwrap();
    }

    // 2. Leader cancellation wakes waiter so waiter takes over handshake and succeeds.
    let pool2: Arc<ConnPool<clyntis_protocol::BoxStream>> = Arc::new(ConnPool::default());
    let key2 = "tls://dot-cancel.test:853";
    let (cancel_ready_tx, mut cancel_ready_rx) = tokio::sync::watch::channel(false);
    let leader = {
        let pool2 = Arc::clone(&pool2);
        tokio::spawn(async move {
            let q = request("dot-cancel.test.", 403);
            Resolver::query_dot_with(&pool2, key2, &q, POOLED_QUERY_TIMEOUT, || {
                let tx = cancel_ready_tx.clone();
                async move {
                    let _ = tx.send(true);
                    std::future::pending::<Result<clyntis_protocol::BoxStream>>().await
                }
            })
            .await
        })
    };
    let _ = cancel_ready_rx.wait_for(|v| *v).await;
    let servers2 = Arc::new(Mutex::new(Vec::new()));
    let follower = {
        let pool2 = Arc::clone(&pool2);
        let servers2 = Arc::clone(&servers2);
        tokio::spawn(async move {
            let q = request("dot-cancel.test.", 404);
            Resolver::query_dot_with(&pool2, key2, &q, POOLED_QUERY_TIMEOUT, || {
                let servers2 = Arc::clone(&servers2);
                async move {
                    let (client, server) = tokio::io::duplex(4096);
                    servers2.lock().unwrap().push(spawn_dot_server(server));
                    Ok(Box::new(client) as clyntis_protocol::BoxStream)
                }
            })
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    leader.abort();
    let reply = tokio::time::timeout(Duration::from_secs(3), follower)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply.id(), 404);
    drop(pool2);
    let server_tasks2: Vec<_> = servers2.lock().unwrap().drain(..).collect();
    for s in server_tasks2 {
        s.await.unwrap();
    }

    // 3. Leader connect error propagates to concurrent waiter without extra handshakes.
    let pool3: Arc<ConnPool<clyntis_protocol::BoxStream>> = Arc::new(ConnPool::default());
    let key3 = "tls://dot-fail.test:853";
    let fail_dials = Arc::new(AtomicUsize::new(0));
    let (err_ready_tx, err_ready_rx) = tokio::sync::watch::channel(false);
    let mut err_tasks = Vec::new();
    for idx in 0..2 {
        let pool3 = Arc::clone(&pool3);
        let fail_dials = Arc::clone(&fail_dials);
        let mut err_ready_rx = err_ready_rx.clone();
        let err_ready_tx = err_ready_tx.clone();
        err_tasks.push(tokio::spawn(async move {
            if idx != 0 {
                let _ = err_ready_rx.wait_for(|v| *v).await;
            }
            let q = request("dot-fail.test.", 405 + idx as u16);
            Resolver::query_dot_with(&pool3, key3, &q, POOLED_QUERY_TIMEOUT, || {
                let fail_dials = Arc::clone(&fail_dials);
                let err_ready_tx = err_ready_tx.clone();
                async move {
                    fail_dials.fetch_add(1, Ordering::SeqCst);
                    let _ = err_ready_tx.send(true);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    anyhow::bail!("dot tls handshake refused")
                }
            })
            .await
        }));
    }
    for t in err_tasks {
        let err = t.await.unwrap().unwrap_err();
        assert!(format!("{err:#}").contains("dot tls handshake refused"));
    }
    assert_eq!(fail_dials.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fake_ip_reverse_ptr_synthesizes_ipv4_and_ipv6_with_edns_echo() {
    fn to_arpa(ip: IpAddr) -> String {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, d] = v4.octets();
                format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
            }
            IpAddr::V6(v6) => {
                let mut labels = Vec::with_capacity(32);
                for byte in v6.octets().into_iter().rev() {
                    labels.push(format!("{:x}", byte & 0x0f));
                    labels.push(format!("{:x}", byte >> 4));
                }
                format!("{}.ip6.arpa.", labels.join("."))
            }
        }
    }

    // 1. Unit checks for reverse ARPA parser.
    assert_eq!(
        parse_reverse_ptr("4.0.18.198.in-addr.arpa"),
        Some("198.18.0.4".parse().unwrap())
    );
    assert_eq!(
        parse_reverse_ptr(
            "4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.7.8.9.a.b.c.d.e.f.d.f.ip6.arpa"
        ),
        Some("fdfe:dcba:9876::4".parse().unwrap())
    );
    assert_eq!(parse_reverse_ptr("1.2.3.in-addr.arpa"), None);
    assert_eq!(parse_reverse_ptr("1.2.3.4.5.in-addr.arpa"), None);
    assert_eq!(parse_reverse_ptr("zz.0.18.198.in-addr.arpa"), None);
    assert_eq!(parse_reverse_ptr("4.0.ip6.arpa"), None);
    assert_eq!(parse_reverse_ptr("example.com"), None);

    // 2. End-to-end PTR synthesis via Resolver::answer() with upstream hit counter.
    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = udp.local_addr().unwrap().to_string();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                upstream_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut reply = Message::from_vec(&buf[..n]).unwrap();
                let qname = reply.queries()[0].name().clone();
                reply
                    .set_message_type(MessageType::Response)
                    .set_recursion_available(true)
                    .add_answer(Record::from_rdata(
                        qname,
                        60,
                        RData::PTR(PTR(Name::from_ascii("dns.google.").unwrap())),
                    ));
                udp.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        }));

        let resolver = Resolver::new(
            Dns {
                enhanced_mode: "fake-ip".into(),
                nameserver: vec![upstream_addr],
                // Even in whitelist mode where *.arpa is not whitelisted,
                // mapped Fake-IP PTRs must still resolve locally.
                fake_ip_filter_mode: clyntis_config::FakeIpFilterMode::Whitelist,
                fake_ip_filter: vec!["*.example.test".into()],
                ipv6: true,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );

        let ip4 = resolver.fake_address("api.example.test", false).unwrap();
        let ip6 = resolver.fake_address("v6.example.test", true).unwrap();

        let query_ptr = |arpa: String, id: u16, with_edns: bool| {
            let mut msg = Message::new();
            msg.set_id(id)
                .set_recursion_desired(true)
                .add_query(Query::query(
                    Name::from_ascii(&arpa).unwrap(),
                    RecordType::PTR,
                ));
            if with_edns {
                let mut edns = Edns::new();
                edns.set_max_payload(4096);
                msg.set_edns(edns);
            }
            msg.to_vec().unwrap()
        };

        // IPv4 mapped Fake-IP PTR without EDNS0 -> PTR api.example.test., no OPT, 0 upstream hits.
        let r4_raw = resolver
            .answer(&query_ptr(to_arpa(ip4), 11, false))
            .await
            .unwrap();
        let r4 = Message::from_vec(&r4_raw).unwrap();
        assert_eq!(r4.id(), 11);
        assert_eq!(r4.response_code(), ResponseCode::NoError);
        assert!(r4.extensions().is_none());
        assert_eq!(
            r4.answers()[0].data(),
            &RData::PTR(PTR(Name::from_ascii("api.example.test.").unwrap()))
        );

        // IPv6 mapped Fake-IP PTR WITH EDNS0 -> PTR v6.example.test., OPT echoed, 0 upstream hits.
        let r6_raw = resolver
            .answer(&query_ptr(to_arpa(ip6), 12, true))
            .await
            .unwrap();
        let r6 = Message::from_vec(&r6_raw).unwrap();
        assert_eq!(r6.id(), 12);
        assert_eq!(r6.response_code(), ResponseCode::NoError);
        assert_eq!(
            r6.extensions().as_ref().map(Edns::max_payload),
            Some(EDNS0_UDP_PAYLOAD)
        );
        assert_eq!(
            r6.answers()[0].data(),
            &RData::PTR(PTR(Name::from_ascii("v6.example.test.").unwrap()))
        );

        // Unmapped Fake-IP PTR -> NXDomain locally, 0 upstream hits.
        let unmapped_raw = resolver
            .answer(&query_ptr(
                to_arpa("198.18.99.99".parse().unwrap()),
                13,
                true,
            ))
            .await
            .unwrap();
        let unmapped = Message::from_vec(&unmapped_raw).unwrap();
        assert_eq!(unmapped.response_code(), ResponseCode::NXDomain);
        assert!(unmapped.extensions().is_some());
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

        // Non-Fake-IP PTR (8.8.8.8) -> forwarded upstream as normal.
        let public_raw = resolver
            .answer(&query_ptr(to_arpa("8.8.8.8".parse().unwrap()), 14, false))
            .await
            .unwrap();
        let public = Message::from_vec(&public_raw).unwrap();
        assert_eq!(public.response_code(), ResponseCode::NoError);
        assert_eq!(
            public.answers()[0].data(),
            &RData::PTR(PTR(Name::from_ascii("dns.google.").unwrap()))
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn respect_rules_routes_direct_and_proxy_queries_via_classifier() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let primary_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_udp.local_addr().unwrap().to_string();
        let _primary_srv = serve(
            primary_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("192.0.2.1"),
            true,
        );

        let direct_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_udp.local_addr().unwrap().to_string();
        let _direct_srv = serve(
            direct_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("192.0.2.2"),
            true,
        );

        let fallback_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_udp.local_addr().unwrap().to_string();
        let _fallback_srv = serve(
            fallback_udp,
            ResponseCode::NoError,
            Duration::ZERO,
            Some("192.0.2.3"),
            true,
        );

        let classifier: RouteDirectFn = Arc::new(|host: &str| match host {
            "direct.example" => Some(true),
            "proxy.example" => Some(false),
            _ => None,
        });

        async fn answer_ip(resolver: &Resolver, name: &str) -> std::net::Ipv4Addr {
            let raw = resolver
                .answer(&request(name, 77).to_vec().unwrap())
                .await
                .unwrap();
            let msg = Message::from_vec(&raw).unwrap();
            match msg.answers()[0].data() {
                RData::A(ip) => ip.0,
                other => panic!("unexpected rdata: {other:?}"),
            }
        }

        // 1. respect_rules = true with direct_nameserver + fallback configured.
        let resolver = Resolver::new(
            Dns {
                enhanced_mode: "redir-host".into(),
                nameserver: vec![primary_addr.clone()],
                direct_nameserver: vec![direct_addr.clone()],
                fallback: vec![fallback_addr.clone()],
                fallback_filter: clyntis_config::FallbackFilter {
                    geoip: false,
                    // Even though direct.example is listed here, respect_rules DIRECT skips fallback.
                    domain: vec!["direct.example".into(), "undecided-fb.example".into()],
                    ..Default::default()
                },
                respect_rules: true,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        resolver.set_route_direct_fn(Arc::clone(&classifier));

        // DIRECT -> direct_nameserver (192.0.2.2), never triggers fallback.
        assert_eq!(
            answer_ip(&resolver, "direct.example.").await,
            "192.0.2.2".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            resolver.lookup("direct.example", 443).await.unwrap(),
            vec!["192.0.2.2:443".parse::<SocketAddr>().unwrap()]
        );

        // PROXY -> fallback (192.0.2.3).
        assert_eq!(
            answer_ip(&resolver, "proxy.example.").await,
            "192.0.2.3".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            resolver.lookup("proxy.example", 443).await.unwrap(),
            vec!["192.0.2.3:443".parse::<SocketAddr>().unwrap()]
        );

        // Undecided (None) -> normal nameserver + fallback_filter behavior.
        assert_eq!(
            answer_ip(&resolver, "undecided.example.").await,
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            answer_ip(&resolver, "undecided-fb.example.").await,
            "192.0.2.3".parse::<std::net::Ipv4Addr>().unwrap()
        );

        // 2. respect_rules = true WITHOUT direct_nameserver: DIRECT uses nameserver, never fallback.
        let no_direct_ns = Resolver::new(
            Dns {
                enhanced_mode: "redir-host".into(),
                nameserver: vec![primary_addr.clone()],
                fallback: vec![fallback_addr.clone()],
                fallback_filter: clyntis_config::FallbackFilter {
                    geoip: false,
                    domain: vec!["direct.example".into()],
                    ..Default::default()
                },
                respect_rules: true,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        no_direct_ns.set_route_direct_fn(Arc::clone(&classifier));
        assert_eq!(
            answer_ip(&no_direct_ns, "direct.example.").await,
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            answer_ip(&no_direct_ns, "proxy.example.").await,
            "192.0.2.3".parse::<std::net::Ipv4Addr>().unwrap()
        );

        // 3. respect_rules = false ignores installed classifier.
        let disabled = Resolver::new(
            Dns {
                enhanced_mode: "redir-host".into(),
                nameserver: vec![primary_addr],
                direct_nameserver: vec![direct_addr],
                fallback: vec![fallback_addr],
                fallback_filter: clyntis_config::FallbackFilter {
                    geoip: false,
                    domain: vec![],
                    ..Default::default()
                },
                respect_rules: false,
                ipv6: false,
                ..Dns::default()
            },
            Arc::new(clyntis_platform::DefaultHooks),
        );
        disabled.set_route_direct_fn(classifier);
        assert_eq!(
            answer_ip(&disabled, "proxy.example.").await,
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            answer_ip(&disabled, "direct.example.").await,
            "192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
    })
    .await
    .unwrap();
}

fn make_self_signed_doh_acceptor(
    host: &str,
    server_alpn: &'static [u8],
) -> (boring::ssl::SslAcceptor, Vec<u8>) {
    use boring::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{AlpnError, SslAcceptor, SslMethod},
        x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
    };
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", host).unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns(host)
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(&san).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    let pem = cert.to_pem().unwrap();

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    acceptor.set_private_key(&pkey).unwrap();
    acceptor.set_alpn_select_callback(move |_, client| {
        let mut rest = client;
        while let Some((&len, tail)) = rest.split_first() {
            let len = usize::from(len);
            let (proto, next) = tail.split_at(len);
            if proto == server_alpn {
                return Ok(proto);
            }
            rest = next;
        }
        Err(AlpnError::NOACK)
    });
    (acceptor.build(), pem)
}

#[tokio::test]
async fn doh_pool_negotiates_h2_and_h1_in_single_handshake_and_reuses_connections() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // (a) HTTP/2 DoH server: 2 sequential queries share ONE TLS+H2 connection (1 accept)
    //     and are evicted cleanly by clear_idle_pools().
    let (h2_acceptor, h2_ca_pem) = make_self_signed_doh_acceptor("doh2.test", b"h2");
    let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let h2_accepts = Arc::new(AtomicUsize::new(0));
    let h2_accepts_srv = Arc::clone(&h2_accepts);
    let h2_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = h2_listener.accept().await {
            h2_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let acc = h2_acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await else {
                    return;
                };
                // Read 24-byte HTTP/2 client connection preface.
                let mut preface = [0u8; 24];
                if tls.read_exact(&mut preface).await.is_err()
                    || &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                {
                    return;
                }
                // Send empty server SETTINGS frame.
                let _ = tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await;
                let _ = tls.flush().await;
                let mut bodies: HashMap<u32, Vec<u8>> = HashMap::new();
                loop {
                    let mut fh = [0u8; 9];
                    if tls.read_exact(&mut fh).await.is_err() {
                        break;
                    }
                    let len = ((usize::from(fh[0])) << 16)
                        | ((usize::from(fh[1])) << 8)
                        | usize::from(fh[2]);
                    let frame_type = fh[3];
                    let flags = fh[4];
                    let stream_id = u32::from_be_bytes([fh[5] & 0x7f, fh[6], fh[7], fh[8]]);
                    let mut payload = vec![0u8; len];
                    if tls.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    match frame_type {
                        // SETTINGS (ack if not already ACK)
                        4 if flags & 0x01 == 0 => {
                            let _ = tls.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
                            let _ = tls.flush().await;
                        }
                        // DATA
                        0 => {
                            let entry = bodies.entry(stream_id).or_default();
                            entry.extend_from_slice(&payload);
                            if flags & 0x01 != 0 {
                                let raw = bodies.remove(&stream_id).unwrap_or_default();
                                let mut msg = Message::from_vec(&raw).unwrap();
                                assert_eq!(msg.id(), 0, "RFC 8484 §4.1: DoH2 wire ID must be 0");
                                let qname = msg.queries()[0].name().clone();
                                msg.set_message_type(MessageType::Response).add_answer(
                                    Record::from_rdata(
                                        qname,
                                        60,
                                        RData::A(A("192.0.2.82".parse().unwrap())),
                                    ),
                                );
                                let resp_bytes = msg.to_vec().unwrap();
                                // HPACK: :status 200 (0x88) + literal content-type: application/dns-message
                                let mut hpack = vec![0x88, 0x0f, 0x10, 23];
                                hpack.extend_from_slice(b"application/dns-message");
                                let mut out = Vec::new();
                                let hlen = hpack.len() as u32;
                                out.extend_from_slice(&[
                                    ((hlen >> 16) & 0xff) as u8,
                                    ((hlen >> 8) & 0xff) as u8,
                                    (hlen & 0xff) as u8,
                                    1,    // HEADERS
                                    0x04, // END_HEADERS
                                ]);
                                out.extend_from_slice(&stream_id.to_be_bytes());
                                out.extend_from_slice(&hpack);
                                let dlen = resp_bytes.len() as u32;
                                out.extend_from_slice(&[
                                    ((dlen >> 16) & 0xff) as u8,
                                    ((dlen >> 8) & 0xff) as u8,
                                    (dlen & 0xff) as u8,
                                    0,    // DATA
                                    0x01, // END_STREAM
                                ]);
                                out.extend_from_slice(&stream_id.to_be_bytes());
                                out.extend_from_slice(&resp_bytes);
                                let _ = tls.write_all(&out).await;
                                let _ = tls.flush().await;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let h2_url = format!("https://doh2.test:{}/dns-query", h2_addr.port());
    let h2_uri: http::Uri = h2_url.parse().unwrap();
    let resolver = Resolver::new(
        Dns {
            enhanced_mode: "redir-host".into(),
            ipv6: false,
            ..Dns::default()
        },
        Arc::new(clyntis_platform::DefaultHooks),
    );
    for (id, qname) in [
        (0x1111u16, "first.h2.test."),
        (0x2222u16, "second.h2.test."),
    ] {
        let mut req = Message::new();
        req.set_id(id)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii(qname).unwrap(),
                RecordType::A,
            ));
        let resp = resolver
            .query_doh_at_with_ca(
                &h2_url,
                &h2_uri,
                "doh2.test",
                h2_addr,
                &req,
                Some(&h2_ca_pem),
            )
            .await
            .unwrap();
        assert_eq!(resp.id(), id);
        assert_eq!(
            resp.answers()[0].data(),
            &RData::A(A("192.0.2.82".parse().unwrap()))
        );
    }
    assert_eq!(
        h2_accepts.load(Ordering::SeqCst),
        1,
        "2 sequential DoH2 queries must reuse a single pooled TLS+H2 connection"
    );
    assert_eq!(resolver.doh_pool.len_for(&h2_url), 1);
    resolver.clear_idle_pools();
    assert_eq!(resolver.doh_pool.len_for(&h2_url), 0);
    h2_server.abort();

    // (b) HTTP/1.1-only DoH server: 2 sequential queries negotiate http/1.1 in ONE TLS
    //     handshake (1 accept) and reuse the pooled connection without re-probing h2.
    let (h1_acceptor, h1_ca_pem) = make_self_signed_doh_acceptor("doh1.test", b"http/1.1");
    let h1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_addr = h1_listener.local_addr().unwrap();
    let h1_accepts = Arc::new(AtomicUsize::new(0));
    let h1_accepts_srv = Arc::clone(&h1_accepts);
    let h1_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = h1_listener.accept().await {
            h1_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let acc = h1_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acc, tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        use http_body_util::BodyExt;
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let mut msg = Message::from_vec(&body).unwrap();
                        assert_eq!(msg.id(), 0, "RFC 8484 §4.1: DoH1 wire ID must be 0");
                        let qname = msg.queries()[0].name().clone();
                        msg.set_message_type(MessageType::Response)
                            .add_answer(Record::from_rdata(
                                qname,
                                60,
                                RData::A(A("192.0.2.81".parse().unwrap())),
                            ));
                        let resp = hyper::Response::builder()
                            .status(200)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(http_body_util::Full::new(bytes::Bytes::from(
                                msg.to_vec().unwrap(),
                            )))
                            .unwrap();
                        Ok::<_, hyper::Error>(resp)
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let h1_url = format!("https://doh1.test:{}/dns-query", h1_addr.port());
    let h1_uri: http::Uri = h1_url.parse().unwrap();
    for (id, qname) in [
        (0x3333u16, "first.h1.test."),
        (0x4444u16, "second.h1.test."),
    ] {
        let mut req = Message::new();
        req.set_id(id)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii(qname).unwrap(),
                RecordType::A,
            ));
        let resp = resolver
            .query_doh_at_with_ca(
                &h1_url,
                &h1_uri,
                "doh1.test",
                h1_addr,
                &req,
                Some(&h1_ca_pem),
            )
            .await
            .unwrap();
        assert_eq!(resp.id(), id);
        assert_eq!(
            resp.answers()[0].data(),
            &RData::A(A("192.0.2.81".parse().unwrap()))
        );
    }
    assert_eq!(
        h1_accepts.load(Ordering::SeqCst),
        1,
        "2 sequential DoH1 queries must negotiate http/1.1 in 1 TLS handshake and reuse without re-probing h2"
    );
    assert_eq!(resolver.doh_pool.len_for(&h1_url), 1);
    h1_server.abort();
}

#[tokio::test]
async fn clear_cache_clears_inflight_and_blocks_stale_writeback() {
    use std::sync::atomic::AtomicUsize;

    tokio::time::timeout(Duration::from_secs(5), async {
        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let first_received = Arc::new(tokio::sync::Notify::new());
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn({
            let udp = udp.clone();
            let hits = hits.clone();
            let first_received = first_received.clone();
            async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                        break;
                    };
                    let mut reply = Message::from_vec(&buf[..n]).unwrap();
                    let hit = hits.fetch_add(1, Ordering::SeqCst);
                    let qname = reply.queries()[0].name().clone();
                    reply
                        .set_message_type(MessageType::Response)
                        .set_recursion_available(true);
                    if hit == 0 {
                        first_received.notify_one();
                        let udp = udp.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            reply.add_answer(Record::from_rdata(
                                qname,
                                60,
                                RData::A(A("192.0.2.1".parse().unwrap())),
                            ));
                            let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
                        });
                    } else {
                        reply.add_answer(Record::from_rdata(
                            qname,
                            60,
                            RData::A(A("192.0.2.2".parse().unwrap())),
                        ));
                        let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
                    }
                }
            }
        }));

        let dns = Dns {
            nameserver: vec![format!("udp://{addr}")],
            ..Dns::default()
        };
        let resolver = Arc::new(Resolver::new(dns, Arc::new(clyntis_platform::DefaultHooks)));

        let req1 = request("inflight-reset.test.", 0x1001);
        let r1 = resolver.clone();
        let slow_task = tokio::spawn(async move { r1.cached_exchange(&req1).await });

        first_received.notified().await;
        resolver.clear_cache();
        assert!(resolver.inflight.lock().unwrap().is_empty());

        // Second query starts while first is still in flight; it must NOT join
        // the cleared old-epoch inflight slot and must resolve immediately.
        let req2 = request("inflight-reset.test.", 0x1002);
        let fresh =
            tokio::time::timeout(Duration::from_millis(100), resolver.cached_exchange(&req2))
                .await
                .expect("second query must not block behind pre-clear_cache inflight leader")
                .unwrap();
        assert_eq!(
            fresh.answers()[0].data(),
            &RData::A(A("192.0.2.2".parse().unwrap()))
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Wait for the stale pre-clear_cache query to finish; it must NOT overwrite
        // the fresh cache entry with 192.0.2.1.
        let stale = slow_task.await.unwrap().unwrap();
        assert_eq!(
            stale.answers()[0].data(),
            &RData::A(A("192.0.2.1".parse().unwrap()))
        );

        let req3 = request("inflight-reset.test.", 0x1003);
        let cached = resolver.cached_exchange(&req3).await.unwrap();
        assert_eq!(
            cached.answers()[0].data(),
            &RData::A(A("192.0.2.2".parse().unwrap()))
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}
