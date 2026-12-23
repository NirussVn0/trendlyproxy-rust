
// Same test in stock and patched release builds; uses the stock peer harness.
#[tokio::test]
async fn trendproxy_inner_ip_ab() {
    fn sample() -> (u64, u64) {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let fields: Vec<_> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
        (fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap(), fields[21].parse().unwrap())
    }
    let pa = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let pb = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let a=pa.local_addr().unwrap(); let b=pb.local_addr().unwrap(); drop((pa,pb));
    let h = start_harness_with(|_,_| {
        (Box::new(UdpTransport::new(a,b).unwrap()),Box::new(UdpTransport::new(b,a).unwrap()),a,b)
    }, HarnessOpts{with_info: true, ..Default::default()}).await;
    h.wait_up().await;
    let info=h.info_addr.unwrap();
    let idle0=sample(); let it=StdInstant::now();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let ie=it.elapsed().as_micros(); let idle1=sample();
    let (mut s,rep)=socks5_connect(h.socks_addr, PEER_IP, ECHO_PORT).await; assert_eq!(rep,0);
    let payload=[0x51u8;1024]; let mut received=[0u8;1024];
    let mut times=Vec::new(); let load0=sample(); let t=StdInstant::now();
    timeout(Duration::from_secs(40),async {
        for n in 0..256 {
            let t=StdInstant::now(); s.write_all(&payload).await.unwrap(); s.read_exact(&mut received).await.unwrap(); assert_eq!(received,payload);
            times.push(t.elapsed().as_micros());
            if n % 32 == 0 { assert!(status_is_up(&http_get_info(info).await)); }
        }
    }).await.expect("bounded probe");
    let elapsed=t.elapsed().as_micros(); let load1=sample(); times.sort_unstable();
    println!("AB {} {} {} {} {} {} {}",ie,idle1.0-idle0.0,elapsed,load1.0-load0.0,load1.1,times[127],times[243]);
    drop(s); h.shutdown();
}
