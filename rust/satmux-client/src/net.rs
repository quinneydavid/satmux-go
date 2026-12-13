//! Sockets: dialling over one uplink, socket tuning, the original destination of redirected TCP.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;

use socket2::SockRef;
use tokio::net::{TcpSocket, TcpStream};

/// TCP_NODELAY, keepalive (30 s, then every 10 s, 6 probes), MSS 1280 (fits satellite and VPN
/// paths without fragmenting), BBR when the kernel has it. Buffers stay autotuned: a fixed size
/// caps one transfer's window on a 600 ms path.
pub fn tune(sock: &SockRef<'_>) {
    let _ = sock.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10))
        .with_retries(6);
    let _ = sock.set_tcp_keepalive(&ka);
    let _ = sock.set_mss(1280);
    #[cfg(target_os = "linux")]
    unsafe {
        let bbr = b"bbr";
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            bbr.as_ptr().cast(),
            bbr.len() as libc::socklen_t,
        );
    }
}

/// Connects to `host:port`, over interface `iface` when given (SO_BINDTODEVICE; IPv4 then, like
/// the Python client).
pub async fn dial(host: &str, port: u16, iface: Option<&str>) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{host}: no address"));
    for addr in addrs {
        if iface.is_some() && !addr.is_ipv4() {
            continue;
        }
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        {
            let r = SockRef::from(&sock);
            tune(&r);
            #[cfg(target_os = "linux")]
            if let Some(dev) = iface {
                r.bind_device(Some(dev.as_bytes()))?;
            }
        }
        match sock.connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// SO_ORIGINAL_DST: where a connection redirected by nftables (REDIRECT) was going.
#[cfg(target_os = "linux")]
pub fn original_dst(stream: &TcpStream) -> io::Result<SocketAddrV4> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            80, // SO_ORIGINAL_DST
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
        u16::from_be(addr.sin_port),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn original_dst(_: &TcpStream) -> io::Result<SocketAddrV4> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent mode needs Linux",
    ))
}

/// `/sys/class/net/<iface>/operstate`: "up" and "unknown" count as usable.
pub fn iface_up(iface: &str) -> Result<(), String> {
    match std::fs::read_to_string(format!("/sys/class/net/{iface}/operstate")) {
        Ok(s) if matches!(s.trim(), "up" | "unknown") => Ok(()),
        Ok(s) => Err(s.trim().to_string()),
        Err(_) => Err("missing".into()),
    }
}
