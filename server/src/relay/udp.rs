// SPDX-License-Identifier: AGPL-3.0-only
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

pub fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(address)?;
    set_dont_fragment(&socket)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

#[cfg(target_os = "linux")]
fn set_dont_fragment(socket: &std::net::UdpSocket) -> io::Result<()> {
    use std::{ffi::c_void, os::fd::AsRawFd};

    const IPPROTO_IP: i32 = 0;
    const IP_MTU_DISCOVER: i32 = 10;
    const IP_PMTUDISC_DO: i32 = 2;

    unsafe extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            option: i32,
            value: *const c_void,
            length: u32,
        ) -> i32;
        fn getsockopt(
            fd: i32,
            level: i32,
            option: i32,
            value: *mut c_void,
            length: *mut u32,
        ) -> i32;
    }

    let fd = socket.as_raw_fd();
    let requested = IP_PMTUDISC_DO;
    // Linux IPv4 UDP 必须启用 PMTU discovery 的严格模式，内核遇到超 MTU 报文时返回错误而不分片。
    let set_result = unsafe {
        setsockopt(
            fd,
            IPPROTO_IP,
            IP_MTU_DISCOVER,
            (&requested as *const i32).cast(),
            std::mem::size_of_val(&requested) as u32,
        )
    };
    if set_result != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut actual = 0i32;
    let mut length = std::mem::size_of_val(&actual) as u32;
    // 读回内核值，只有实际保留 DF 行为的 socket 才能用于 TURN。
    let get_result = unsafe {
        getsockopt(
            fd,
            IPPROTO_IP,
            IP_MTU_DISCOVER,
            (&mut actual as *mut i32).cast(),
            &mut length,
        )
    };
    if get_result != 0 {
        return Err(io::Error::last_os_error());
    }
    if actual != requested || length as usize != std::mem::size_of_val(&actual) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TURN UDP socket 未能启用 IPv4 DF",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn set_dont_fragment(socket: &std::net::UdpSocket) -> io::Result<()> {
    use std::{ffi::c_void, os::windows::io::AsRawSocket};

    const IPPROTO_IP: i32 = 0;
    const IP_DONTFRAGMENT: i32 = 14;
    const SOCKET_ERROR: i32 = -1;

    #[link(name = "Ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            socket: usize,
            level: i32,
            option: i32,
            value: *const i8,
            length: i32,
        ) -> i32;
        fn getsockopt(
            socket: usize,
            level: i32,
            option: i32,
            value: *mut i8,
            length: *mut i32,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }

    let handle = socket.as_raw_socket() as usize;
    let requested: i32 = 1;
    // Winsock 的 IP_DONTFRAGMENT 为该 IPv4 UDP socket 禁止 IP 层分片。
    let set_result = unsafe {
        setsockopt(
            handle,
            IPPROTO_IP,
            IP_DONTFRAGMENT,
            (&requested as *const i32).cast(),
            std::mem::size_of_val(&requested) as i32,
        )
    };
    if set_result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }

    let mut actual = 0i32;
    let mut length = std::mem::size_of_val(&actual) as i32;
    // 读回 Winsock 选项，避免把设置失败或不支持的能力报告给 API 客户端。
    let get_result = unsafe {
        getsockopt(
            handle,
            IPPROTO_IP,
            IP_DONTFRAGMENT,
            (&mut actual as *mut i32).cast(),
            &mut length,
        )
    };
    if get_result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if actual != requested || length as usize != std::mem::size_of_val(&actual) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TURN UDP socket 未能启用 IPv4 DF",
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn set_dont_fragment(_: &std::net::UdpSocket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "当前平台尚未实现 TURN UDP 的 DF 检查",
    ))
}
