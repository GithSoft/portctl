use portctl::allocator::PortAllocator;
use portctl::constants::get_sensitive_ports;
use portctl::registry::PortRegistry;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use tempfile::tempdir;

fn make_isolated_registry() -> (tempfile::TempDir, PortRegistry) {
    let tmp = tempdir().expect("create tempdir");
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");
    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    (tmp, registry)
}

fn is_unsupported_ipv6_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }

    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) {
        return true;
    }

    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10043 | 10046 | 10047)) {
        return true;
    }

    false
}

fn bind_ephemeral_non_sensitive(addr: SocketAddr) -> Result<(TcpListener, u16), std::io::Error> {
    let sensitive = get_sensitive_ports();
    let mut held = Vec::new();
    for _ in 0..32 {
        let listener = TcpListener::bind(addr)?;
        let port = listener.local_addr()?.port();
        if !sensitive.contains(&port) {
            return Ok((listener, port));
        }
        held.push(listener);
    }
    panic!("failed to bind non-sensitive ephemeral port for {}", addr);
}

fn assert_actively_held_port_is_skipped(
    addr: SocketAddr,
    allow_unsupported_ipv6: bool,
    label: &str,
) {
    let (_tmp, registry) = make_isolated_registry();
    let allocator = PortAllocator::new(&registry);

    let (listener, port) = match bind_ephemeral_non_sensitive(addr) {
        Ok(pair) => pair,
        Err(err) if allow_unsupported_ipv6 && is_unsupported_ipv6_error(&err) => return,
        Err(err) => panic!("bind {} ephemeral listener failed: {}", label, err),
    };

    let err = match allocator.find_next_available(port, port) {
        Ok(allocated) => panic!(
            "occupied {} port {} must not be allocated (got {})",
            label, port, allocated
        ),
        Err(err) => err,
    };
    assert!(
        err.contains("No available port"),
        "unexpected error for {} port {}: {}",
        label,
        port,
        err
    );

    drop(listener);
}

#[test]
fn skips_occupied_ipv4_loopback_listener() {
    assert_actively_held_port_is_skipped(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        "IPv4 loopback",
    );
}

#[test]
fn skips_occupied_ipv6_loopback_listener() {
    assert_actively_held_port_is_skipped(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        true,
        "IPv6 loopback",
    );
}

#[test]
fn skips_occupied_ipv4_wildcard_listener() {
    assert_actively_held_port_is_skipped(
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        false,
        "IPv4 wildcard",
    );
}

#[test]
fn skips_occupied_ipv6_wildcard_listener() {
    assert_actively_held_port_is_skipped(
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        true,
        "IPv6 wildcard",
    );
}

#[test]
fn allocates_available_port_in_bounded_free_range() {
    let (_tmp, registry) = make_isolated_registry();
    let allocator = PortAllocator::new(&registry);

    let start = 29_100;
    let end = 29_200;
    let allocated = allocator
        .find_next_available(start, end)
        .expect("should find an available port in bounded free range");

    assert!(
        (start..=end).contains(&allocated),
        "allocated port {} must be within {}..={}",
        allocated,
        start,
        end
    );
}
