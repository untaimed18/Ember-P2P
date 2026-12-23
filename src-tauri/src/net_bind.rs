//! Keeping every connection Ember makes on one network interface, so traffic
//! meant for a VPN cannot leave by the ordinary connection (eMule's
//! `BindAddr`).
//!
//! Each socket Ember opens is made here. `clippy.toml` refuses the raw
//! constructors everywhere else, so a path around the binding fails the build
//! instead of quietly using another interface. With no interface chosen,
//! everything binds as it always has, to any address. With one chosen and not
//! there, nothing opens at all: it fails closed.
//!
//! Bound to an address, which is enough on Windows: it sends from an address
//! only through that address's interface. Linux picks the interface by where a
//! packet is going, whatever address it is from, so a VPN that is up without
//! holding the route (a split tunnel, a reconnect that has not put its routes
//! back) let everything out by the ordinary connection. There every socket is
//! also held to the device, with `SO_BINDTODEVICE`. That needs no privilege
//! from Linux 5.7 on, for a socket not held to one yet, in a container too;
//! where it is refused the interface counts as not there, since nothing could
//! be kept on it. A held socket stays with the device it was given, so one that
//! was taken down and made again takes a restart, the same address or not.
//! macOS, which Ember is not released for, binds to the address alone.
//!
//! Host names are the exception. They are looked up only while connections may
//! go out, but by the system's resolver, which sends its queries where the
//! system's own settings say: over the VPN when that sets the DNS servers, as
//! most do, and otherwise as for any other program. Asking a server from a
//! socket made here instead would mean knowing which one the interface uses,
//! which Linux has no one place to read, and doing without the hosts file and
//! local names. `docs/headless.md` and the guide say so.
#![allow(clippy::disallowed_methods)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use parking_lot::RwLock;

/// Where connections may go out from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// No interface chosen: any, as before.
    Any,
    /// The chosen interface, at this address.
    Bound(Ipv4Addr),
    /// The chosen interface is not connected, or is no longer at the address
    /// the network started on: nothing may be opened.
    Unavailable,
}

struct Chosen {
    id: String,
    name: String,
}

/// The chosen interface at one look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    ip: Ipv4Addr,
    /// The device's index on Linux, where a device made again under the same
    /// name gets another and sockets held to the old one are cut off. Always
    /// 0 elsewhere.
    device: u32,
}

struct State {
    binding: Binding,
    chosen: Option<Chosen>,
    /// What the network's sockets were bound to, once they are. Those sockets
    /// keep it, so anything different later takes a restart.
    started_on: Option<Seen>,
    /// The chosen interface at the last look, if it was usable.
    seen: Option<Seen>,
}

static STATE: RwLock<State> =
    RwLock::new(State { binding: Binding::Any, chosen: None, started_on: None, seen: None });

/// The binding a look at the interface comes to: `seen` is how it is now,
/// `started_on` how it was when the network's sockets were bound to it.
fn decide(chosen: bool, seen: Option<Seen>, started_on: Option<Seen>) -> Binding {
    match (chosen, seen, started_on) {
        (false, _, _) => Binding::Any,
        (true, Some(now), None) => Binding::Bound(now.ip),
        (true, Some(now), Some(started)) if now == started => Binding::Bound(now.ip),
        _ => Binding::Unavailable,
    }
}

/// Take the interface the settings name, at startup. An empty `id` is any.
pub fn configure(id: &str, name: &str) {
    {
        let mut state = STATE.write();
        state.chosen = (!id.trim().is_empty()).then(|| Chosen { id: id.to_string(), name: name.to_string() });
        state.started_on = None;
        state.seen = None;
        state.binding = if state.chosen.is_some() { Binding::Unavailable } else { Binding::Any };
    }
    refresh();
}

/// Look at the chosen interface again, and return the binding that leaves.
pub fn refresh() -> Binding {
    let id = match &STATE.read().chosen {
        None => return Binding::Any,
        Some(chosen) => chosen.id.clone(),
    };
    let seen = usable_address(&list_raw(), &id)
        .filter(|_| device::can_hold(&id))
        .map(|ip| Seen { ip, device: device::index(&id) });
    let mut state = STATE.write();
    if state.chosen.as_ref().is_none_or(|chosen| chosen.id != id) {
        return state.binding;
    }
    state.seen = seen;
    state.binding = decide(true, seen, state.started_on);
    state.binding
}

/// The binding now.
pub fn binding() -> Binding {
    STATE.read().binding
}

/// An interface is chosen, connected or not.
pub fn is_configured() -> bool {
    STATE.read().chosen.is_some()
}

/// The network is about to bind its sockets: from here, only the address it
/// binds them to counts as the interface being there.
pub fn hold_address() {
    let mut state = STATE.write();
    if let Binding::Bound(_) = state.binding {
        state.started_on = state.seen;
    }
}

/// What the main window says about the binding.
#[derive(Clone, Debug, serde::Serialize)]
pub struct BindingStatus {
    /// `any`; `bound`; `waiting`, not there yet, and the network goes online
    /// once it is; `lost`, gone since the network started; or `changed`, back
    /// at another address or as a new device, which takes a restart.
    pub state: &'static str,
    /// The interface as it was named when chosen.
    pub name: String,
    pub address: Option<String>,
}

pub fn status() -> BindingStatus {
    let state = STATE.read();
    let Some(chosen) = &state.chosen else {
        return BindingStatus { state: "any", name: String::new(), address: None };
    };
    let (label, address) = match (state.binding, state.started_on, state.seen) {
        (Binding::Bound(ip), _, _) => ("bound", Some(ip)),
        (_, None, _) => ("waiting", None),
        (_, Some(_), None) => ("lost", None),
        (_, Some(_), Some(other)) => ("changed", Some(other.ip)),
    };
    BindingStatus {
        state: label,
        name: if chosen.name.is_empty() { chosen.id.clone() } else { chosen.name.clone() },
        address: address.map(|ip| ip.to_string()),
    }
}

fn interface_away_for(configured: bool, error: &io::Error) -> bool {
    configured && error.kind() == io::ErrorKind::AddrNotAvailable
}

/// A bind that failed because the chosen interface is away, not because of
/// its port: one that went between the network's wait for it and the bind.
/// Worth trying again once the watch in `lib.rs` sees it back.
pub fn interface_away(error: &io::Error) -> bool {
    interface_away_for(is_configured(), error)
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "the network interface Ember is set to use is not connected",
    )
}

fn local_ip_for(binding: Binding) -> io::Result<Option<Ipv4Addr>> {
    match binding {
        Binding::Any => Ok(None),
        Binding::Bound(ip) => Ok(Some(ip)),
        Binding::Unavailable => Err(unavailable()),
    }
}

fn local_addr_for(binding: Binding, port: u16) -> io::Result<SocketAddr> {
    Ok(SocketAddr::from((local_ip_for(binding)?.unwrap_or(Ipv4Addr::UNSPECIFIED), port)))
}

/// How a socket gets out: the binding, and the device to hold it to where the
/// address alone does not decide that. Read together, so the two are of the
/// same look.
#[derive(Clone, Debug)]
struct Egress {
    binding: Binding,
    device: Option<String>,
}

fn egress() -> Egress {
    let state = STATE.read();
    Egress {
        binding: state.binding,
        device: state.chosen.as_ref().and_then(|chosen| device::name(&chosen.id)),
    }
}

impl Egress {
    fn local_addr(&self, port: u16) -> io::Result<SocketAddr> {
        local_addr_for(self.binding, port)
    }

    /// Hold `socket`, not bound or connected yet, to the device.
    fn hold(&self, socket: &impl device::Holdable) -> io::Result<()> {
        match &self.device {
            Some(name) => device::hold(socket, name),
            None => Ok(()),
        }
    }
}

/// What stopped a connection before it was tried: see [`never_sent`].
#[derive(Debug)]
struct Unsent(io::Error);

impl std::fmt::Display for Unsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for Unsent {}

/// `error`, marked for [`never_sent`].
pub(crate) fn unsent(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), Unsent(error))
}

/// Whether [`tcp_connect`] failed before it sent anything, for want of the
/// chosen interface or of a socket held to it, which says nothing about the
/// address. The kind alone does not tell: the system also answers a connect it
/// did try with `AddrNotAvailable`.
pub fn never_sent(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Unsent>())
}

async fn tcp_connect_for(egress: &Egress, addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let Some(ip) = local_ip_for(egress.binding).map_err(unsent)? else {
        return tokio::net::TcpStream::connect(addr).await;
    };
    let bound = || -> io::Result<tokio::net::TcpSocket> {
        if !addr.is_ipv4() {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "the chosen interface has no IPv6 address"));
        }
        let socket = tokio::net::TcpSocket::new_v4()?;
        egress.hold(&socket)?;
        socket.bind(SocketAddr::from((ip, 0)))?;
        Ok(socket)
    };
    let socket = bound().map_err(unsent)?;
    socket.connect(addr).await
}

/// A TCP connection to `addr`, from the chosen interface.
pub async fn tcp_connect(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    tcp_connect_for(&egress(), addr).await
}

/// [`tcp_connect`] out from a fixed local `port`, which other sockets may
/// share (the NAT-mapping hold on the listen port).
pub async fn tcp_connect_from(port: u16, addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    tcp_socket(port, true)?.connect(addr).await
}

/// A TCP socket bound to `port` on the chosen interface, to listen on.
pub fn tcp_socket(port: u16, reuse_address: bool) -> io::Result<tokio::net::TcpSocket> {
    let egress = egress();
    let addr = egress.local_addr(port)?;
    let socket = tokio::net::TcpSocket::new_v4()?;
    if reuse_address {
        socket.set_reuseaddr(true)?;
    }
    egress.hold(&socket)?;
    socket.bind(addr)?;
    Ok(socket)
}

fn std_udp_for(egress: &Egress, port: u16) -> io::Result<std::net::UdpSocket> {
    let addr = egress.local_addr(port)?;
    if egress.device.is_none() {
        return std::net::UdpSocket::bind(addr);
    }
    // Made in steps, to hold it to the device before it is bound.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    egress.hold(&socket)?;
    socket.bind(&socket2::SockAddr::from(addr))?;
    Ok(socket.into())
}

/// A UDP socket on `port`, `0` for any, on the chosen interface.
pub fn std_udp(port: u16) -> io::Result<std::net::UdpSocket> {
    std_udp_for(&egress(), port)
}

/// [`std_udp`] for the async runtime.
pub async fn udp(port: u16) -> io::Result<tokio::net::UdpSocket> {
    let socket = std_udp(port)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// Bind a socket made with options of its own to `port` on the chosen
/// interface.
pub fn bind_socket(socket: &socket2::Socket, port: u16) -> io::Result<()> {
    let egress = egress();
    let addr = egress.local_addr(port)?;
    egress.hold(socket)?;
    socket.bind(&socket2::SockAddr::from(addr))
}

async fn lookup_host_for<T: tokio::net::ToSocketAddrs>(
    binding: Binding,
    host: T,
) -> io::Result<impl Iterator<Item = SocketAddr>> {
    local_ip_for(binding)?;
    tokio::net::lookup_host(host).await
}

/// Look `host` up, by the system's resolver. Refused while the chosen
/// interface is not there. While it is, the query goes where the system sends
/// its own, which need not be that interface; see the top of this file.
pub async fn lookup_host<T: tokio::net::ToSocketAddrs>(host: T) -> io::Result<impl Iterator<Item = SocketAddr>> {
    lookup_host_for(binding(), host).await
}

/// An HTTP client builder whose connections leave from the chosen interface.
pub fn http_client() -> io::Result<reqwest::ClientBuilder> {
    Ok(http_route()?.apply(reqwest::Client::builder()))
}

/// The way out for an HTTP client whose builder is made elsewhere (the updater
/// plugin's), where asking for it could not fail.
#[derive(Clone, Debug)]
pub struct HttpRoute {
    local_ip: Option<Ipv4Addr>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    device: Option<String>,
}

/// The route for a client made now. Refused while the interface is not there.
pub fn http_route() -> io::Result<HttpRoute> {
    let egress = egress();
    Ok(HttpRoute { local_ip: local_ip_for(egress.binding)?, device: egress.device })
}

impl HttpRoute {
    /// Connections of the client `builder` makes leave from the chosen
    /// interface. With an IPv4 address of its own and no IPv6 one, it connects
    /// over IPv4 only.
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        let builder = match self.local_ip {
            None => builder,
            Some(ip) => builder.local_address(IpAddr::V4(ip)),
        };
        #[cfg(target_os = "linux")]
        let builder = match &self.device {
            None => builder,
            Some(device) => builder.interface(device),
        };
        builder
    }
}

/// Holding a socket to a network device, where its address alone does not
/// decide which one it uses.
#[cfg(target_os = "linux")]
mod device {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub trait Holdable: AsRawFd {}
    impl<T: AsRawFd> Holdable for T {}

    /// Longest name the kernel takes; it cuts a longer one short, which could
    /// name another device.
    const MAX_NAME: usize = libc::IFNAMSIZ - 1;

    /// The device behind an interface's id. An extra address can be listed
    /// under a label of its own (`eth0:1`), and is on the device before the
    /// colon.
    pub fn name(id: &str) -> Option<String> {
        id.split(':').next().map(str::to_string)
    }

    /// 0 when there is none of that name.
    pub fn index(id: &str) -> u32 {
        let Some(name) = name(id).and_then(|name| std::ffi::CString::new(name).ok()) else {
            return 0;
        };
        // SAFETY: `name` is NUL-terminated and outlives the call.
        unsafe { libc::if_nametoindex(name.as_ptr()) }
    }

    pub fn hold(socket: &impl Holdable, name: &str) -> io::Result<()> {
        // An empty name would let the socket go instead.
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("\"{name}\" is not a network device")));
        }
        // SAFETY: the descriptor is open for as long as `socket` is borrowed,
        // and the option is the `name.len()` bytes at `name`.
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast::<libc::c_void>(),
                name.len() as libc::socklen_t,
            )
        };
        if status == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENODEV) {
            return Err(super::unavailable());
        }
        Err(io::Error::new(error.kind(), format!("could not keep a connection on {name}: {error}")))
    }

    /// Whether a socket can be held to the device now. Logged once when the
    /// system refuses, as Linux before 5.7 does without `CAP_NET_RAW`: Ember
    /// then waits as it does for an interface that is not connected.
    pub fn can_hold(id: &str) -> bool {
        static LOGGED: AtomicBool = AtomicBool::new(false);
        let Some(name) = name(id) else {
            return false;
        };
        // With no socket to try it on (too many files open) there is no telling,
        // and every socket made later is held or refused by itself.
        let Ok(socket) =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        else {
            return true;
        };
        match hold(&socket, &name) {
            Ok(()) => true,
            Err(error) => {
                if error.kind() != io::ErrorKind::AddrNotAvailable && !LOGGED.swap(true, Ordering::Relaxed) {
                    tracing::error!(
                        "Staying offline: {error}. Keeping traffic on one interface needs Linux 5.7 or newer, or CAP_NET_RAW"
                    );
                }
                false
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod device {
    pub trait Holdable {}
    impl<T> Holdable for T {}

    pub fn name(_id: &str) -> Option<String> {
        None
    }

    pub fn index(_id: &str) -> u32 {
        0
    }

    pub fn hold(_socket: &impl Holdable, _name: &str) -> std::io::Result<()> {
        Ok(())
    }

    pub fn can_hold(_id: &str) -> bool {
        true
    }
}

/// One of this computer's network interfaces, for the picker in Settings.
#[derive(Clone, Debug, serde::Serialize)]
pub struct NetworkInterface {
    /// What Settings keeps: the adapter's GUID on Windows, which a rename does
    /// not change, and its name on Linux.
    pub id: String,
    pub name: String,
    pub description: String,
    pub addresses: Vec<String>,
    /// Up, with an address connections can leave from.
    pub connected: bool,
    pub vpn: bool,
}

/// An interface as the system reports it.
#[derive(Clone, Debug, Default)]
struct RawInterface {
    id: String,
    name: String,
    description: String,
    if_type: u32,
    up: bool,
    loopback: bool,
    ipv4: Vec<Ipv4Addr>,
}

/// An address connections can leave from: not the link-local one Windows gives
/// a disconnected VPN adapter, nor an unspecified one.
fn is_usable(ip: &Ipv4Addr) -> bool {
    !ip.is_link_local() && !ip.is_unspecified() && !ip.is_loopback()
}

fn usable_address(interfaces: &[RawInterface], id: &str) -> Option<Ipv4Addr> {
    let iface = interfaces.iter().find(|iface| iface.id == id && iface.up)?;
    iface.ipv4.iter().copied().find(is_usable)
}

/// Names a Linux VPN client gives its device.
const LINUX_VPN_PREFIXES: [&str; 10] =
    ["tun", "tap", "wg", "ppp", "ipsec", "vti", "nordlynx", "proton", "mullvad", "tailscale"];

fn looks_like_vpn(iface: &RawInterface) -> bool {
    if cfg!(windows) {
        crate::vpn::is_vpn_interface(iface.if_type, &iface.description)
    } else {
        let name = iface.name.to_lowercase();
        LINUX_VPN_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
    }
}

/// This computer's interfaces, loopback left out, the connected first.
pub fn list() -> Vec<NetworkInterface> {
    let mut out: Vec<NetworkInterface> = list_raw()
        .into_iter()
        .filter(|iface| !iface.loopback)
        .map(|iface| NetworkInterface {
            connected: iface.up && iface.ipv4.iter().any(is_usable),
            vpn: looks_like_vpn(&iface),
            addresses: iface.ipv4.iter().map(|ip| ip.to_string()).collect(),
            id: iface.id,
            name: iface.name,
            description: iface.description,
        })
        .collect();
    out.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));
    out
}

fn list_raw() -> Vec<RawInterface> {
    imp::list()
}

/// Whether the interface Ember is kept on is a VPN's, or cannot be found to
/// tell. A router can forward ports for an ordinary adapter it serves, but not
/// for traffic that leaves by a VPN, so UPnP runs only for the former.
pub fn chosen_is_vpn() -> bool {
    let Some(id) = STATE.read().chosen.as_ref().map(|chosen| chosen.id.clone()) else {
        return false;
    };
    list_raw().iter().find(|iface| iface.id == id).is_none_or(looks_like_vpn)
}

/// The addresses a search for this network's router should go out from: one
/// for each interface that is up with an address connections can leave from,
/// the one `default_route` leaves by first and VPNs last.
///
/// A search from no address in particular leaves by whichever interface the
/// system picks for multicast, which on a computer with a virtual adapter
/// (Hyper-V, Docker, VirtualBox) is often not the one the router is on, so the
/// router never heard it.
pub(crate) fn router_search_addresses(default_route: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    order_router_search_addresses(&list_raw(), default_route)
}

fn order_router_search_addresses(interfaces: &[RawInterface], default_route: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut found: Vec<(bool, Ipv4Addr)> = interfaces
        .iter()
        .filter(|iface| iface.up && !iface.loopback)
        .flat_map(|iface| {
            let vpn = looks_like_vpn(iface);
            iface.ipv4.iter().copied().filter(is_usable).map(move |ip| (vpn, ip))
        })
        .collect();
    // Stable: the system's own order otherwise.
    found.sort_by_key(|&(vpn, ip)| (Some(ip) != default_route, vpn));
    let mut out = Vec::new();
    if let Some(ip) = default_route.filter(is_usable) {
        out.push(ip);
    }
    for (_, ip) in found {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(windows)]
mod imp {
    use super::RawInterface;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    /// A NUL-terminated UTF-16 string the call returned.
    ///
    /// # Safety
    /// `text` is null or points at a NUL-terminated UTF-16 string.
    unsafe fn wide(text: *const u16) -> String {
        if text.is_null() {
            return String::new();
        }
        let mut len = 0;
        // SAFETY: the string is NUL-terminated, so every unit up to the NUL
        // is in bounds.
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: the `len` units before the NUL were just read.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
    }

    pub fn list() -> Vec<RawInterface> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        // u64s, for the alignment the structures it is filled with want.
        let mut buffer: Vec<u64> = Vec::new();
        let mut filled = false;
        for _ in 0..4 {
            buffer.resize((size as usize).div_ceil(8), 0);
            // SAFETY: `buffer` holds `size` writable bytes, aligned for
            // IP_ADAPTER_ADDRESSES_LH, and `size` is writable.
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    flags,
                    std::ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            match status {
                0 => {
                    filled = true;
                    break;
                }
                ERROR_BUFFER_OVERFLOW => continue,
                _ => return Vec::new(),
            }
        }
        if !filled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            // SAFETY: a node of the list the call wrote into `buffer`, which
            // outlives this loop.
            let a = unsafe { &*adapter };
            let id = if a.AdapterName.is_null() {
                String::new()
            } else {
                // SAFETY: AdapterName is a NUL-terminated ANSI string.
                unsafe { std::ffi::CStr::from_ptr(a.AdapterName.cast_const().cast::<std::ffi::c_char>()) }
                    .to_string_lossy()
                    .into_owned()
            };
            let mut ipv4 = Vec::new();
            let mut unicast = a.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: a node of the same list.
                let u = unsafe { &*unicast };
                let sockaddr = u.Address.lpSockaddr;
                // SAFETY: a non-null lpSockaddr points at a SOCKADDR, and one
                // whose family is AF_INET is a SOCKADDR_IN.
                if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                    let sin = unsafe { &*sockaddr.cast::<SOCKADDR_IN>() };
                    // SAFETY: every view of the IN_ADDR union is the same four
                    // bytes, in network order.
                    let raw = unsafe { sin.sin_addr.S_un.S_addr };
                    ipv4.push(Ipv4Addr::from(raw.to_ne_bytes()));
                }
                unicast = u.Next;
            }
            out.push(RawInterface {
                id,
                // SAFETY: both are NUL-terminated UTF-16 strings or null.
                name: unsafe { wide(a.FriendlyName) },
                description: unsafe { wide(a.Description) },
                if_type: a.IfType,
                up: a.OperStatus == IfOperStatusUp,
                loopback: a.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                ipv4,
            });
            adapter = a.Next.cast_const();
        }
        out
    }
}

#[cfg(unix)]
mod imp {
    use super::RawInterface;
    use std::net::Ipv4Addr;

    pub fn list() -> Vec<RawInterface> {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `head` is a valid place for the list's address.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Vec::new();
        }
        let mut out: Vec<RawInterface> = Vec::new();
        let mut node = head;
        while !node.is_null() {
            // SAFETY: a node of the list getifaddrs returned, freed below.
            let ifa = unsafe { &*node };
            node = ifa.ifa_next;
            if ifa.ifa_name.is_null() {
                continue;
            }
            // SAFETY: ifa_name is a NUL-terminated C string.
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
            let flags = ifa.ifa_flags;
            let up = flags & libc::IFF_UP as u32 != 0 && flags & libc::IFF_RUNNING as u32 != 0;
            let loopback = flags & libc::IFF_LOOPBACK as u32 != 0;
            let at = match out.iter().position(|iface| iface.id == name) {
                Some(at) => at,
                None => {
                    out.push(RawInterface { id: name.clone(), name, up, loopback, ..Default::default() });
                    out.len() - 1
                }
            };
            // SAFETY: a non-null ifa_addr points at a sockaddr, and one whose
            // family is AF_INET is a sockaddr_in.
            if !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
                let sin = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                out[at].ipv4.push(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
            }
        }
        // SAFETY: `head` came from getifaddrs and is freed once.
        unsafe { libc::freeifaddrs(head) };
        out
    }
}

#[cfg(not(any(windows, unix)))]
mod imp {
    pub fn list() -> Vec<super::RawInterface> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VPN: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);

    /// A way out by address alone.
    fn by_address(binding: Binding) -> Egress {
        Egress { binding, device: None }
    }

    /// Chosen and not there is no connection at all, never a fallback to any
    /// interface; and once the network has bound its sockets, only what they
    /// are bound to counts as there.
    #[test]
    fn a_chosen_interface_that_is_not_there_opens_nothing() {
        let at = |ip: Ipv4Addr, device: u32| Some(Seen { ip, device });
        assert_eq!(decide(false, None, None), Binding::Any);
        assert_eq!(decide(true, None, None), Binding::Unavailable);
        assert_eq!(decide(true, at(VPN, 4), None), Binding::Bound(VPN));
        assert_eq!(decide(true, at(VPN, 4), at(VPN, 4)), Binding::Bound(VPN));
        assert_eq!(decide(true, None, at(VPN, 4)), Binding::Unavailable);
        assert_eq!(decide(true, at(Ipv4Addr::new(10, 8, 0, 9), 4), at(VPN, 4)), Binding::Unavailable);
        assert_eq!(decide(true, at(VPN, 5), at(VPN, 4)), Binding::Unavailable, "the device was made again");
    }

    /// A socket held to a device that is not there is refused as the interface
    /// being away, and a name that would hold it to nothing is refused too.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_is_held_to_the_device_or_not_made() {
        for name in ["", "a-name-longer-than-any"] {
            let odd = Egress { binding: Binding::Bound(Ipv4Addr::LOCALHOST), device: Some(name.into()) };
            assert_eq!(std_udp_for(&odd, 0).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        assert_eq!(device::name("eth0:1").as_deref(), Some("eth0"));
        assert_eq!(device::index("ember-none0"), 0);
        assert_ne!(device::index("lo"), 0);
        // Nothing more to try on a kernel that does not allow it: before 5.7 it
        // refuses for want of privilege ahead of looking for the device.
        if !device::can_hold("lo") {
            return;
        }
        let gone = Egress { binding: Binding::Bound(Ipv4Addr::LOCALHOST), device: Some("ember-none0".into()) };
        let refused = std_udp_for(&gone, 0).unwrap_err();
        assert!(interface_away_for(true, &refused), "{refused:?}");
        let loopback = Egress { binding: Binding::Bound(Ipv4Addr::LOCALHOST), device: Some("lo".into()) };
        let socket = socket2::Socket::from(std_udp_for(&loopback, 0).unwrap());
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as libc::socklen_t;
        // SAFETY: `name` has `len` writable bytes, and the socket is open.
        let status = unsafe {
            libc::getsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&socket),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(status, 0);
        assert!(name.starts_with(b"lo\0"));
    }

    #[test]
    fn unavailable_refuses_every_socket() {
        assert!(local_addr_for(Binding::Unavailable, 4662).is_err());
        assert_eq!(local_addr_for(Binding::Any, 4662).unwrap(), "0.0.0.0:4662".parse().unwrap());
        assert_eq!(local_addr_for(Binding::Bound(VPN), 4662).unwrap(), "10.8.0.2:4662".parse().unwrap());
    }

    /// A connection made while bound leaves from the bound address; one made
    /// while the interface is gone is refused before anything is sent.
    #[tokio::test]
    async fn a_bound_connection_leaves_from_the_chosen_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bound = by_address(Binding::Bound(Ipv4Addr::LOCALHOST));
        let stream = tcp_connect_for(&bound, addr).await.unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let refused = tcp_connect_for(&by_address(Binding::Unavailable), addr).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AddrNotAvailable);
        let v6 = tcp_connect_for(&bound, "[::1]:1".parse().unwrap()).await;
        assert!(v6.is_err(), "no IPv6 route around the binding");
    }

    /// A dial the binding stopped is told apart from one that was tried, so
    /// nobody takes the address for dead over it.
    #[tokio::test]
    async fn only_a_dial_that_was_tried_counts_as_sent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let away = tcp_connect_for(&by_address(Binding::Unavailable), addr).await.unwrap_err();
        assert!(never_sent(&away));
        // TEST-NET-1, assigned to no interface anywhere.
        let went = by_address(Binding::Bound(Ipv4Addr::new(192, 0, 2, 1)));
        let went = tcp_connect_for(&went, addr).await.unwrap_err();
        assert!(never_sent(&went), "{went:?}");
        assert_eq!(went.kind(), io::ErrorKind::AddrNotAvailable, "the kind is kept");

        drop(listener);
        for binding in [Binding::Any, Binding::Bound(Ipv4Addr::LOCALHOST)] {
            let tried = tcp_connect_for(&by_address(binding), addr).await.unwrap_err();
            assert!(!never_sent(&tried), "{tried:?}");
        }
        assert!(!never_sent(&io::Error::from(io::ErrorKind::AddrNotAvailable)), "the system's own answer");
    }

    /// While the interface is gone, a name is not even looked up.
    #[tokio::test]
    async fn no_lookup_goes_out_while_the_interface_is_gone() {
        let refused = lookup_host_for(Binding::Unavailable, ("localhost", 80)).await.err().expect("refused");
        assert_eq!(refused.kind(), io::ErrorKind::AddrNotAvailable);
        let found: Vec<SocketAddr> = lookup_host_for(Binding::Bound(VPN), "127.0.0.1:80").await.unwrap().collect();
        assert_eq!(found, vec!["127.0.0.1:80".parse::<SocketAddr>().unwrap()]);
    }

    /// A listener bound to an address this computer does not have fails as
    /// the interface being away, which is worth waiting out; a port in use,
    /// or no interface chosen, is not.
    #[test]
    fn a_bind_to_an_address_that_went_is_the_interface_away() {
        // TEST-NET-1, assigned to no interface anywhere.
        let gone = std::net::TcpListener::bind((Ipv4Addr::new(192, 0, 2, 1), 0)).unwrap_err();
        assert!(interface_away_for(true, &gone), "{gone:?}");
        assert!(!interface_away_for(false, &gone));
        assert!(interface_away_for(true, &unavailable()));
        assert!(!interface_away_for(true, &io::Error::from(io::ErrorKind::AddrInUse)));
    }

    /// The address a disconnected VPN adapter keeps is not one to bind to,
    /// and a down interface has none.
    #[test]
    fn only_an_up_interface_with_a_routable_address_is_there() {
        let iface = |up: bool, ipv4: Vec<Ipv4Addr>| RawInterface { id: "vpn".into(), up, ipv4, ..Default::default() };
        let apipa = Ipv4Addr::new(169, 254, 3, 4);
        assert_eq!(usable_address(&[iface(true, vec![apipa, VPN])], "vpn"), Some(VPN));
        assert_eq!(usable_address(&[iface(true, vec![apipa])], "vpn"), None);
        assert_eq!(usable_address(&[iface(false, vec![VPN])], "vpn"), None);
        assert_eq!(usable_address(&[iface(true, vec![VPN])], "other"), None);
    }

    /// The router is searched for from every interface it could be on: the
    /// default route's first, VPNs last, nothing that cannot carry a packet
    /// (issue #187: a Hyper-V adapter took the search and the router never
    /// heard it).
    #[test]
    fn the_router_is_searched_for_from_every_usable_interface() {
        let ethernet = Ipv4Addr::new(192, 168, 0, 17);
        let hyper_v = Ipv4Addr::new(172, 18, 0, 1);
        let iface = |name: &str, description: &str, up: bool, ipv4: Vec<Ipv4Addr>| RawInterface {
            id: name.into(),
            name: name.into(),
            description: description.into(),
            up,
            ipv4,
            ..Default::default()
        };
        let interfaces = [
            iface("wg0", "WireGuard Tunnel", true, vec![VPN]),
            iface("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", true, vec![hyper_v]),
            iface("Ethernet", "Intel(R) Ethernet Connection I219-V", true, vec![ethernet]),
            iface("Wi-Fi", "Wireless", false, vec![Ipv4Addr::new(10, 0, 0, 9)]),
            iface("Wi-Fi Direct", "Wi-Fi Direct Virtual Adapter", true, vec![Ipv4Addr::new(169, 254, 7, 7)]),
            RawInterface { loopback: true, up: true, ipv4: vec![Ipv4Addr::LOCALHOST], ..Default::default() },
        ];
        assert_eq!(
            order_router_search_addresses(&interfaces, Some(ethernet)),
            vec![ethernet, hyper_v, VPN],
            "the default route's first, VPNs last; down, link-local and loopback never"
        );
        assert_eq!(order_router_search_addresses(&interfaces, None), vec![hyper_v, ethernet, VPN]);
        assert_eq!(order_router_search_addresses(&[], Some(ethernet)), vec![ethernet]);
    }

    /// Reads this machine's interfaces, so it can only say the call works.
    #[test]
    fn this_computers_interfaces_can_be_listed() {
        for iface in list() {
            assert!(!iface.id.is_empty());
        }
    }

    /// The address a connected interface of this computer is found at is one
    /// a connection can leave from. Nothing to try on a machine with none.
    #[tokio::test]
    async fn a_connected_interface_here_can_be_bound() {
        let raw = list_raw();
        let Some((id, ip)) = raw
            .iter()
            .filter(|iface| !iface.loopback)
            .find_map(|iface| Some((iface.id.clone(), usable_address(&raw, &iface.id)?)))
            .filter(|(id, _)| device::can_hold(id))
        else {
            return;
        };
        let egress = Egress { binding: Binding::Bound(ip), device: device::name(&id) };
        // Both ends held alike, so the answer does not rest on how the system
        // counts a packet to its own address, which travels over loopback.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        egress.hold(&socket).unwrap();
        socket.bind(egress.local_addr(0).unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let connecting = tcp_connect_for(&egress, listener.local_addr().unwrap());
        let stream = tokio::time::timeout(std::time::Duration::from_secs(5), connecting)
            .await
            .expect("a connection to this computer's own address is answered")
            .unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), IpAddr::V4(ip));
        assert_eq!(local_addr_for(Binding::Bound(ip), 0).unwrap().ip(), IpAddr::V4(ip));
    }
}
