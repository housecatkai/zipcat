//! Instant, zero-telemetry Windows VPN & Split-Tunnel Routing Detector.
//!
//! Inspects active network adapters and OS routing tables directly via Win32 IP Helper APIs
//! (`GetAdaptersAddresses` + `GetBestInterfaceEx`) in `< 0.5 ms` without making external
//! network requests or pinging third-party IP-check websites.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// High-level VPN routing classification for BitTorrent & download safety advisories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnProtectionState {
    /// An active VPN tunnel adapter is up and owns the OS default internet route.
    Protected,
    /// A VPN adapter is active, or IPv6 leaks outside the VPN, so default internet traffic
    /// may bypass the encrypted VPN tunnel.
    SplitTunnel,
    /// No active VPN connection detected (direct ISP / LAN route or offline).
    Unprotected,
}

impl VpnProtectionState {
    pub fn is_protected(self) -> bool {
        matches!(self, Self::Protected)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Protected => "VPN Active",
            Self::SplitTunnel => "Split-Tunnel / Leak Risk",
            Self::Unprotected => "No VPN Detected",
        }
    }
}

/// Summary of an active or configured OS network interface inspected by [`detect_vpn_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterfaceInfo {
    pub if_index: u32,
    pub ipv6_if_index: u32,
    pub adapter_name: String,
    pub friendly_name: String,
    pub description: String,
    pub if_type: u32,
    pub is_up: bool,
    pub is_vpn_candidate: bool,
    pub has_gateway: bool,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_addrs: Vec<Ipv6Addr>,
}

impl NetworkInterfaceInfo {
    /// Primary usable IP address assigned to this interface (preferring IPv4, then global IPv6).
    pub fn primary_ip(&self) -> Option<IpAddr> {
        if let Some(&v4) = self
            .ipv4_addrs
            .iter()
            .find(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local())
        {
            return Some(IpAddr::V4(v4));
        }
        self.ipv6_addrs
            .iter()
            .find(|ip| is_global_unicast_ipv6(ip))
            .copied()
            .map(IpAddr::V6)
    }

    pub fn has_global_ipv6(&self) -> bool {
        self.ipv6_addrs.iter().any(is_global_unicast_ipv6)
    }

    pub fn display_label(&self) -> String {
        if self.friendly_name.is_empty() {
            self.description.clone()
        } else if self.description.is_empty()
            || self
                .description
                .eq_ignore_ascii_case(&self.friendly_name)
        {
            self.friendly_name.clone()
        } else {
            format!("{} ({})", self.friendly_name, self.description)
        }
    }
}

/// Complete snapshot of current VPN protection state and available VPN tunnel adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnStatusReport {
    pub state: VpnProtectionState,
    pub active_vpn_name: Option<String>,
    pub active_vpn_ip: Option<IpAddr>,
    pub active_vpn_if_index: Option<u32>,
    pub default_route_adapter: Option<String>,
    pub default_route_ip: Option<IpAddr>,
    pub detail: String,
    pub vpn_interfaces: Vec<NetworkInterfaceInfo>,
}

impl VpnStatusReport {
    pub fn is_protected(&self) -> bool {
        self.state.is_protected()
    }

    /// Concise status badge text for the Downloads toolbar pill.
    pub fn toolbar_badge(&self) -> String {
        match self.state {
            VpnProtectionState::Protected => {
                let name = self.active_vpn_name.as_deref().unwrap_or("VPN");
                if let Some(ip) = self.active_vpn_ip {
                    format!("VPN: {name} ({ip})")
                } else {
                    format!("VPN: {name}")
                }
            }
            VpnProtectionState::SplitTunnel => {
                let name = self.active_vpn_name.as_deref().unwrap_or("VPN");
                format!("Split-Tunnel ({name})")
            }
            VpnProtectionState::Unprotected => "No VPN Active".to_owned(),
        }
    }
}

fn is_global_unicast_ipv6(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // Exclude fe80::/10 link-local and fc00::/7 unique-local when checking public IPv6 leak routes
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    !is_link_local && !is_unique_local
}

/// Pure heuristic classifier identifying VPN tunnel adapters while rejecting local hypervisor
/// switches (`WSL`, `Hyper-V`, `VMware`, `VirtualBox`, `Docker`), loopback, and OS pseudo-tunnels.
pub fn classify_is_vpn_adapter(friendly_name: &str, description: &str, if_type: u32) -> bool {
    // IF_TYPE_SOFTWARE_LOOPBACK = 24
    if if_type == 24 {
        return false;
    }

    let friendly = friendly_name.to_ascii_lowercase();
    let desc = description.to_ascii_lowercase();
    let combined = format!("{friendly} | {desc}");

    // 1. Exclude local virtual switches, container bridges, packet capture & OS transition pseudo-interfaces
    const NON_VPN_EXCLUSIONS: &[&str] = &[
        "hyper-v",
        "default switch",
        "wsl",
        "vmware",
        "vmnet",
        "virtualbox",
        "vboxnet",
        "docker",
        "podman",
        "npcap",
        "winpcap",
        "loopback",
        "bluetooth",
        "teredo",
        "isatap",
        "6to4",
        "ip-https",
        "wan miniport",
        "wi-fi direct",
        "microsoft Wi-Fi direct",
        "hosted network",
        "kernel debug",
        "ndis light",
    ];
    if NON_VPN_EXCLUSIONS.iter().any(|kw| combined.contains(kw)) {
        return false;
    }

    // 2. Known VPN tunnel drivers, protocols & commercial VPN adapter names
    const VPN_KEYWORDS: &[&str] = &[
        "wireguard",
        "wintun",
        "openvpn",
        "tap-windows",
        "tap-protonvpn",
        "ovpn-dco",
        "dco-win",
        "nordlynx",
        "nordvpn",
        "protonvpn",
        "proton vpn",
        "mullvad",
        "surfshark",
        "private internet access",
        "windscribe",
        "expressvpn",
        "cyberghost",
        "ivpn",
        "airvpn",
        "azirevpn",
        "tailscale",
        "zerotier",
        "cloudflare warp",
        "warp",
        "anyconnect",
        "cisco secure",
        "globalprotect",
        "fortissl",
        "fortinet",
        "pulse secure",
        "juniper",
        "sonicwall",
        "softether",
        "hide.me",
        "vyprvpn",
        "torguard",
        "mozilla vpn",
        "bitdefender vpn",
        "kaspersky vpn",
        "pia ",
        "vpn",
    ];
    if VPN_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return true;
    }

    // 3. IF_TYPE_PPP (23) or IF_TYPE_TUNNEL (131) after transition/miniport exclusions
    if_type == 23 || if_type == 131
}

/// Evaluate VPN routing state from an arbitrary list of interfaces and best-route interface indices.
pub fn evaluate_vpn_routing(
    interfaces: &[NetworkInterfaceInfo],
    best_ipv4_if_index: Option<u32>,
    best_ipv6_if_index: Option<u32>,
) -> VpnStatusReport {
    let vpn_interfaces: Vec<NetworkInterfaceInfo> = interfaces
        .iter()
        .filter(|i| i.is_vpn_candidate)
        .cloned()
        .collect();

    let active_vpns: Vec<&NetworkInterfaceInfo> = interfaces
        .iter()
        .filter(|i| i.is_vpn_candidate && i.is_up && i.primary_ip().is_some())
        .collect();

    let route_v4 = best_ipv4_if_index.and_then(|idx| {
        interfaces
            .iter()
            .find(|i| i.if_index == idx && i.is_up)
    });
    let route_v6 = best_ipv6_if_index.and_then(|idx| {
        interfaces
            .iter()
            .find(|i| (i.ipv6_if_index == idx || i.if_index == idx) && i.is_up)
    });

    let default_route_adapter = route_v4
        .or(route_v6)
        .map(|i| i.friendly_name.clone());
    let default_route_ip = route_v4
        .and_then(NetworkInterfaceInfo::primary_ip)
        .or_else(|| route_v6.and_then(NetworkInterfaceInfo::primary_ip));

    if let Some(v4_if) = route_v4
        && v4_if.is_vpn_candidate
    {
        // Default IPv4 route goes through an active VPN tunnel!
        // Also verify that global IPv6 doesn't bypass the VPN on a physical interface.
        if let Some(v6_if) = route_v6
            && !v6_if.is_vpn_candidate
            && v6_if.has_global_ipv6()
        {
            return VpnStatusReport {
                state: VpnProtectionState::SplitTunnel,
                active_vpn_name: Some(v4_if.friendly_name.clone()),
                active_vpn_ip: v4_if.primary_ip(),
                active_vpn_if_index: Some(v4_if.if_index),
                default_route_adapter: Some(v6_if.friendly_name.clone()),
                default_route_ip: v6_if.primary_ip(),
                detail: format!(
                    "IPv4 is routed via VPN '{}', but global IPv6 traffic exits directly via '{}'. Enable IPv6 leak protection in your VPN client or bind torrents to the VPN interface.",
                    v4_if.friendly_name, v6_if.friendly_name
                ),
                vpn_interfaces,
            };
        }

        return VpnStatusReport {
            state: VpnProtectionState::Protected,
            active_vpn_name: Some(v4_if.friendly_name.clone()),
            active_vpn_ip: v4_if.primary_ip(),
            active_vpn_if_index: Some(v4_if.if_index),
            default_route_adapter,
            default_route_ip,
            detail: format!(
                "Default internet traffic is encrypted through VPN adapter '{}'.",
                v4_if.display_label()
            ),
            vpn_interfaces,
        };
    }

    // If IPv4 route isn't a VPN adapter, check if IPv6-only VPN owns default route when IPv4 is down
    if route_v4.is_none()
        && let Some(v6_if) = route_v6
        && v6_if.is_vpn_candidate
    {
        return VpnStatusReport {
            state: VpnProtectionState::Protected,
            active_vpn_name: Some(v6_if.friendly_name.clone()),
            active_vpn_ip: v6_if.primary_ip(),
            active_vpn_if_index: Some(v6_if.if_index),
            default_route_adapter,
            default_route_ip,
            detail: format!(
                "Default IPv6 internet traffic is routed through VPN adapter '{}'.",
                v6_if.display_label()
            ),
            vpn_interfaces,
        };
    }

    // If a VPN adapter is Up with an IP, but the OS default route still points to Wi-Fi / Ethernet,
    // warn the user that split-tunneling is active!
    if let Some(vpn_if) = active_vpns.first() {
        let exit_name = default_route_adapter
            .as_deref()
            .unwrap_or("physical network adapter");
        let detail = format!(
            "VPN adapter '{}' is connected, but your default internet route exits via '{}'. BitTorrent peers may see your real IP unless full-tunnel VPN or VPN interface binding is enabled.",
            vpn_if.friendly_name, exit_name
        );
        return VpnStatusReport {
            state: VpnProtectionState::SplitTunnel,
            active_vpn_name: Some(vpn_if.friendly_name.clone()),
            active_vpn_ip: vpn_if.primary_ip(),
            active_vpn_if_index: Some(vpn_if.if_index),
            default_route_adapter,
            default_route_ip,
            detail,
            vpn_interfaces,
        };
    }

    let detail = if let Some(ref exit_name) = default_route_adapter {
        format!(
            "Direct connection via '{}' — no active VPN tunnel detected. Your ISP and BitTorrent swarm peers can see your public IP address.",
            exit_name
        )
    } else {
        "No active VPN tunnel or internet route detected.".to_owned()
    };

    VpnStatusReport {
        state: VpnProtectionState::Unprotected,
        active_vpn_name: None,
        active_vpn_ip: None,
        active_vpn_if_index: None,
        default_route_adapter,
        default_route_ip,
        detail,
        vpn_interfaces,
    }
}

/// Enumerate local Windows network interfaces and inspect current VPN protection state.
#[cfg(windows)]
pub fn detect_vpn_status() -> VpnStatusReport {
    let interfaces = list_network_interfaces();
    let best_v4 = query_best_ipv4_interface(Ipv4Addr::new(1, 1, 1, 1));
    let best_v6 = query_best_ipv6_interface(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
    evaluate_vpn_routing(&interfaces, best_v4, best_v6)
}

#[cfg(not(windows))]
pub fn detect_vpn_status() -> VpnStatusReport {
    evaluate_vpn_routing(&[], None, None)
}

/// Enumerate Windows network interfaces via `GetAdaptersAddresses`.
#[cfg(windows)]
pub fn list_network_interfaces() -> Vec<NetworkInterfaceInfo> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len: u32 = 32 * 1024;
    let mut buffer: Vec<u64> = vec![0u64; (buf_len as usize).div_ceil(8)];

    for _ in 0..3 {
        let ptr = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `ptr` is 8-byte aligned and backed by `buffer` of at least `buf_len` bytes.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                ptr,
                &mut buf_len,
            )
        };
        if rc == NO_ERROR {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            buffer.resize((buf_len as usize).div_ceil(8) + 64, 0);
            continue;
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !cur.is_null() {
        // SAFETY: `cur` walks the singly-linked list populated by `GetAdaptersAddresses` inside `buffer`.
        let adapter = unsafe { &*cur };

        // SAFETY: `AdapterName`, `FriendlyName`, `Description`, and `IfIndex` are populated
        // by `GetAdaptersAddresses` and live inside `buffer` for this entire loop.
        let (adapter_name, friendly_name, description, if_index) = unsafe {
            (
                cstr_ptr_to_string(adapter.AdapterName.cast::<u8>()),
                pwstr_to_string(adapter.FriendlyName),
                pwstr_to_string(adapter.Description),
                adapter.Anonymous1.Anonymous.IfIndex,
            )
        };
        let ipv6_if_index = adapter.Ipv6IfIndex;
        let if_type = adapter.IfType;
        let is_up = adapter.OperStatus == IfOperStatusUp;
        let has_gateway = !adapter.FirstGatewayAddress.is_null();

        let mut ipv4_addrs = Vec::new();
        let mut ipv6_addrs = Vec::new();

        let mut uni = adapter.FirstUnicastAddress;
        while !uni.is_null() {
            // SAFETY: `uni` walks the `FirstUnicastAddress` linked list owned by `buffer`.
            let ua = unsafe { &*uni };
            let sa_ptr = ua.Address.lpSockaddr;
            if !sa_ptr.is_null() && ua.Address.iSockaddrLength >= 2 {
                // SAFETY: `sa_ptr` points to a valid `SOCKADDR` of `iSockaddrLength` bytes.
                let family = unsafe { (*sa_ptr).sa_family };
                if family == AF_INET
                    && (ua.Address.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN>()
                {
                    // SAFETY: Verified `AF_INET` and buffer length >= `sizeof(SOCKADDR_IN)`.
                    let sin = unsafe { &*sa_ptr.cast::<SOCKADDR_IN>() };
                    // SAFETY: Reading the 4-byte `S_addr` union field in network byte order.
                    let raw = unsafe { sin.sin_addr.S_un.S_addr };
                    ipv4_addrs.push(Ipv4Addr::from(u32::from_be(raw)));
                } else if family == AF_INET6
                    && (ua.Address.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN6>()
                {
                    // SAFETY: Verified `AF_INET6` and buffer length >= `sizeof(SOCKADDR_IN6)`.
                    let sin6 = unsafe { &*sa_ptr.cast::<SOCKADDR_IN6>() };
                    // SAFETY: Reading the 16-byte IPv6 `Byte` array from `IN6_ADDR`.
                    let bytes = unsafe { sin6.sin6_addr.u.Byte };
                    ipv6_addrs.push(Ipv6Addr::from(bytes));
                }
            }
            uni = ua.Next;
        }

        let is_vpn_candidate = classify_is_vpn_adapter(&friendly_name, &description, if_type);
        out.push(NetworkInterfaceInfo {
            if_index,
            ipv6_if_index,
            adapter_name,
            friendly_name,
            description,
            if_type,
            is_up,
            is_vpn_candidate,
            has_gateway,
            ipv4_addrs,
            ipv6_addrs,
        });

        cur = adapter.Next;
    }

    out
}

#[cfg(not(windows))]
pub fn list_network_interfaces() -> Vec<NetworkInterfaceInfo> {
    Vec::new()
}

#[cfg(windows)]
fn query_best_ipv4_interface(target: Ipv4Addr) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};

    // SAFETY: `SOCKADDR_IN` is a plain C POD struct where all-zero bits are valid.
    let mut sin: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sin.sin_family = AF_INET;
    sin.sin_port = 53u16.to_be();
    sin.sin_addr.S_un.S_addr = u32::from(target).to_be();

    let mut best_idx: u32 = 0;
    // SAFETY: `sin` is a properly initialized `SOCKADDR_IN`, cast to `*const SOCKADDR` per Win32 contract.
    let rc = unsafe {
        GetBestInterfaceEx(
            (&raw const sin).cast::<SOCKADDR>(),
            &mut best_idx,
        )
    };
    (rc == NO_ERROR && best_idx != 0).then_some(best_idx)
}

#[cfg(windows)]
fn query_best_ipv6_interface(target: Ipv6Addr) -> Option<u32> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR, SOCKADDR_IN6};

    // SAFETY: `SOCKADDR_IN6` is a plain C POD struct where all-zero bits are valid.
    let mut sin6: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = 53u16.to_be();
    sin6.sin6_addr.u.Byte = target.octets();

    let mut best_idx: u32 = 0;
    // SAFETY: `sin6` is a properly initialized `SOCKADDR_IN6`, cast to `*const SOCKADDR` per Win32 contract.
    let rc = unsafe {
        GetBestInterfaceEx(
            (&raw const sin6).cast::<SOCKADDR>(),
            &mut best_idx,
        )
    };
    (rc == NO_ERROR && best_idx != 0).then_some(best_idx)
}

#[cfg(windows)]
unsafe fn cstr_ptr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: Caller passes a valid NUL-terminated C string pointer from Win32 adapter struct.
    unsafe { std::ffi::CStr::from_ptr(ptr.cast()) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    use std::os::windows::ffi::OsStringExt;
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Caller passes a valid NUL-terminated UTF-16 string pointer from Win32 adapter struct.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        std::ffi::OsString::from_wide(slice)
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_if(
        idx: u32,
        friendly: &str,
        desc: &str,
        if_type: u32,
        is_up: bool,
        v4: Option<Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    ) -> NetworkInterfaceInfo {
        NetworkInterfaceInfo {
            if_index: idx,
            ipv6_if_index: idx,
            adapter_name: format!("{{00000000-0000-0000-0000-{idx:012}}}"),
            friendly_name: friendly.to_owned(),
            description: desc.to_owned(),
            if_type,
            is_up,
            is_vpn_candidate: classify_is_vpn_adapter(friendly, desc, if_type),
            has_gateway: is_up,
            ipv4_addrs: v4.into_iter().collect(),
            ipv6_addrs: v6.into_iter().collect(),
        }
    }

    #[test]
    fn classifier_recognizes_vpn_and_rejects_hyperv_wsl_loopback() {
        assert!(classify_is_vpn_adapter("Mullvad", "WireGuard Tunnel", 53));
        assert!(classify_is_vpn_adapter("ProtonVPN", "Wintun Userspace Tunnel", 53));
        assert!(classify_is_vpn_adapter("NordLynx", "NordLynx Tunnel", 53));
        assert!(classify_is_vpn_adapter("Ethernet 3", "TAP-Windows Adapter V9", 6));
        assert!(classify_is_vpn_adapter("Corp VPN", "WAN PPPoE", 23));

        // Hyper-V, WSL, VMware, VirtualBox, Loopback, and WAN Miniport must NEVER be flagged as VPNs
        assert!(!classify_is_vpn_adapter(
            "vEthernet (WSL (Hyper-V firewall))",
            "Hyper-V Virtual Ethernet Adapter",
            6
        ));
        assert!(!classify_is_vpn_adapter(
            "vEthernet (Default Switch)",
            "Hyper-V Virtual Ethernet Adapter",
            6
        ));
        assert!(!classify_is_vpn_adapter(
            "VMware Network Adapter VMnet8",
            "VMware Virtual Ethernet Adapter",
            6
        ));
        assert!(!classify_is_vpn_adapter(
            "VirtualBox Host-Only Network",
            "VirtualBox Host-Only Ethernet Adapter",
            6
        ));
        assert!(!classify_is_vpn_adapter("Loopback", "Software Loopback", 24));
        assert!(!classify_is_vpn_adapter("WAN Miniport (IKEv2)", "WAN Miniport (IKEv2)", 131));
        assert!(!classify_is_vpn_adapter("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz", 71));
    }

    #[test]
    fn routing_verdict_detects_full_tunnel_split_tunnel_and_unprotected() {
        let wifi = mock_if(
            4,
            "Wi-Fi",
            "Intel(R) Wi-Fi 6E AX211",
            71,
            true,
            Some(Ipv4Addr::new(192, 168, 1, 42)),
            None,
        );
        let wg = mock_if(
            19,
            "Mullvad",
            "WireGuard Tunnel",
            53,
            true,
            Some(Ipv4Addr::new(10, 64, 0, 2)),
            None,
        );

        // 1. Full-tunnel VPN owns best IPv4 route -> Protected
        let full = evaluate_vpn_routing(&[wifi.clone(), wg.clone()], Some(19), None);
        assert_eq!(full.state, VpnProtectionState::Protected);
        assert_eq!(full.active_vpn_name.as_deref(), Some("Mullvad"));

        // 2. VPN is Up, but Wi-Fi still owns default IPv4 route -> SplitTunnel warning
        let split = evaluate_vpn_routing(&[wifi.clone(), wg.clone()], Some(4), None);
        assert_eq!(split.state, VpnProtectionState::SplitTunnel);

        // 3. IPv4 routed via VPN, but Wi-Fi has a global IPv6 route leaking outside VPN -> SplitTunnel
        let wifi_v6_leak = mock_if(
            4,
            "Wi-Fi",
            "Intel(R) Wi-Fi 6E AX211",
            71,
            true,
            Some(Ipv4Addr::new(192, 168, 1, 42)),
            Some(Ipv6Addr::new(0x2601, 0x600, 0x1234, 0, 0, 0, 0, 0x55)),
        );
        let leak = evaluate_vpn_routing(&[wifi_v6_leak, wg], Some(19), Some(4));
        assert_eq!(leak.state, VpnProtectionState::SplitTunnel);

        // 4. Only Wi-Fi active -> Unprotected
        let direct = evaluate_vpn_routing(&[wifi], Some(4), None);
        assert_eq!(direct.state, VpnProtectionState::Unprotected);
    }

    #[test]
    fn live_windows_vpn_probe_runs_cleanly() {
        let report = detect_vpn_status();
        assert!(!report.toolbar_badge().is_empty());
        assert!(!report.detail.is_empty());
    }
}
