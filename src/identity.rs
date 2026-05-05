use anyhow::{anyhow, Result};
use enr::{CombinedKey, Enr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Parsed ENR with extracted network information
#[derive(Debug, Clone)]
pub struct EnrInfo {
    pub enr: Enr<CombinedKey>,
    pub ip: Option<IpAddr>,
    pub udp_port: Option<u16>,
    pub tcp_port: Option<u16>,
    pub node_id: enr::NodeId,
}

impl EnrInfo {
    pub fn parse(enr_string: &str) -> Result<Self> {
        // Parse ENR
        let enr: Enr<CombinedKey> = enr_string
            .parse()
            .map_err(|e| anyhow!("Failed to parse ENR: {}", e))?;

        // Extract IP address (prefer IPv4)
        let ip = enr
            .ip4()
            .map(|ipv4| IpAddr::V4(Ipv4Addr::from(ipv4)))
            .or_else(|| enr.ip6().map(|ipv6| IpAddr::V6(Ipv6Addr::from(ipv6))));

        // Extract ports
        let udp_port = enr.udp4().or(enr.udp6());
        let tcp_port = enr.tcp4().or(enr.tcp6());

        // Get node ID
        let node_id = enr.node_id();

        Ok(EnrInfo {
            enr,
            ip,
            udp_port,
            tcp_port,
            node_id,
        })
    }

    /// Format ENR information for human-readable display
    pub fn format_verbose(&self) -> String {
        let mut output = String::new();

        output.push_str(&format!("ENR Details:\n"));
        output.push_str(&format!("  Node ID:     {}\n", hex::encode(self.node_id.raw())));
        output.push_str(&format!("  Sequence:    {}\n", self.enr.seq()));

        // IP addresses
        if let Some(ip4) = self.enr.ip4() {
            output.push_str(&format!("  IPv4:        {}\n", Ipv4Addr::from(ip4)));
        }
        if let Some(ip6) = self.enr.ip6() {
            output.push_str(&format!("  IPv6:        {}\n", Ipv6Addr::from(ip6)));
        }
        if self.enr.ip4().is_none() && self.enr.ip6().is_none() {
            output.push_str("  IP:          <none>\n");
        }

        // Ports
        if let Some(udp4) = self.enr.udp4() {
            output.push_str(&format!("  UDP4 Port:   {}\n", udp4));
        }
        if let Some(tcp4) = self.enr.tcp4() {
            output.push_str(&format!("  TCP4 Port:   {}\n", tcp4));
        }
        if let Some(udp6) = self.enr.udp6() {
            output.push_str(&format!("  UDP6 Port:   {}\n", udp6));
        }
        if let Some(tcp6) = self.enr.tcp6() {
            output.push_str(&format!("  TCP6 Port:   {}\n", tcp6));
        }

        // Identity scheme
        if let Some(id_scheme) = self.enr.id() {
            output.push_str(&format!("  ID Scheme:   {}\n", id_scheme));
        }

        output
    }
}

/// Parsed enode with extracted network information
#[derive(Debug, Clone)]
pub struct EnodeInfo {
    pub node_id: [u8; 64], // secp256k1 public key (64 bytes, uncompressed without prefix)
    pub ip: IpAddr,
    pub tcp_port: u16,
    pub udp_port: Option<u16>,
}

impl EnodeInfo {
    /// Format enode information for human-readable display
    pub fn format_verbose(&self) -> String {
        let mut output = String::new();

        output.push_str("Enode Details:\n");
        output.push_str(&format!("  Node ID:     {}...\n", hex::encode(&self.node_id[..20])));
        output.push_str(&format!("  Full Pubkey: {}\n", hex::encode(&self.node_id)));
        output.push_str(&format!("  IP:          {}\n", self.ip));
        output.push_str(&format!("  TCP Port:    {}\n", self.tcp_port));
        if let Some(udp) = self.udp_port {
            output.push_str(&format!("  UDP Port:    {}\n", udp));
        } else {
            output.push_str("  UDP Port:    <not specified>\n");
        }

        output
    }

    pub fn parse(enode_string: &str) -> Result<Self> {
        // enode format: enode://PUBKEY@IP:PORT[?discport=PORT]

        if !enode_string.starts_with("enode://") {
            return Err(anyhow!("enode must start with 'enode://'"));
        }

        let rest = &enode_string[8..]; // Skip "enode://"

        // Split on @ to separate pubkey from address
        let parts: Vec<&str> = rest.split('@').collect();
        if parts.len() != 2 {
            return Err(anyhow!("Invalid enode format: missing '@'"));
        }

        // Parse public key (128 hex chars = 64 bytes)
        let pubkey_hex = parts[0];
        if pubkey_hex.len() != 128 {
            return Err(anyhow!(
                "Invalid enode: public key must be 128 hex characters (64 bytes)"
            ));
        }

        let pubkey_bytes = hex::decode(pubkey_hex)
            .map_err(|e| anyhow!("Invalid enode public key hex: {}", e))?;
        let mut node_id = [0u8; 64];
        node_id.copy_from_slice(&pubkey_bytes);

        // Parse address part
        let addr_part = parts[1];

        // Check for discovery port parameter
        let (addr_str, udp_port) = if let Some(query_pos) = addr_part.find('?') {
            let addr = &addr_part[..query_pos];
            let query = &addr_part[query_pos + 1..];

            // Parse discport parameter
            let udp = if let Some(discport_param) = query.strip_prefix("discport=") {
                Some(
                    discport_param
                        .parse::<u16>()
                        .map_err(|e| anyhow!("Invalid discport parameter: {}", e))?,
                )
            } else {
                None
            };

            (addr, udp)
        } else {
            (addr_part, None)
        };

        // Parse IP:PORT
        let socket_addr: std::net::SocketAddr = addr_str
            .parse()
            .map_err(|e| anyhow!("Invalid enode address: {}", e))?;

        let ip = socket_addr.ip();
        let tcp_port = socket_addr.port();

        // If no explicit discport, use same as TCP port
        let udp_port = udp_port.or(Some(tcp_port));

        Ok(EnodeInfo {
            node_id,
            ip,
            tcp_port,
            udp_port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_enode_basic() {
        let enode = "enode://ccd9a21aa97bb8f79142f1426b9a132baf82f1c45d7c944343943b53bc5524c93fe00c194e0d2e483fd812a8dfbbec549347c8c758f3e833ec6ac0442e3e7a9e@136.49.170.155:30312";
        let info = EnodeInfo::parse(enode).unwrap();

        assert_eq!(info.ip.to_string(), "136.49.170.155");
        assert_eq!(info.tcp_port, 30312);
        assert_eq!(info.udp_port, Some(30312));
        assert_eq!(info.node_id.len(), 64);
    }

    #[test]
    fn test_parse_enode_with_discport() {
        let enode = "enode://ccd9a21aa97bb8f79142f1426b9a132baf82f1c45d7c944343943b53bc5524c93fe00c194e0d2e483fd812a8dfbbec549347c8c758f3e833ec6ac0442e3e7a9e@136.49.170.155:30303?discport=30304";
        let info = EnodeInfo::parse(enode).unwrap();

        assert_eq!(info.tcp_port, 30303);
        assert_eq!(info.udp_port, Some(30304));
    }
}
