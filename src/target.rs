use anyhow::{anyhow, Result};
use std::net::IpAddr;
use crate::identity::{EnrInfo, EnodeInfo};

#[derive(Debug, Clone)]
pub enum Target {
    IpAddress {
        ip: IpAddr,
    },
    Hostname {
        host: String,
    },
    Enr {
        enr: String,
    },
    Enode {
        enode: String,
    },
}

impl Target {
    pub fn from_string(s: String) -> Result<Self> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            Ok(Target::IpAddress { ip })
        } else {
            Ok(Target::Hostname { host: s })
        }
    }

    pub fn from_enr(enr: String) -> Result<Self> {
        Ok(Target::Enr { enr })
    }

    pub fn from_enode(enode: String) -> Result<Self> {
        Ok(Target::Enode { enode })
    }

    pub async fn resolve(&self) -> Result<IpAddr> {
        match self {
            Target::IpAddress { ip } => Ok(*ip),
            Target::Hostname { host } => {
                let addrs = tokio::net::lookup_host(format!("{}:0", host))
                    .await
                    .map_err(|e| anyhow!("Failed to resolve hostname {}: {}", host, e))?
                    .map(|addr| addr.ip())
                    .collect::<Vec<_>>();

                addrs
                    .iter()
                    .find(|ip| ip.is_ipv4())
                    .or_else(|| addrs.first())
                    .copied()
                    .ok_or_else(|| anyhow!("No address found for hostname {}", host))
            }
            Target::Enr { enr } => {
                let enr_info = EnrInfo::parse(enr)?;
                enr_info.ip.ok_or_else(|| anyhow!("ENR does not contain an IP address"))
            }
            Target::Enode { enode } => {
                let enode_info = EnodeInfo::parse(enode)?;
                Ok(enode_info.ip)
            }
        }
    }
}
