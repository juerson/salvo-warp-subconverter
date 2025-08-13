pub struct InterfaceConfig {
    pub private_key: String,
    pub address: String,
    pub dns: String,
    pub mtu: u16,
    pub pre_up: Option<String>,
    pub post_up: Option<String>,
    pub pre_down: Option<String>,
    pub post_down: Option<String>,
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        InterfaceConfig {
            private_key: String::new(),
            address: String::new(),
            dns: format!("1.1.1.1, 2606:4700:4700::1111"),
            mtu: 1360,
            pre_up: None,
            post_up: None,
            pre_down: None,
            post_down: None,
        }
    }
}

pub struct PeerConfig {
    pub public_key: String,
    pub allowed_ips: String,
    pub endpoint: String,
    pub persistent_keepalive: Option<u32>,
}

impl Default for PeerConfig {
    fn default() -> Self {
        PeerConfig {
            public_key: String::new(),
            allowed_ips: format!("0.0.0.0/0, ::/0"),
            endpoint: String::new(),
            persistent_keepalive: Some(25),
        }
    }
}

pub struct WireGuardConfig {
    pub interface: InterfaceConfig,
    pub peer: PeerConfig,
}

impl WireGuardConfig {
    pub fn to_config_string(&self) -> String {
        // [Interface] 字段
        let mut config_string = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}\nDNS = {}\nMTU = {}\n",
            self.interface.private_key,
            self.interface.address,
            self.interface.dns,
            self.interface.mtu
        );
        // 流量分流：https://github.com/lmc999/auto-add-routes
        let optional_fields = [
            (&self.interface.pre_up, "PreUp = "),
            (&self.interface.post_up, "PostUp = "),
            (&self.interface.pre_down, "PreDown = "),
            (&self.interface.post_down, "PostDown = "),
        ];
        for (field, format_str) in optional_fields.iter() {
            if let Some(value) = field {
                // 它们的值需要加双引号
                config_string.push_str(&format!("{}\"{}\"\n", format_str, value));
            }
        }
        config_string.push_str(&format!("\n"));

        // [Peer] 字段
        config_string.push_str(&format!(
            "[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\n",
            self.peer.public_key, self.peer.allowed_ips, self.peer.endpoint
        ));
        let optional_fields = [(&self.peer.persistent_keepalive, "PersistentKeepalive = ")];
        for (field, format_str) in optional_fields.iter() {
            if let Some(value) = field {
                config_string.push_str(&format!("{}{}\n", format_str, value));
            }
        }

        config_string
    }
}

#[test]
fn test_wireguard() {
    let configs_data = vec![
        (
            "yBn7h5bs/4o8na6jIegRVm0Hhfv509nLqFVOSBgpEG4=",
            "172.16.0.2/32, 2606:4700:110:8cba:429:4a8:3eb:db98/128",
            "8.8.8.8",
            1360,
            Some(format!(r"C:\Program Files\WireGuard\bat\routes-up.bat")),
            Some(format!(r"C:\Program Files\WireGuard\bat\dns-up.bat")),
            Some(format!(r"C:\Program Files\WireGuard\bat\routes-down.bat")),
            Some(format!(r"C:\Program Files\WireGuard\bat\dns-down.bat")),
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1",
            "162.159.195.49:1701",
            Some(25),
        ),
        (
            "4A0OrAYsqfDcKmtxSemHuzy0oGMoh2dSHenzPGO5Qlc=",
            "172.16.0.2/32, 2606:4700:110:8e2b:7862:d71e:74d:7edf/128",
            "8.8.4.4",
            1360,
            None,
            None,
            None,
            None,
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1",
            "162.159.192.15:934",
            None,
        ),
    ];

    let separator: String = "-".repeat(70) + "\n";

    let mut output = String::new();

    for (index, data) in configs_data.iter().enumerate() {
        if index != 0 {
            output.push_str(&separator);
        }

        let config = WireGuardConfig {
            interface: InterfaceConfig {
                private_key: data.0.to_string(),
                address: data.1.to_string(),
                dns: data.2.to_string(),
                mtu: data.3,
                pre_up: data.4.clone(),
                post_up: data.5.clone(),
                pre_down: data.6.clone(),
                post_down: data.7.clone(),
                ..Default::default()
            },
            peer: PeerConfig {
                public_key: data.8.to_string(),
                allowed_ips: data.10.to_string(),
                endpoint: data.9.to_string(),
                persistent_keepalive: data.11,
                ..Default::default()
            },
        };

        output.push_str(&config.to_config_string());
    }

    println!("{}", output);
}
