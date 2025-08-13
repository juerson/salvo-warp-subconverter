use super::{
    csv::Endpoint,
    jsonc::{Warp, rm_comment_lines_and_trailing_commas},
    sn, text,
    wireguard::{InterfaceConfig, PeerConfig, WireGuardConfig},
    yaml,
};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use rand::seq::IndexedRandom;
use serde_json::json;
use std::collections::HashMap;
use urlencoding::encode;

// wireguard://4A0OrAYsqfDcKmtxSemHuzy0oGMoh2dSHenzPGO5Qlc%3D@188.114.99.249:946?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&reserved=124%2C147%2C53&address=172.16.0.2/32,2606:4700:110:8e2b:7862:d71e:74d:7edf/128&mtu=1360#warp-001
pub fn build_v2rayn(endpoints: &Vec<Endpoint>, configs: Vec<Warp>, take_count: usize) -> String {
    let mut vec = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 200);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        let remarks_encode = encode(&remarks);
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let local_address = choice.get_address_vec().join(",");
            let (private_key, public_key, mtu) = choice.get_private_public_key_mtu(true);
            let reserved = encode(&choice.reserved).into_owned();
            let link = format!(
                "wireguard://{private_key}@{ip}:{port}?publickey={public_key}&reserved={reserved}&address={local_address}&mtu={mtu}#{remarks_encode}"
            );
            vec.push(link);
        }
    }
    format!("{}", vec.join("\n"))
}

// wg://162.159.192.59:3476?private_key=4A0OrAYsqfDcKmtxSemHuzy0oGMoh2dSHenzPGO5Qlc%3D&peer_public_key=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&pre_shared_key=&reserved=124-147-53&persistent_keepalive=0&mtu=1360&use_system_interface=false&local_address=172.16.0.2/32-2606:4700:110:8e2b:7862:d71e:74d:7edf/128&workers=0#warp-001
pub fn build_throne(endpoints: &Vec<Endpoint>, configs: Vec<Warp>, take_count: usize) -> String {
    let mut vec = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 200);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        let remarks_encode = encode(&remarks);
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let addr = choice.get_address_vec().join("-");
            let (pk, pubk, mtu) = choice.get_private_public_key_mtu(true);
            let reserved = &choice.reserved.replace(",", "-");
            let link = format!(
                "wg://{ip}:{port}?private_key={pk}&peer_public_key={pubk}&pre_shared_key=&reserved={reserved}&persistent_keepalive=0&mtu={mtu}&use_system_interface=false&local_address={addr}&workers=0#{remarks_encode}"
            );
            vec.push(link);
        }
    }
    format!("{}", vec.join("\n"))
}

// 新版是"nekoray://wireguard#" => version: 1，默认是旧版本"nekoray://custom#" => version：0, 安卓端nekobox => version: sn
// nekoray://custom#ewogICJfdiI6IDAsCiAgImFkZHIiOiAiMTI3LjAuMC4xIiwKICAiY21kIjogWwogICAgIiIKICBdLAogICJjb3JlIjogImludGVybmFsIiwKICAiY3MiOiAie1xuICBcImludGVyZmFjZV9uYW1lXCI6IFwiV0FSUFwiLFxuICBcImxvY2FsX2FkZHJlc3NcIjogW1xuICAgIFwiMTcyLjE2LjAuMi8zMlwiLFxuICAgIFwiMjYwNjo0NzAwOjExMDo4Y2JhOjQyOTo0YTg6M2ViOmRiOTgvMTI4XCJcbiAgXSxcbiAgXCJtdHVcIjogMTM2MCxcbiAgXCJwZWVyX3B1YmxpY19rZXlcIjogXCJibVhPQytGMUZ4RU1GOWR5aUsySDUvMVNVdHpIMEp1Vm81MWgyd1BmZ3lvPVwiLFxuICBcInByaXZhdGVfa2V5XCI6IFwieUJuN2g1YnMvNG84bmE2akllZ1JWbTBIaGZ2NTA5bkxxRlZPU0JncEVHND1cIixcbiAgXCJyZXNlcnZlZFwiOiBbXG4gICAgMTA1LFxuICAgIDUzLFxuICAgIDE0MFxuICBdLFxuICBcInNlcnZlclwiOiBcIjE2Mi4xNTkuMTkyLjU5XCIsXG4gIFwic2VydmVyX3BvcnRcIjogMzQ3NixcbiAgXCJzeXN0ZW1faW50ZXJmYWNlXCI6IGZhbHNlLFxuICBcInRhZ1wiOiBcInByb3h5XCIsXG4gIFwidHlwZVwiOiBcIndpcmVndWFyZFwiXG59IiwKICAibWFwcGluZ19wb3J0IjogMCwKICAibmFtZSI6ICJ3YXJwLTAwMSIsCiAgInBvcnQiOiAxMDgwLAogICJzb2Nrc19wb3J0IjogMAp9
// nekoray://wireguard#ewogICJfdiI6IDAsCiAgImFkZHIiOiAiMTYyLjE1OS4xOTIuNTkiLAogICJicnV0YWxfc3BlZWQiOiAwLAogICJlbmFibGVfYnJ1dGFsIjogZmFsc2UsCiAgImVuYWJsZV9nc28iOiBmYWxzZSwKICAibG9jYWxfYWRkcmVzcyI6IFsKICAgICIxNzIuMTYuMC4yLzMyIiwKICAgICIyNjA2OjQ3MDA6MTEwOjgzNzE6MjgwNDpkM2FjOjU4Y2I6ZWExNC8xMjgiCiAgXSwKICAibXR1IjogMTM2MCwKICAibXV4IjogMCwKICAibmFtZSI6ICJ3YXJwLTAwMSIsCiAgInBvcnQiOiAzNDc2LAogICJwcml2YXRlX2tleSI6ICJnTm9vbmlPek5KZ1dUbndMck1EMUt6aXVLY0kyanZIVDFYWE1SSjhISFhZPSIsCiAgInB1YmxpY19rZXkiOiAiYm1YT0MrRjFGeEVNRjlkeWlLMkg1LzFTVXR6SDBKdVZvNTFoMndQZmd5bz0iLAogICJyZXNlcnZlZCI6IFsKICAgIDIyLAogICAgMTkwLAogICAgMTQwCiAgXSwKICAidXNlX3N5c3RlbV9wcm94eSI6IGZhbHNlLAogICJ3b3JrZXJfY291bnQiOiAwCn0=
// sn://wg?eJwNzkuywUAUANB-79VbDTr3tttJuodCglB-5VNm4pP4VaOoYJYlMWJgDbbE9IzOL2MMXZcjEleKC3re_77iCI42By6sosgLG2xNDoBGBO2qaaSlVKAVqaKmaEp6DhRZKB5xcAw7IQ1LyanidJPGRo7jVNlDMwgmBmvlFQXnku_hfm1e0XbU8nI--udK01ezyzIUVWlhr3-8VqF-GhiJiUjbi_hiXln7nzGoe--fbzedHHYFgFuWfQCefjS9
pub fn build_nekoray(
    endpoints: &Vec<Endpoint>,
    configs: Vec<Warp>,
    take_count: usize,
    version: String,
) -> String {
    let mut vec: Vec<String> = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 200);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let (private_key, public_key, mtu) = choice.get_private_public_key_mtu(false);
            let local_address = choice.get_address_vec();
            let reserved: Vec<u16> = choice.get_reserved_vec();
            let link = if version == "sn" {
                sn::generate_nekobox_sn_link(
                    ip,
                    port as u32,
                    remarks, // 只支持 ASCII 表的字符
                    choice.address.clone(),
                    private_key,
                    public_key,
                    String::new(),
                    mtu as u32,
                    choice.reserved.clone(),
                )
            } else if version == "1" || version == "wireguard" {
                let nekoray = json!({"_v": 0, "addr": ip, "brutal_speed": 0, "enable_brutal": false, "enable_gso": false, "local_address": local_address, "mtu": mtu, "mux": 0, "name": remarks, "port": port, "private_key": private_key, "public_key": public_key, "reserved": reserved, "use_system_proxy": false, "worker_count": 0});
                let wireguard = serde_json::to_string_pretty(&nekoray).unwrap();
                format!("nekoray://wireguard#{}", URL_SAFE.encode(wireguard))
            } else {
                let cs = json!({"interface_name": "WARP", "local_address": local_address, "mtu": mtu, "peer_public_key": public_key, "private_key": private_key, "reserved": reserved, "server": ip, "server_port": port, "system_interface": false, "tag": "proxy", "type": "wireguard"});
                let cs_str = serde_json::to_string_pretty(&cs).unwrap();
                let custom_json = json!({"_v": 0, "addr": "127.0.0.1", "cmd": [""], "core": "internal", "cs": cs_str, "mapping_port": 0, "name": remarks, "port": 1080, "socks_port": 0});
                let custom = serde_json::to_string_pretty(&custom_json).unwrap();
                format!("nekoray://custom#{}", URL_SAFE.encode(custom))
            };
            vec.push(link);
        }
    }
    format!("{}", vec.join("\n"))
}

// sn://wg?eJwNzkuywUAUANB-79VbDTr3tttJuodCglB-5VNm4pP4VaOoYJYlMWJgDbbE9IzOL2MMXZcjEleKC3re_77iCI42By6sosgLG2xNDoBGBO2qaaSlVKAVqaKmaEp6DhRZKB5xcAw7IQ1LyanidJPGRo7jVNlDMwgmBmvlFQXnku_hfm1e0XbU8nI--udK01ezyzIUVWlhr3-8VqF-GhiJiUjbi_hiXln7nzGoe--fbzedHHYFgFuWfQCefjS9
pub fn build_sn_wg(endpoints: &Vec<Endpoint>, configs: Vec<Warp>, take_count: usize) -> String {
    let mut vec = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 200);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width); // 只支持 ASCII 表的字符
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let local_address = choice.get_address_vec().join(",");
            let (private_key, public_key, mtu) = choice.get_private_public_key_mtu(false);
            let reserved = choice.reserved.clone();
            let link = sn::generate_nekobox_sn_link(
                ip,
                port as u32,
                remarks,
                local_address,
                private_key,
                public_key,
                String::new(),
                mtu as u32,
                reserved,
            );
            vec.push(link);
        }
    }
    format!("{}", vec.join("\n"))
}

// 构建 sing-box 配置，有两种配置版本（sing-box 1.10.7 之前版本 | sing-box 1.11.0+ 这个不知道怎么测试和使用,估计已换的新模板配置不全）
pub fn build_singbox(
    endpoints: &Vec<Endpoint>,
    configs: Vec<Warp>,
    take_count: usize,
    version: String,
    singbox_template: String,
) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut vec = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 30);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        names.push(format!("        \"{}\"", remarks.clone()));
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let local_address = choice.get_address_vec();
            let (private_key, public_key, mtu) = choice.get_private_public_key_mtu(false);
            let reserved: Vec<u16> = choice.get_reserved_vec();
            let allowed_ips: Vec<String> = choice.get_allowed_ips_vec();
            let persistent_keepalive = choice.persistent_keepalive.unwrap_or(0);

            if version == "1" || version == "endpoints" {
                // sing-box 1.11.0 起
                vec.push(json!({
                  "type": "wireguard",
                  "tag": remarks,
                  "mtu": mtu,
                  "address": local_address,
                  "private_key": private_key,
                  "peers": [
                    {
                      "address": ip,
                      "port": port,
                      "public_key": public_key,
                      "allowed_ips": allowed_ips,
                      "persistent_keepalive_interval": persistent_keepalive,
                      "reserved": reserved
                    }
                  ],
                  // "detour": "", // 上游出站的标签
                  "udp_fragment": true
                }));
            } else {
                // sing-box 1.10.7 之前版本
                vec.push(json!({
                  "type": "wireguard",
                  "tag": remarks,
                  "server": ip,
                  "server_port": port,
                  "local_address": local_address,
                  "private_key": private_key,
                  "peer_public_key": public_key,
                  "reserved": reserved,
                  "mtu": mtu,
                  // "detour": "", // 上游出站的标签
                  "udp_fragment": true
                }));
            }
        }
    }
    if singbox_template.trim().is_empty() {
        if version == "1" || version == "endpoints" {
            return serde_json::to_string_pretty(&json!({"endpoints":vec})).unwrap();
        }
        return serde_json::to_string_pretty(&json!({"outbounds":vec})).unwrap();
    } else {
        let proxies_str = serde_json::to_string_pretty(&vec).unwrap();
        let trim_proxies = proxies_str
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim(); // 清除首尾空行或空格
        let proxies = text::indent_multiline(&format!("  {},", trim_proxies), "  ");
        let mut replacements = HashMap::new();
        replacements.insert("proxies".to_string(), proxies);
        replacements.insert("proxy_name".to_string(), names.join(",\n"));
        let mut json_str = text::replace_lines_with_indent_all(&singbox_template, &replacements);

        rm_comment_lines_and_trailing_commas(&mut json_str);
        if version == "1" || version == "endpoints" {
            // 自 sing-box 1.11.0 起
            let mut value: serde_json::Value = serde_json::from_str(&json_str).unwrap();
            if let Some(map) = value.as_object_mut() {
                if let Some(val) = map.remove("outbounds") {
                    map.insert("endpoints".to_string(), val);
                }
            }
            return serde_json::to_string_pretty(&value).unwrap();
        }
        return json_str;
    }
}

// https://github.com/zzzgydi/clash-verge/releases/tag/v1.3.8 原版内核有可能显示ipv6，高版本的mihomo内核都是ipv4地址
pub fn build_mihomo(
    endpoints: &Vec<Endpoint>,
    configs: Vec<Warp>,
    take_count: usize,
    mihomo_template: String,
) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut vec: Vec<serde_json::Value> = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 30);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        names.push(format!("      - {}", remarks.clone()));
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let local_address = choice.get_address_vec().join(",");
            let mut local_ip = "172.16.0.2";
            let mut local_ipv6 = "";
            for item in local_address.split(',') {
                let ip_part = item.split('/').next().unwrap_or("").trim();
                if ip_part.contains('.') && ip_part.chars().filter(|c| *c == '.').count() >= 3 {
                    local_ip = ip_part; // 简单判断为 IPv4（至少包含三个点）
                } else if ip_part.contains(':') {
                    local_ipv6 = ip_part; // 判断为 IPv6（包含冒号）
                }
            }
            let (private_key, public_key, mtu) = choice.get_private_public_key_mtu(false);
            let reserved = choice.get_reserved_vec();
            let wireguard = json!(
            {
              "name": remarks,
              "type": "wireguard",
              "server": ip,
              "port": port,
              "ip": local_ip,
              "ipv6": local_ipv6,
              "public-key": public_key,
              "private-key": private_key,
              "reserved": reserved,
              "udp": true,
              "mtu": mtu
            });
            vec.push(wireguard);
        }
    }
    let mut replacements = HashMap::new();
    let proxies_str = yaml::to_string_pretty(&json!(vec));
    let proxies = text::indent_multiline(&proxies_str, "  ");
    replacements.insert("proxies".to_string(), proxies);
    replacements.insert("proxy_name".to_string(), names.join("\n"));
    text::replace_lines_with_indent_all(&mihomo_template, &replacements)
}

// hiddify-next客户端(json的测试不能使用(从warp://中成功提取的，理论上能用的)，link的warp://能用(不稳定,重试连接可能超时))
pub fn build_hiddify(
    endpoints: &Vec<Endpoint>,
    configs: Vec<Warp>,
    take_count: usize,
    version: String,
    ifp: String,
    ifps: String,
    ifpd: String,
    ifpm: String,
) -> String {
    // 使用hiddify获取的warp私钥，构建 “warp://” 的分享链接，hiddify导入时，注册warp新的wireguard私钥
    let mut link_vec = Vec::new();
    // 使用自己提供的warp私钥，构建 sing-box 的json配置，携带fake_packets_*等字段
    let mut json_vec = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 10);
    let width = endpoints_take.len().to_string().len();
    for (i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        let remarks = format!("warp-{:0width$}", i + 1, width = width);
        if version == "json" {
            let sample: Vec<Warp> = configs
                .choose_multiple(&mut rand::rng(), 2)
                .cloned()
                .collect();
            if sample.len() == 2 {
                json_vec.extend([
                    json!(
                    {
                     "type": "wireguard",
                     "tag": remarks,
                     "local_address": sample[0].get_address_vec(),
                     "private_key": sample[0].private_key,
                     "server": ip,
                     "server_port": port,
                     "peer_public_key": sample[0].public_key,
                     "reserved": sample[0].get_reserved_vec(),
                     "mtu": sample[0].mtu,
                     "fake_packets": ifp,
                     "fake_packets_size": ifps,
                     "fake_packets_delay": ifpd,
                     "fake_packets_mode": ifpm
                    }),
                    json!({
                     "type": "wireguard",
                     "tag": format!("warp-in-warp-{:0width$}", i + 1, width = width),
                     "detour": remarks,
                     "local_address": sample[1].get_address_vec(),
                     "private_key": sample[1].private_key,
                     "server": ip,
                     "server_port": port,
                     "peer_public_key": sample[1].public_key,
                     "reserved": sample[1].get_reserved_vec(),
                     "mtu": sample[1].mtu
                    }),
                ]);
            } else {
                println!("config.jsonc配置的warp => wireguard参数数量不够，还要继续添加！");
            }
        } else {
            let detour = format!(
                "&&detour=warp://{ip}:{port}?ifp={ifp}&ifps={ifps}&ifpd={ifpd}#warp-in-warp-{:0width$}",
                i + 1,
                width = width
            );
            let link = format!(
                "warp://{ip}:{port}?ifp={ifp}&ifps={ifps}&ifpd={ifpd}&ifpm={ifpm}#{remarks}{detour}"
            );
            link_vec.push(link);
        }
    }
    if json_vec.len() > 0 {
        return serde_json::to_string_pretty(&json!({"outbounds": json_vec})).unwrap();
    } else if link_vec.len() > 0 {
        return link_vec.join("\n");
    }
    return "".to_string();
}

// 构建 wireguard 的 "*.conf" 配置信息(官方客户端)
pub fn build_wireguard(endpoints: &Vec<Endpoint>, configs: Vec<Warp>, take_count: usize) -> String {
    let mut vec: Vec<String> = Vec::new();
    let endpoints_take: Vec<Endpoint> = take_endpoint_elements(endpoints, take_count, 20);
    for (_i, endpoint) in endpoints_take.iter().enumerate() {
        let (ip, port) = endpoint.get_ip_port();
        if let Some(choice) = configs.choose(&mut rand::rng()) {
            let local_address = choice.get_address_vec().join(", ");
            let config = WireGuardConfig {
                interface: InterfaceConfig {
                    private_key: choice.private_key.clone(),
                    address: local_address,
                    dns: choice
                        .dns
                        .clone()
                        .unwrap_or(format!("1.1.1.1, 2606:4700:4700::1111")),
                    mtu: choice.mtu,
                    pre_up: choice.pre_up.clone(),
                    post_up: choice.post_up.clone(),
                    pre_down: choice.pre_down.clone(),
                    post_down: choice.post_down.clone(),
                    ..Default::default()
                },
                peer: PeerConfig {
                    public_key: choice.public_key.clone(),
                    allowed_ips: choice
                        .allowed_ips
                        .clone()
                        .unwrap_or(format!("0.0.0.0/0, ::/0")),
                    endpoint: format!("{ip}:{port}"),
                    persistent_keepalive: Some(choice.persistent_keepalive.clone().unwrap_or(25)),
                    ..Default::default()
                },
            };
            vec.push(config.to_config_string());
        }
    }

    vec.join(&format!("{}", "-".repeat(70) + "\n"))
}

fn take_endpoint_elements(vec: &Vec<Endpoint>, take_count: usize, default: usize) -> Vec<Endpoint> {
    let count: usize = if take_count == 0 { default } else { take_count };
    vec.iter().take(count).cloned().collect()
}
