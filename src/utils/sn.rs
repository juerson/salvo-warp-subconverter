use base64::{Engine, engine::general_purpose, engine::general_purpose::URL_SAFE};
use flate2::{Compression, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Write};

/// 将字符串编码为特殊格式：
/// - 空字符串：0x81
/// - 长度为 1：0x82 + 字节
/// - 其他：最后一个字节 OR 0x80
fn encode_custom_string(s: &str) -> Vec<u8> {
    match s.chars().count() {
        0 => vec![0x81],
        1 => {
            let mut out = vec![0x82];
            out.extend(s.as_bytes());
            out
        }
        _ => {
            let mut bytes = s.as_bytes().to_vec();
            let last = bytes.pop().unwrap() | 0x80;
            bytes.push(last);
            bytes
        }
    }
}

/// u32 -> 小端字节数组
fn le_u32(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

/// WireGuard 服务信息
#[derive(Serialize, Deserialize, Debug, Default)]
struct WireGuardServer {
    server_address: String,
    server_port: u32,
}

/// WireGuard 配置
#[derive(Serialize, Deserialize, Debug, Default)]
struct WireGuardConfig {
    version: u32,
    server: WireGuardServer,
    local_address: String,
    private_key: String,
    peer_public_key: String,
    peer_pre_shared_key: String,
    mtu: u32,
    reserved: String,
}

impl WireGuardConfig {
    fn serialize(&self, output: &mut Vec<u8>) {
        output.extend(le_u32(self.version));
        output.extend(encode_custom_string(&self.server.server_address));
        output.extend(le_u32(self.server.server_port));
        output.extend(encode_custom_string(&self.local_address));
        output.extend(encode_custom_string(&self.private_key));
        output.extend(encode_custom_string(&self.peer_public_key));
        output.extend(encode_custom_string(&self.peer_pre_shared_key));
        output.extend(le_u32(self.mtu));
        output.extend(encode_custom_string(&self.reserved));
    }
}

/// 元数据配置
#[derive(Serialize, Deserialize, Debug, Default)]
struct SnMetadata {
    extra_version: u32,
    name: String,
    custom_outbound_json: String,
    custom_config_json: String,
}

impl SnMetadata {
    fn serialize(&self, output: &mut Vec<u8>) {
        output.extend(le_u32(self.extra_version));
        output.extend(encode_custom_string(&self.name));
        output.extend(encode_custom_string(&self.custom_outbound_json));
        output.extend(encode_custom_string(&self.custom_config_json));
    }
}

/// 完整配置结构
#[derive(Serialize, Deserialize, Debug, Default)]
struct WireGuardFull {
    wireguard_config: WireGuardConfig,
    sn_meta: SnMetadata,
}

impl WireGuardFull {
    fn to_sn_link(&self) -> String {
        // 序列化配置数据
        let mut raw_bytes = Vec::new();
        self.wireguard_config.serialize(&mut raw_bytes);
        self.sn_meta.serialize(&mut raw_bytes);

        // 压缩 + Base64
        let mut encoder = ZlibEncoder::new(Cursor::new(Vec::new()), Compression::default());
        encoder.write_all(&raw_bytes).expect("Compression failed");
        let compressed = encoder.finish().expect("Finish failed").into_inner();
        let base64_encoded = URL_SAFE.encode(compressed);

        format!("sn://wg?{}", base64_encoded)
    }
}

/// 输入的字符串格式："121,102,72"
pub fn encode_from_decimal_str(input: &str) -> String {
    let bytes: Vec<u8> = input
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect();

    general_purpose::STANDARD.encode(&bytes)
}

/// 生成 sn://wg? 链接
pub fn generate_nekobox_sn_link(
    server_address: String,
    server_port: u32,
    remarks: String, // 只能传入 ASCII 表的字符，传入其它字符，有问题
    local_address: String,
    private_key: String,
    peer_public_key: String,
    pre_shared_key: String,
    mtu: u32,
    reserved: String,
) -> String {
    let config = WireGuardConfig {
        version: 2,
        server: WireGuardServer {
            server_address,
            server_port,
        },
        local_address,
        private_key,
        peer_public_key,
        peer_pre_shared_key: pre_shared_key,
        mtu,
        reserved: encode_from_decimal_str(&reserved),
    };

    let metadata = SnMetadata {
        extra_version: 1,
        name: remarks,
        custom_outbound_json: "".to_string(),
        custom_config_json: "".to_string(),
    };

    let full = WireGuardFull {
        wireguard_config: config,
        sn_meta: metadata,
    };

    full.to_sn_link()
}

#[test]
fn test_sn() {
    let sn_link = generate_nekobox_sn_link(
        "162.159.195.153".to_string(),
        988,
        "warp-001".to_string(),
        "172.16.0.2/32,2606:4700:110:8cba:429:4a8:3eb:db98/128".to_string(),
        "yBn7h5bs/4o8na6jIegRVm0Hhfv509nLqFVOSBgpEG4=".to_string(),
        "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_string(),
        "".to_string(),
        1360,
        "aTWM".to_string(),
    );

    println!("SN 链接：{}", sn_link);
}
