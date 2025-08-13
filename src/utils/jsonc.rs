use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::fs;
use urlencoding::encode;

#[derive(Debug, Deserialize, Clone)]
pub struct Warp {
    pub private_key: String,
    pub public_key: String,
    pub address: String,
    pub reserved: String,
    pub mtu: u16,
    pub dns: Option<String>,
    pub pre_up: Option<String>,
    pub post_up: Option<String>,
    pub pre_down: Option<String>,
    pub post_down: Option<String>,
    pub allowed_ips: Option<String>,
    pub persistent_keepalive: Option<u32>,
}

impl Default for Warp {
    fn default() -> Self {
        Warp {
            private_key: String::new(),
            public_key: format!("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
            address: format!("172.16.0.2/32"),
            reserved: String::new(),
            mtu: 1360,
            dns: None,
            pre_up: None,
            post_up: None,
            pre_down: None,
            post_down: None,
            allowed_ips: None,
            persistent_keepalive: None,
        }
    }
}

impl Warp {
    pub fn get_private_public_key_mtu(&self, encode_str: bool) -> (String, String, u16) {
        let private_key = match encode_str {
            true => encode(&self.private_key).into_owned(),
            false => self.private_key.clone(),
        };
        let public_key = match encode_str {
            true => encode(&self.public_key).into_owned(),
            false => self.public_key.clone(),
        };

        (private_key, public_key, self.mtu)
    }
    pub fn get_address_vec(&self) -> Vec<String> {
        self.address
            .split(',')
            .map(|s| {
                let s = s.trim();
                match s {
                    s if s.contains('/') => s.to_string(),
                    s if s.contains('.') => format!("{}/32", s),
                    s if s.contains(':') => format!("{}/128", s),
                    _ => s.to_string(),
                }
            })
            .collect::<Vec<String>>()
    }
    pub fn get_reserved_vec(&self) -> Vec<u16> {
        self.reserved
            .split(",")
            .map(|s| s.trim().parse::<u16>())
            .filter_map(|r| r.ok())
            .collect()
    }
    pub fn get_allowed_ips_vec(&self) -> Vec<String> {
        self.allowed_ips
            .as_deref() // 转换为 Option<&str>
            .unwrap_or("0.0.0.0/0, ::/0")
            .split(",")
            .map(|s| s.trim().parse::<String>())
            .filter_map(|r| r.ok())
            .collect()
    }
}

pub fn load_config(path: &str) -> Result<Vec<Warp>> {
    let content =
        fs::read_to_string(path).with_context(|| format!("Failed to read file: {}", path))?;

    let configs: Vec<Warp> =
        serde_jsonc::from_str(&content).with_context(|| "Failed to parse JSONC")?;

    Ok(configs)
}

/// 清理JSON字符串不要的内容（防止JSON语法错误）
/// - 删除以 `//` 开头的注释行（含行首空白）
/// - 移除数组或对象末尾多余的逗号（逗号后紧跟换行和闭合括号）
pub fn rm_comment_lines_and_trailing_commas(s: &mut String) {
    /// 删除字符串中的注释行（以 `//` 开头，含行首空白）
    fn rm_comment_lines(s: &mut String) {
        // 取出底层字节数组，可变访问
        let bytes = unsafe { s.as_mut_vec() };

        let mut write_pos = 0;
        let mut read_pos = 0;
        while read_pos < bytes.len() {
            // 找到当前行结束（包含 '\n'）
            let line_end = match bytes[read_pos..].iter().position(|&b| b == b'\n') {
                Some(pos) => read_pos + pos + 1,
                None => bytes.len(),
            };

            // 找到行开头第一个非空白字符位置（空格或制表符）
            let first_non_ws = bytes[read_pos..line_end]
                .iter()
                .position(|&b| b != b' ' && b != b'\t')
                .map(|pos| read_pos + pos)
                .unwrap_or(line_end);

            // 判断是否是注释行
            let is_comment =
                line_end - first_non_ws >= 2 && &bytes[first_non_ws..first_non_ws + 2] == b"//";

            if !is_comment {
                // 不是注释行，将这一行移动到 write_pos
                if write_pos != read_pos {
                    bytes.copy_within(read_pos..line_end, write_pos)
                }
                write_pos += line_end - read_pos;
            }
            read_pos = line_end;
        }

        // 截断字符串，去掉多余部分
        bytes.truncate(write_pos);
    }

    /// 移除字符串中数组或对象末尾的多余逗号，如 `,` 后跟换行和闭合括号
    fn rm_trailing_commas(s: &str) -> String {
        let re = Regex::new(r",\s*\n(\s*[\]\}])").unwrap();
        re.replace_all(s, "\n$1").into_owned()
    }

    rm_comment_lines(s);
    *s = rm_trailing_commas(&s);
}
