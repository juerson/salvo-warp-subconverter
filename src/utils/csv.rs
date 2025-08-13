use csv::Reader;
use std::{fs::File, io};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

impl Endpoint {
    pub fn get_ip_port(&self) -> (String, u16) {
        let ip = self.ip.clone();
        let port = self.port;
        (ip, port)
    }
}

// 尝试依次打开多个路径，直到成功
fn try_open(paths: &[&str]) -> io::Result<File> {
    for path in paths {
        if let Ok(file) = File::open(path) {
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "找不到可用的文件路径",
    ))
}

// 搜寻目标字段的位置（忽略大小写与格式）
fn match_column<'a>(headers: &'a csv::StringRecord, candidates: &[&str]) -> Option<usize> {
    for (i, col) in headers.iter().enumerate() {
        let normalized = col.to_lowercase().replace(" ", "").replace("：", ":");
        for &target in candidates {
            if normalized == target.to_lowercase().replace(" ", "") {
                return Some(i);
            }
        }
    }
    None
}

// 清除csv数据中的空格以及后面的单位
fn clean_suffix<'a>(s: &'a str, suffix: &str) -> &'a str {
    s.trim().trim_end_matches(suffix).trim()
}

/// 从warp优先IP的csv文件中获取warp的endpoint地址
pub fn get_endpoint_from_csv(
    file_paths: &[&str],
    loss_limit: f32,
    delay_limit: u32,
) -> io::Result<Vec<Endpoint>> {
    let file = try_open(file_paths)?;
    let mut rdr = Reader::from_reader(file);
    let headers = rdr.headers()?.clone();

    let ip_port_col = match_column(&headers, &["ip:port", "ip：port", "IP:PORT", "Ip:Port"])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "未找到 IP:PORT 字段"))?;

    let loss_col = match_column(&headers, &["loss", "丢包", "丢失率", "丢包率"]);
    let delay_col = match_column(&headers, &["delay", "延迟", "延时", "rtt", "平均延迟(ms)"]);

    if loss_col.is_none() && delay_col.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "未找到 LOSS 或 DELAY 字段",
        ));
    }

    let results = rdr
        .records()
        .filter_map(|rec| {
            let record = rec.ok()?;

            let ip_port = record.get(ip_port_col)?.trim();
            let (ip, port_str) = ip_port.split_once(':')?;
            let port = port_str.trim().parse().ok()?;

            let loss_ok = loss_col.map(|idx| {
                let raw = clean_suffix(record.get(idx).unwrap_or(""), "%");
                let val: f32 = raw.parse().unwrap_or(100.0);
                val < loss_limit
            });

            let delay_ok = delay_col.map(|idx| {
                let raw = clean_suffix(record.get(idx).unwrap_or(""), "ms");
                let val: u32 = raw.parse().unwrap_or(9999);
                val < delay_limit
            });

            // 考虑loss和delay都有，或者只筛选其中一个
            let pass = match (loss_ok, delay_ok) {
                (Some(l), Some(d)) => l && d,
                (Some(l), None) => l,
                (None, Some(d)) => d,
                (None, None) => false,
            };
            if pass {
                Some(Endpoint {
                    ip: ip.trim().to_string(),
                    port,
                })
            } else {
                None
            }
        })
        .collect();

    Ok(results)
}
