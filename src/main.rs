mod utils;

use local_ip_address::local_ip;
use salvo::prelude::*;
use std::fs::read_to_string;
use utils::{
    convert::{
        build_hiddify, build_mihomo, build_nekoray, build_singbox, build_sn_wg, build_throne,
        build_v2rayn, build_wireguard,
    },
    csv::get_endpoint_from_csv,
    jsonc::{Warp, load_config},
};

const SPECIFICATION: &str = include_str!("../使用说明.txt");

// 主程序服务端口
const SERVER_PORT: u16 = 8999;
// 文件路径
const WARP_CONFIG: &str = "config.jsonc";
const MIHOMO_TEMPLATE: &str = "template/clash.yaml";
const SINGBOX_TEMPLATE: &str = "";
// 多个备选文件路径
const DATA_FILES: &[&'static str; 2] = &["result.csv", "output.csv"];

struct QueryParams {
    target: Option<String>,
    template: Option<String>,
    loss_limit: f32,
    delay_limit: u32,
    version: String,
    ifp: String,  // fake_packets
    ifps: String, // fake_packets_size
    ifpd: String, // fake_packets_delay
    ifpm: String, // fake_packets_mode
    max_node: usize,
}

impl QueryParams {
    /// 从请求中获取参数值
    fn from_request(req: &Request) -> Self {
        Self {
            target: req.query("target"),
            template: req.query("template"),
            loss_limit: req.query("loss").unwrap_or(100.0),
            delay_limit: req.query("delay").unwrap_or(1000),
            version: req.query("version").unwrap_or_else(|| "0".to_string()),
            ifp: req.query("ifp").unwrap_or_else(|| "1-3".to_string()),
            ifps: req.query("ifps").unwrap_or_else(|| "10-30".to_string()),
            ifpd: req.query("ifpd").unwrap_or_else(|| "10-30".to_string()),
            ifpm: req.query("ifpm").unwrap_or_else(|| "m4".to_string()),
            max_node: req.query("max").unwrap_or_default(),
        }
    }
    /// 检查 target 是否存在
    fn has_target(&self) -> bool {
        self.target.is_some()
    }
}

macro_rules! print_server_address {
    ($local_ip:expr, $port:expr) => {{
        let default_ip = "127.0.0.1".parse::<std::net::IpAddr>().unwrap();
        let addr = $local_ip.unwrap_or(default_ip);
        if addr == default_ip {
            println!("Server Address: http://{0}:{1}", default_ip, $port);
        } else {
            println!(
                "Server Address: http://{0}:{1} or http://{2}:{1}",
                addr, $port, default_ip
            );
        }
    }};
}

#[tokio::main]
async fn main() {
    // 本地IP地址
    print_server_address!(local_ip(), SERVER_PORT);
    // 创建路由
    let router = Router::new()
        .get(home)
        .push(Router::with_path("sub").get(sub));
    // 绑定监听地址
    let acceptor = TcpListener::new(format!("0.0.0.0:{SERVER_PORT}"))
        .bind()
        .await;
    // 启动服务器
    Server::new(acceptor).serve(router).await;
}

#[handler]
async fn home(res: &mut Response) {
    let default_ip = "127.0.0.1".parse::<std::net::IpAddr>().unwrap();
    let addr = local_ip().unwrap_or(default_ip);
    let server_address = format!("{}:{}", addr, SERVER_PORT);
    let html_doc = SPECIFICATION.replace("${SERVER_ADDRESS}", &server_address);
    res.render(Text::Plain(html_doc));
}

#[handler]
async fn sub(req: &mut Request, res: &mut Response) -> Result<(), StatusError> {
    let configs: Vec<Warp> = load_config(WARP_CONFIG).map_err(|e| {
        eprintln!("加载配置失败: {}", e);
        StatusError::not_found()
    })?;
    let result = handle_request(req, configs).await?;
    res.render(Text::Plain(result));

    Ok(())
}

async fn handle_request(req: &mut Request, configs: Vec<Warp>) -> Result<String, StatusError> {
    let params = QueryParams::from_request(req);
    let target = match params.has_target() {
        true => params.target.as_deref(),
        false => {
            eprintln!("缺少 target 参数");
            return Err(StatusError::not_found());
        }
    };
    let template: Option<String> = params.template; // mihomo、singbox 配置模板路径
    let loss_limit = params.loss_limit; // result.cvs 数据筛选
    let delay_limit = params.delay_limit; // result.cvs 数据筛选
    let version = params.version; // hiddify、nekoray => 有效值：0、1、sn，json、link
    let ifp = params.ifp; // hiddify => fake_packets
    let ifps = params.ifps; // hiddify => fake_packets_size
    let ifpd = params.ifpd; // hiddify => fake_packets_delay
    let ifpm = params.ifpm; // hiddify => fake_packets_mode
    let max_node = params.max_node; // 自定义节点的最大数量（从result.csv中，截取前max_node个数据）

    match get_endpoint_from_csv(DATA_FILES, loss_limit, delay_limit) {
        Ok(endpoints) => {
            let body = match target {
                Some("wireguard") => build_wireguard(&endpoints, configs, max_node), // 构建 wireguard 的 "*.conf" 配置信息
                Some("sn") => build_sn_wg(&endpoints, configs, max_node), // nekobox for Android
                Some("throne") | Some("wg") => build_throne(&endpoints, configs, max_node), // nekoray v4.1.4+ for PC，以及项目更名为throne的
                Some("nekoray") | Some("nekobox") => {
                    // 使用 nekoray v4.1.4 版，测试通过："nekoray://wireguard#"、"nekoray://custom#"、"sn://wg?"
                    build_nekoray(&endpoints, configs, max_node, version)
                }
                Some("v2rayn") | Some("v2rayng") | Some("v2") => {
                    // v2rayN、v2rayNG
                    build_v2rayn(&endpoints, configs, max_node)
                }
                Some("singbox") | Some("sing-box") => {
                    let template_path = template.unwrap_or(SINGBOX_TEMPLATE.to_string());
                    if template_path.trim().is_empty() {
                        build_singbox(&endpoints, configs, max_node, version, String::new())
                    } else {
                        let singbox_template = read_template_file_or_404(&template_path)?;
                        build_singbox(&endpoints, configs, max_node, version, singbox_template)
                    }
                }
                Some("mihomo") | Some("clash") => {
                    let template_path = template.unwrap_or(MIHOMO_TEMPLATE.to_string());
                    let mihomo_template = read_template_file_or_404(&template_path)?;
                    build_mihomo(&endpoints, configs, max_node, mihomo_template)
                }
                Some("hiddify") => {
                    // 有两种专属hiddify的输出格式：link => warp:// , json => {outbounds: []}
                    build_hiddify(
                        &endpoints, configs, max_node, version, ifp, ifps, ifpd, ifpm,
                    )
                }
                _ => return Err(StatusError::not_found()),
            };
            return Ok(body);
        }
        Err(_) => return Err(StatusError::not_found()),
    }
}

fn read_template_file_or_404(path: &str) -> Result<String, StatusError> {
    match read_to_string(path) {
        Ok(content) => Ok(content),
        Err(e) => {
            eprintln!("Warning: 读取文件 \"{}\" 失败，原因: {}", path, e);
            Err(StatusError::not_found())
        }
    }
}
