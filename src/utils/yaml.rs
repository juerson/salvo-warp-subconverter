use serde_json::Value;
use yaml_rust::{Yaml, YamlEmitter};

// 将 serde_json::Value 转换为 yaml_rust::Yaml
fn to_yaml(val: &Value) -> Yaml {
    match val {
        Value::Null => Yaml::Null,
        Value::Bool(b) => Yaml::Boolean(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Yaml::Integer(i)
            } else {
                Yaml::Real(n.to_string())
            }
        }
        Value::String(s) => Yaml::String(s.clone()),
        Value::Array(arr) => Yaml::Array(arr.iter().map(to_yaml).collect()),
        Value::Object(map) => {
            let mut h = yaml_rust::yaml::Hash::new();
            for (k, v) in map {
                h.insert(Yaml::String(k.clone()), to_yaml(v));
            }
            Yaml::Hash(h)
        }
    }
}

/// 将 serde_json::Value 转为格式良好的 YAML 字符串（缩进数组，不带 ---）
pub fn to_string_pretty(json: &Value) -> String {
    let yaml_val = to_yaml(json);
    let mut out_str = String::new();
    {
        let mut emitter = YamlEmitter::new(&mut out_str);
        emitter.dump(&yaml_val).unwrap();
    }
    out_str.trim_start_matches("---\n").to_string()
}
