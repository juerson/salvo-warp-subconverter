use regex::Regex;
use std::collections::HashMap;

pub fn replace_lines_with_indent_all(
    content: &str,
    replacements: &HashMap<String, String>,
) -> String {
    let re = Regex::new(r"\$\{(\w+)\}").unwrap();

    content
        .lines()
        .flat_map(|line| {
            if let Some(caps) = re.captures(line) {
                let key = &caps[1];
                if let Some(replacement) = replacements.get(key) {
                    return replacement
                        .lines()
                        .map(|l| l.to_string())
                        .collect::<Vec<_>>();
                }
            }
            vec![line.to_string()]
        })
        .collect::<Vec<String>>()
        .join("\n")
}

pub fn indent_multiline(text: &str, indent: &str) -> String {
    text.lines()
        .map(|line| format!("{}{}", indent, line))
        .collect::<Vec<_>>()
        .join("\n")
}
