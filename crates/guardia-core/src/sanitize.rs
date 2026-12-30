//! Names of files and autostart commands are chosen by whoever created them.
//! Before showing one, make invisible and terminal-controlling characters
//! visible, so it cannot rewrite the screen or disguise itself.

use std::path::Path;

/// Longest text shown to the user for one name or command.
const MAX_CHARS: usize = 400;

/// Control characters, line separators, and everything Unicode says is normally
/// not displayed (Default_Ignorable_Code_Point), plus the blank Braille pattern.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

pub fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        if i == MAX_CHARS {
            out.push_str("[...]");
            break;
        }
        if is_deceptive(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

pub fn path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let n = s.chars().count();
    if n <= MAX_CHARS {
        return text(&s);
    }
    // Cut in the middle: the end says which file it is.
    let start: String = s.chars().take(MAX_CHARS / 4).collect();
    let end: String = s.chars().skip(n - MAX_CHARS / 4 * 3).collect();
    format!("{}[...]{}", text(&start), text(&end))
}

/// Escapes deceptive characters inside already serialized JSON. They can only
/// occur inside strings there, so the result is the same JSON value.
pub fn json(serialized: &str) -> String {
    let mut out = String::with_capacity(serialized.len());
    for c in serialized.chars() {
        if c != '\n' && is_deceptive(c) {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_nothing_and_controls_nothing() {
        assert_eq!(text("caffè d'oro/.env"), "caffè d'oro/.env");
        assert_eq!(text("a\x1b[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(text("a\nb\r"), "a\\u{a}b\\u{d}");
        assert_eq!(text("gpj\u{202e}exe"), "gpj\\u{202e}exe");
        assert_eq!(text("\u{9b}31m"), "\\u{9b}31m");
    }

    #[test]
    fn invisible_characters_are_shown() {
        for c in ['\u{34f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{180b}', '\u{2065}', '\u{2800}']
            .into_iter()
            .chain(['\u{3164}', '\u{fe0f}', '\u{ffa0}', '\u{1d173}', '\u{e0100}', '\u{e01ef}'])
        {
            assert_eq!(text(&format!(".env{c}")), format!(".env\\u{{{:x}}}", c as u32));
        }
    }

    #[test]
    fn long_paths_keep_the_file_name() {
        let p = path(Path::new(&format!("/{}/{}/.env.{}", "a".repeat(250), "b".repeat(250), "c")));
        assert!(p.starts_with("/aaa") && p.contains("[...]") && p.ends_with("/.env.c"), "{p}");
    }

    #[test]
    fn truncates_long_text() {
        let t = text(&"x".repeat(5000));
        assert!(t.ends_with("[...]") && t.len() < 500);
    }

    #[test]
    fn json_keeps_its_value() {
        let v = serde_json::json!({ "p": "a\u{202e}b\u{9b}\u{e0001}\n\x1b" });
        let s = json(&serde_json::to_string_pretty(&v).unwrap());
        assert!(!s.chars().any(|c| c != '\n' && is_deceptive(c)));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&s).unwrap(), v);
    }
}
