use crate::error::{PackageError, Result};

/// Returns `true` if `ch` is a legal XML 1.0 character (Fifth Edition, section 2.2).
pub fn is_valid_xml_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Reject any string containing XML 1.0 forbidden characters (such as NUL or C0 control chars).
pub fn validate_xml_chars(s: &str, context: &str) -> Result<()> {
    for ch in s.chars() {
        if !is_valid_xml_char(ch) {
            return Err(PackageError::unsupported(format!(
                "{context} contains illegal XML 1.0 character U+{:04X}",
                ch as u32
            )));
        }
    }
    Ok(())
}

/// Strictly validate that `xml` is a well-formed XML 1.0 document whose single root
/// element is named `expected_root`.
pub fn validate_well_formed_xml(
    xml: &str,
    expected_root: &str,
    format: &'static str,
) -> Result<()> {
    for ch in xml.chars() {
        if !is_valid_xml_char(ch) {
            return Err(PackageError::invalid_format(
                format,
                format!("XML contains illegal XML 1.0 character U+{:04X}", ch as u32),
            ));
        }
    }

    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    // Optional UTF-8 BOM
    if xml.starts_with('\u{FEFF}') {
        i = 3;
    }

    let mut stack: Vec<String> = Vec::new();
    let mut saw_root = false;

    while i < len {
        if bytes[i] == b'<' {
            if xml[i..].starts_with("<!--") {
                let end = xml[i + 4..].find("-->").ok_or_else(|| {
                    PackageError::invalid_format(format, "unterminated XML comment")
                })?;
                if xml[i + 4..i + 4 + end].contains("--") {
                    return Err(PackageError::invalid_format(
                        format,
                        "XML comment contains '--'",
                    ));
                }
                i += 4 + end + 3;
                continue;
            }
            if xml[i..].starts_with("<![CDATA[") {
                if stack.is_empty() {
                    return Err(PackageError::invalid_format(
                        format,
                        "CDATA outside root element",
                    ));
                }
                let end = xml[i + 9..].find("]]>").ok_or_else(|| {
                    PackageError::invalid_format(format, "unterminated CDATA section")
                })?;
                i += 9 + end + 3;
                continue;
            }
            if xml[i..].starts_with("<?") {
                let end = xml[i + 2..].find("?>").ok_or_else(|| {
                    PackageError::invalid_format(format, "unterminated XML processing instruction")
                })?;
                i += 2 + end + 2;
                continue;
            }
            if xml[i..].starts_with("<!DOCTYPE") {
                if saw_root || !stack.is_empty() {
                    return Err(PackageError::invalid_format(
                        format,
                        "misplaced DOCTYPE declaration",
                    ));
                }
                i = skip_doctype(xml, i, format)?;
                continue;
            }
            if xml[i..].starts_with("</") {
                i += 2;
                let name = parse_xml_name(xml, &mut i, format)?;
                skip_ws(bytes, &mut i);
                if i >= len || bytes[i] != b'>' {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("malformed closing tag </{name}>"),
                    ));
                }
                i += 1;
                match stack.pop() {
                    Some(open) if open == name => {}
                    Some(open) => {
                        return Err(PackageError::invalid_format(
                            format,
                            format!("mismatched XML closing tag </{name}> for <{open}>"),
                        ));
                    }
                    None => {
                        return Err(PackageError::invalid_format(
                            format,
                            format!("unexpected XML closing tag </{name}>"),
                        ));
                    }
                }
                continue;
            }

            // Start or self-closing tag
            if saw_root && stack.is_empty() {
                return Err(PackageError::invalid_format(
                    format,
                    "multiple root XML elements",
                ));
            }
            i += 1;
            let name = parse_xml_name(xml, &mut i, format)?;
            if !saw_root {
                if name != expected_root {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("expected root XML element <{expected_root}>, got <{name}>"),
                    ));
                }
                saw_root = true;
            }

            // Parse attributes until '>' or '/>'
            let mut self_closing = false;
            loop {
                let before_ws = i;
                skip_ws(bytes, &mut i);
                if i >= len {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("unterminated XML tag <{name}>"),
                    ));
                }
                if bytes[i] == b'>' {
                    i += 1;
                    break;
                }
                if xml[i..].starts_with("/>") {
                    self_closing = true;
                    i += 2;
                    break;
                }
                if i == before_ws {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("missing whitespace before attribute in <{name}>"),
                    ));
                }
                let _attr_name = parse_xml_name(xml, &mut i, format)?;
                skip_ws(bytes, &mut i);
                if i >= len || bytes[i] != b'=' {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("expected '=' after attribute in <{name}>"),
                    ));
                }
                i += 1;
                skip_ws(bytes, &mut i);
                if i >= len || (bytes[i] != b'"' && bytes[i] != b'\'') {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("expected quoted attribute value in <{name}>"),
                    ));
                }
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < len && bytes[i] != quote {
                    if bytes[i] == b'<' {
                        return Err(PackageError::invalid_format(
                            format,
                            "unescaped '<' inside XML attribute value",
                        ));
                    }
                    i += 1;
                }
                if i >= len {
                    return Err(PackageError::invalid_format(
                        format,
                        format!("unterminated attribute value in <{name}>"),
                    ));
                }
                validate_entity_refs(&xml[val_start..i], format)?;
                i += 1; // closing quote
            }

            if !self_closing {
                stack.push(name);
            }
        } else {
            let text_start = i;
            while i < len && bytes[i] != b'<' {
                i += 1;
            }
            let text = &xml[text_start..i];
            if stack.is_empty() {
                if text
                    .bytes()
                    .any(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                {
                    return Err(PackageError::invalid_format(
                        format,
                        "unexpected text outside root XML element",
                    ));
                }
            } else {
                if text.contains("]]>") {
                    return Err(PackageError::invalid_format(
                        format,
                        "illegal ']]>' in XML text content",
                    ));
                }
                validate_entity_refs(text, format)?;
            }
        }
    }

    if !saw_root {
        return Err(PackageError::invalid_format(
            format,
            format!("missing root XML element <{expected_root}>"),
        ));
    }
    if let Some(unclosed) = stack.last() {
        return Err(PackageError::invalid_format(
            format,
            format!("unclosed XML element <{unclosed}>"),
        ));
    }
    Ok(())
}

/// Unescape standard XML 1.0 predefined entities and numeric character references.
pub fn unescape_xml(input: &str, format: &'static str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or_else(|| {
            PackageError::invalid_format(format, "unterminated XML entity reference")
        })?;
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with('#') => {
                let code = if let Some(hex) = ent.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else {
                    ent[1..].parse::<u32>()
                }
                .map_err(|_| {
                    PackageError::invalid_format(
                        format,
                        format!("invalid numeric XML character reference '&{ent};'"),
                    )
                })?;
                let ch = char::from_u32(code)
                    .filter(|&c| is_valid_xml_char(c))
                    .ok_or_else(|| {
                        PackageError::invalid_format(
                            format,
                            format!("illegal XML character reference '&{ent};'"),
                        )
                    })?;
                out.push(ch);
            }
            _ => {
                return Err(PackageError::invalid_format(
                    format,
                    format!("unknown XML entity reference '&{ent};'"),
                ));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_entity_refs(text: &str, format: &'static str) -> Result<()> {
    if text.contains('&') {
        let _ = unescape_xml(text, format)?;
    }
    Ok(())
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn parse_xml_name(xml: &str, i: &mut usize, format: &'static str) -> Result<String> {
    let start = *i;
    let mut chars = xml[*i..].char_indices();
    match chars.next() {
        Some((_, ch)) if ch.is_ascii_alphabetic() || ch == '_' || ch == ':' => {
            *i = start + ch.len_utf8();
        }
        _ => {
            return Err(PackageError::invalid_format(
                format,
                "invalid XML element or attribute name",
            ));
        }
    }
    for (off, ch) in chars {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
            *i = start + off + ch.len_utf8();
        } else {
            break;
        }
    }
    Ok(xml[start..*i].to_string())
}

fn skip_doctype(xml: &str, mut i: usize, format: &'static str) -> Result<usize> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < len {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'<' {
            depth += 1;
        } else if b == b'>' {
            depth -= 1;
            if depth == 0 {
                return Ok(i + 1);
            }
        }
        i += 1;
    }
    Err(PackageError::invalid_format(
        format,
        "unterminated DOCTYPE declaration",
    ))
}
