//! Entitlements: the rights a program asks for, in the two forms a signature carries.

use plist::Value;

use crate::der;
use crate::error::{Error, Result};

const APPLICATION_16: u8 = 0x70;
const CONTEXT_16: u8 = 0xb0;

pub struct Entitlements {
    /// The file as it is. Apple's `codesign` stores it unchanged too.
    pub xml: Vec<u8>,
    pub der: Vec<u8>,
    values: plist::Dictionary,
}

impl Entitlements {
    pub fn parse(xml: &[u8]) -> Result<Entitlements> {
        let text = std::str::from_utf8(xml).ok().filter(|t| t.trim_start().starts_with('<'));
        let text = text.ok_or_else(|| Error::input("entitlements must be an XML property list"))?;
        if text.contains("<!--") {
            return Err(Error::input(
                "entitlements must not contain comments; macOS can refuse to start the program",
            ));
        }
        let values = match Value::from_reader_xml(xml) {
            Ok(Value::Dictionary(values)) => values,
            Ok(_) => return Err(Error::input("entitlements must be a dictionary")),
            Err(e) => return Err(Error::input(format!("broken entitlements: {e}"))),
        };
        let body = [der::tlv(der::INTEGER, &[1]), dictionary(&values)?].concat();
        Ok(Entitlements { xml: xml.to_vec(), der: der::tlv(APPLICATION_16, &body), values })
    }

    pub fn is_on(&self, key: &str) -> bool {
        self.values.get(key).and_then(Value::as_boolean) == Some(true)
    }

    /// The bits `codesign` copies into the code directory of a program.
    pub fn program_flags(&self) -> u64 {
        [
            ("get-task-allow", 0x10),
            ("com.apple.private.cs.debugger", 0x20),
            ("dynamic-codesigning", 0x40),
            ("com.apple.private.skip-library-validation", 0x80),
            ("com.apple.private.amfi.can-load-cdhash", 0x100),
        ]
        .iter()
        .filter(|(key, _)| self.is_on(key))
        .map(|(_, bit)| bit)
        .sum()
    }
}

fn dictionary(values: &plist::Dictionary) -> Result<Vec<u8>> {
    let mut entries: Vec<_> = values.iter().collect();
    entries.sort_by_key(|(key, _)| key.as_bytes().to_vec());
    let mut out = Vec::new();
    for (key, value) in entries {
        let value = encode(value).map_err(|e| e.at(format!("entitlement {key}")))?;
        out.extend(der::sequence(&[der::tlv(der::UTF8_STRING, key.as_bytes()), value]));
    }
    Ok(der::tlv(CONTEXT_16, &out))
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    Ok(match value {
        Value::Boolean(on) => der::tlv(der::BOOLEAN, &[if *on { 0xff } else { 0 }]),
        Value::Integer(n) => {
            let n = n.as_signed().ok_or_else(|| Error::unsupported("number above 2^63"))?;
            let bytes = n.to_be_bytes();
            // The shortest form that still has the right sign.
            let skip =
                (0..7).take_while(|i| matches!((bytes[*i], bytes[i + 1] & 0x80), (0, 0) | (0xff, 0x80)));
            der::tlv(der::INTEGER, &bytes[skip.count()..])
        }
        Value::String(text) => der::tlv(der::UTF8_STRING, text.as_bytes()),
        Value::Array(items) => der::sequence(&items.iter().map(encode).collect::<Result<Vec<_>>>()?),
        Value::Dictionary(values) => dictionary(values)?,
        _ => {
            return Err(Error::unsupported(
                "only true, false, whole numbers, text, lists and dictionaries work",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> Result<Entitlements> {
        Entitlements::parse(
            format!("<?xml version=\"1.0\"?><plist version=\"1.0\">{body}</plist>").as_bytes(),
        )
    }

    /// The expected bytes are what Apple's codesign wrote for the same entitlements.
    #[test]
    fn matches_the_form_codesign_writes() {
        let e = parse(
            "<dict><key>com.apple.security.get-task-allow</key><true/>\
             <key>b.array</key><array><string>x</string><string>y</string></array>\
             <key>a.int</key><integer>300</integer>\
             <key>c.dict</key><dict><key>z</key><false/><key>k</key><string>v</string></dict>\
             <key>com.apple.security.cs.allow-jit</key><true/></dict>",
        )
        .unwrap();
        let apple = "708190020101b0818a300b0c05612e696e740202012c30110c07622e617272617930060c01780c0179\
                     301a0c06632e64696374b01030060c016b0c017630060c017a01010030240c1f636f6d2e6170706c65\
                     2e73656375726974792e63732e616c6c6f772d6a69740101ff30260c21636f6d2e6170706c652e7365\
                     6375726974792e6765742d7461736b2d616c6c6f770101ff";
        assert_eq!(crate::requirement::hex(&e.der), apple);
        assert_eq!(e.program_flags(), 0);
        assert_eq!(parse("<dict><key>get-task-allow</key><true/></dict>").unwrap().program_flags(), 0x10);
    }

    #[test]
    fn negative_and_edge_numbers_are_short() {
        for (n, want) in
            [(0, "020100"), (127, "02017f"), (128, "02020080"), (-1, "0201ff"), (-129, "0202ff7f")]
        {
            assert_eq!(crate::requirement::hex(&encode(&Value::Integer(n.into())).unwrap()), want);
        }
    }

    #[test]
    fn broken_input_is_refused() {
        assert!(parse("<array/>").is_err());
        assert!(parse("<dict><!-- hi --></dict>").is_err());
        assert!(parse("<dict><key>a</key><real>1.5</real></dict>").is_err());
        assert!(parse("<dict><key>a</key>").is_err());
        assert!(Entitlements::parse(b"bplist00").is_err());
    }
}
