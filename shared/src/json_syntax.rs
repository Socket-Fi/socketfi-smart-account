//! Bounded, allocation-free JSON grammar guard for WebAuthn metadata.
//! No number conversion: Soroban does not allow floating-point instructions.
//! String decoding and field deserialization remain the library's responsibility.
pub fn valid(input: &[u8]) -> bool {
    if core::str::from_utf8(input).is_err() {
        return false;
    }
    let mut p = Parser { input, offset: 0 };
    p.value(0).is_some() && {
        p.space();
        p.offset == input.len()
    }
}
struct Parser<'a> {
    input: &'a [u8],
    offset: usize,
}
impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.offset).copied()
    }
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.offset += 1;
        }
    }
    fn take(&mut self, b: u8) -> Option<()> {
        if self.peek() == Some(b) {
            self.offset += 1;
            Some(())
        } else {
            None
        }
    }
    fn literal(&mut self, value: &[u8]) -> Option<()> {
        if self.input.get(self.offset..self.offset + value.len())? != value {
            return None;
        }
        self.offset += value.len();
        Some(())
    }
    fn hex4(&mut self) -> Option<u16> {
        let mut value = 0u16;
        for _ in 0..4 {
            let b = self.peek()?;
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            self.offset += 1;
            value = value * 16 + u16::from(digit);
        }
        Some(value)
    }
    fn string(&mut self) -> Option<()> {
        self.take(b'"')?;
        loop {
            let b = self.peek()?;
            self.offset += 1;
            match b {
                b'"' => return Some(()),
                0..=0x1f => return None,
                b'\\' => {
                    let b = self.peek()?;
                    self.offset += 1;
                    match b {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let c = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&c) {
                                self.literal(b"\\u")?;
                                if !(0xdc00..=0xdfff).contains(&self.hex4()?) {
                                    return None;
                                }
                            } else if (0xdc00..=0xdfff).contains(&c) {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {}
            }
        }
    }
    fn digits(&mut self) -> Option<()> {
        let start = self.offset;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.offset += 1;
        }
        if self.offset > start {
            Some(())
        } else {
            None
        }
    }
    fn number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        match self.peek()? {
            b'0' => self.offset += 1,
            b'1'..=b'9' => self.digits()?,
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.offset += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.offset += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.offset += 1;
            }
            self.digits()?;
        }
        Some(())
    }
    fn value(&mut self, depth: u32) -> Option<()> {
        self.space();
        match self.peek()? {
            b'"' => self.string(),
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            b'{' | b'[' => {
                if depth >= 16 {
                    return None;
                }
                let object = self.peek() == Some(b'{');
                let end = if object { b'}' } else { b']' };
                self.offset += 1;
                self.space();
                if self.peek() == Some(end) {
                    self.offset += 1;
                    return Some(());
                }
                loop {
                    if object {
                        self.space();
                        self.string()?;
                        self.space();
                        self.take(b':')?;
                    }
                    self.value(depth + 1)?;
                    self.space();
                    if self.peek() == Some(end) {
                        self.offset += 1;
                        return Some(());
                    }
                    self.take(b',')?;
                }
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::valid;
    #[test]
    fn validates_unknown_values_without_numeric_conversion() {
        for v in [
            r#"{"x":[1,-2.3e+4,true,false,null,"\uD83D\uDE00"]}"#,
            r#"{"x":1e99999999999999999999}"#,
        ] {
            assert!(valid(v.as_bytes()));
        }
        for v in [
            r#"{"x":garbage}"#,
            r#"{"x":01}"#,
            r#"{"x":+1}"#,
            r#"{"x":NaN}"#,
            r#"{"x":1.}"#,
            r#"{"x":1e}"#,
            r#"{"x":[1,]}"#,
            r#"{"x":true false}"#,
            r#"{"x":"\q"}"#,
            r#"{"x":"\ud800"}"#,
            r#"{"x":"\udc00"}"#,
            r#"{"x":1,}"#,
            r#"{"x": [}}"#,
        ] {
            assert!(!valid(v.as_bytes()), "{v}");
        }
    }
}
