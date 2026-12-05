use std::convert::TryFrom;
use std::convert::TryInto;
use std::str;
const MAJOR_UINT: u8 = 0 << 5;
const MAJOR_NINT: u8 = 1 << 5;
const MAJOR_BYTES: u8 = 2 << 5;
const MAJOR_TEXT: u8 = 3 << 5;
const MAJOR_ARRAY: u8 = 4 << 5;
const MAJOR_MAP: u8 = 5 << 5;
const MAJOR_TAG: u8 = 6 << 5;

const CBOR_FALSE: u8 = 0xf4;
const CBOR_TRUE: u8 = 0xf5;
const CBOR_NULL: u8 = 0xf6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    UInt,
    NInt,
    Bytes,
    Text,
    Array,
    Map,
    Tag,
    Bool,
    Null,
    Other,
}

impl Type {
    fn of(byte: u8) -> Type {
        match byte & 0b111_00000 {
            MAJOR_UINT => Type::UInt,
            MAJOR_NINT => Type::NInt,
            MAJOR_BYTES => Type::Bytes,
            MAJOR_TEXT => Type::Text,
            MAJOR_ARRAY => Type::Array,
            MAJOR_MAP => Type::Map,
            MAJOR_TAG => Type::Tag,
            _ => match byte {
                CBOR_FALSE | CBOR_TRUE => Type::Bool,
                CBOR_NULL => Type::Null,
                _ => Type::Other,
            },
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Eof,
    UnexpectedType(Type),
    InvalidUtf8,
    Overflow,
    Unsupported,
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Eof => f.write_str("unexpected end of CBOR input"),
            Error::UnexpectedType(t) => write!(f, "unexpected CBOR type {:?}", t),
            Error::InvalidUtf8 => f.write_str("CBOR text is not valid UTF-8"),
            Error::Overflow => f.write_str("CBOR integer out of range"),
            Error::Unsupported => f.write_str("unsupported CBOR encoding"),
        }
    }
}

pub(crate) struct Encoder {
    encoded: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder {
            encoded: Vec::new(),
        }
    }

    pub fn major_ai(&mut self, major: u8, v: u64) {
        match v {
            0..=23 => self.encoded.push(major | v as u8),
            24..=0xff => self.encoded.extend_from_slice(&[major | 24, v as u8]),
            0x100..=0xffff => {
                self.encoded.push(major | 25);
                self.encoded.extend_from_slice(&(v as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.encoded.push(major | 26);
                self.encoded.extend_from_slice(&(v as u32).to_be_bytes());
            }
            _ => {
                self.encoded.push(major | 27);
                self.encoded.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
    pub fn object(&mut self, len: usize) {
        self.major_ai(MAJOR_MAP, len as u64);
    }
    pub fn array(&mut self, len: usize) {
        self.major_ai(MAJOR_ARRAY, len as u64);
    }
    pub fn text(&mut self, v: &str) {
        self.major_ai(MAJOR_TEXT, v.len() as u64);
        self.encoded.extend_from_slice(v.as_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.major_ai(MAJOR_BYTES, v.len() as u64);
        self.encoded.extend_from_slice(v);
    }
    pub fn u32(&mut self, v: u32) {
        self.major_ai(MAJOR_UINT, v.into());
    }
    pub fn i32(&mut self, v: i32) {
        if v >= 0 {
            self.major_ai(MAJOR_UINT, v as u64);
        } else {
            self.major_ai(MAJOR_NINT, (-1 - v) as u64);
        }
    }
    pub fn tag(&mut self, v: u64) {
        self.major_ai(MAJOR_TAG, v);
    }
    pub fn null(&mut self) {
        self.encoded.push(CBOR_NULL);
    }
    pub fn bool(&mut self, v: bool) {
        if v {
            self.encoded.push(CBOR_TRUE);
        } else {
            self.encoded.push(CBOR_FALSE);
        }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.encoded
    }
}

pub(crate) struct Decoder {
    encoded: Vec<u8>,
    index: usize,
}

impl Decoder {
    pub fn new(bytes: Vec<u8>) -> Decoder {
        Decoder {
            encoded: bytes,
            index: 0,
        }
    }

    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let start = self.index;
        let end = start
            .checked_add(n)
            .filter(|&e| e <= self.encoded.len())
            .ok_or(Error::Eof)?;
        self.index = end;
        Ok(&self.encoded[start..end])
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Eof)
    }

    pub fn peek(&self) -> Result<Type, Error> {
        self.encoded
            .get(self.index)
            .map(|&b| Type::of(b))
            .ok_or(Error::Eof)
    }

    pub fn major_ai(&mut self, major: u8) -> Result<u64, Error> {
        let byte = *self.encoded.get(self.index).ok_or(Error::Eof)?;
        if byte & 0b111_00000 != major {
            return Err(Error::UnexpectedType(Type::of(byte)));
        }
        if byte & 0b000_11111 > 27 {
            return Err(Error::Unsupported);
        }
        self.index += 1;

        Ok(match byte & 0b000_11111 {
            24 => u8::from_be_bytes(self.take_array()?).into(),
            25 => u16::from_be_bytes(self.take_array()?).into(),
            26 => u32::from_be_bytes(self.take_array()?).into(),
            27 => u64::from_be_bytes(self.take_array()?),
            ai => ai.into(),
        })
    }

    fn length(&mut self, major: u8) -> Result<usize, Error> {
        usize::try_from(self.major_ai(major)?).map_err(|_| Error::Overflow)
    }

    fn remaining(&self) -> usize {
        self.encoded.len().saturating_sub(self.index)
    }

    pub fn object(&mut self) -> Result<usize, Error> {
        let len = self.length(MAJOR_MAP)?;
        if len > self.remaining() / 2 {
            return Err(Error::Eof);
        }
        Ok(len)
    }

    pub fn array(&mut self) -> Result<usize, Error> {
        let len = self.length(MAJOR_ARRAY)?;
        if len > self.remaining() {
            return Err(Error::Eof);
        }
        Ok(len)
    }
    pub fn text(&mut self) -> Result<String, Error> {
        let size = self.length(MAJOR_TEXT)?;
        let text = str::from_utf8(self.take(size)?).map_err(|_| Error::InvalidUtf8)?;
        Ok(text.to_string())
    }
    pub fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let size = self.length(MAJOR_BYTES)?;
        Ok(self.take(size)?.to_vec())
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.major_ai(MAJOR_UINT)?).map_err(|_| Error::Overflow)
    }

    pub fn i32(&mut self) -> Result<i32, Error> {
        match self.peek()? {
            Type::UInt => i32::try_from(self.major_ai(MAJOR_UINT)?).map_err(|_| Error::Overflow),
            Type::NInt => {
                let n = self.major_ai(MAJOR_NINT)?;
                i32::try_from(n)
                    .ok()
                    .and_then(|n| (-1i32).checked_sub(n))
                    .ok_or(Error::Overflow)
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }

    pub fn tag(&mut self) -> Result<u64, Error> {
        self.major_ai(MAJOR_TAG)
    }

    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.peek()? {
            Type::Bool => {
                let v = self.encoded[self.index] == CBOR_TRUE;
                self.index += 1;
                Ok(v)
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }
    pub fn null(&mut self) -> Result<(), Error> {
        match self.peek()? {
            Type::Null => {
                self.index += 1;
                Ok(())
            }
            other => Err(Error::UnexpectedType(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy(d: &mut Decoder, e: &mut Encoder) -> Result<(), Error> {
        match d.peek()? {
            Type::UInt | Type::NInt => e.i32(d.i32()?),
            Type::Bytes => e.bytes(&d.bytes()?),
            Type::Text => e.text(&d.text()?),
            Type::Array => {
                let n = d.array()?;
                e.array(n);
                for _ in 0..n {
                    copy(d, e)?;
                }
            }
            Type::Map => {
                let n = d.object()?;
                e.object(n);
                for _ in 0..2 * n {
                    copy(d, e)?;
                }
            }
            Type::Tag => {
                e.tag(d.tag()?);
                copy(d, e)?;
            }
            Type::Bool => e.bool(d.bool()?),
            Type::Null => {
                d.null()?;
                e.null();
            }
            other => return Err(Error::UnexpectedType(other)),
        }
        Ok(())
    }

    fn roundtrip(input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut d = Decoder::new(input.to_vec());
        let mut e = Encoder::new();
        copy(&mut d, &mut e)?;
        assert_eq!(d.remaining(), 0, "trailing bytes in {:02x?}", input);
        Ok(e.into_bytes())
    }

    const APPENDIX_A: &[&str] = &[
        "00",
        "01",
        "0a",
        "17",
        "1818",
        "1819",
        "1864",
        "1903e8",
        "1a000f4240",
        "20",
        "29",
        "3863",
        "3903e7",
        "40",
        "4401020304",
        "60",
        "6161",
        "6449455446",
        "62225c",
        "62c3bc",
        "63e6b0b4",
        "64f0908591",
        "80",
        "83010203",
        "8301820203820405",
        "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        "a0",
        "a201020304",
        "a26161016162820203",
        "a56161614161626142616361436164614461656145",
        "826161a161626163",
        "c074323031332d30332d32315432303a30343a30305a",
        "c11a514b67b0",
        "c249010000000000000000",
        "d74401020304",
        "f4",
        "f5",
        "f6",
    ];

    #[test]
    fn appendix_a_roundtrip() {
        for v in APPENDIX_A {
            assert_eq!(
                roundtrip(&hex::decode(v).unwrap()),
                Ok(hex::decode(v).unwrap()),
                "{}",
                v
            );
        }
    }

    #[test]
    fn decoded_values() {
        let ints = [
            ("00", 0),
            ("17", 23),
            ("1903e8", 1000),
            ("20", -1),
            ("3903e7", -1000),
        ];
        for (v, n) in ints {
            assert_eq!(Decoder::new(hex::decode(v).unwrap()).i32(), Ok(n), "{}", v);
        }
        let mut d = Decoder::new(hex::decode("f4f5f6c1644945544644010203ff").unwrap());
        assert_eq!(d.bool(), Ok(false));
        assert_eq!(d.bool(), Ok(true));
        assert_eq!(d.null(), Ok(()));
        assert_eq!(d.tag(), Ok(1));
        assert_eq!(d.text(), Ok("IETF".to_string()));
        assert_eq!(d.bytes(), Ok(vec![1, 2, 3, 0xff]));
        let mut e = Encoder::new();
        e.bool(false);
        e.bool(true);
        e.null();

        assert_eq!(e.into_bytes(), hex::decode("f4f5f6").unwrap());
    }

    #[test]
    fn truncated_input_is_eof() {
        for v in APPENDIX_A {
            let bytes = hex::decode(v).unwrap();
            for end in 0..bytes.len() {
                assert_eq!(
                    roundtrip(&bytes[..end]),
                    Err(Error::Eof),
                    "{} cut at {}",
                    v,
                    end
                );
            }
        }
    }

    #[test]
    fn unsupported_items() {
        let cases = [
            // floats, undefined and other simple values
            ("f97c00", Error::UnexpectedType(Type::Other)),
            ("fa47c35000", Error::UnexpectedType(Type::Other)),
            ("fb3ff199999999999a", Error::UnexpectedType(Type::Other)),
            ("f7", Error::UnexpectedType(Type::Other)),
            ("f0", Error::UnexpectedType(Type::Other)),
            ("f8ff", Error::UnexpectedType(Type::Other)),
            // indefinite lengths
            ("5f42010243030405ff", Error::Unsupported),
            ("7f657374726561646d696e67ff", Error::Unsupported),
            ("9fff", Error::Unsupported),
            ("bf61610161629f0203ffff", Error::Unsupported),
            //reserved additional info 28-30
            ("1c", Error::Unsupported),
            ("3d", Error::Unsupported),
            ("5e", Error::Unsupported),
            // integers > i32
            ("1a80000000", Error::Overflow),
            ("1b000000e8d4a51000", Error::Overflow),
            ("3a80000000", Error::Overflow),
            ("3bffffffffffffffff", Error::Overflow),
        ];
        for (v, err) in cases {
            assert_eq!(roundtrip(&hex::decode(v).unwrap()), Err(err), "{}", v);
        }
    }

    #[test]
    fn integer_boundaries() {
        let u32_cases = [
            ("1affffffff", Ok(u32::MAX)),
            ("1b0000000100000000", Err(Error::Overflow)),
        ];
        for (v, expected) in u32_cases {
            assert_eq!(
                Decoder::new(hex::decode(v).unwrap()).u32(),
                expected,
                "{}",
                v
            );
        }
        let i32_cases = [
            ("1a7fffffff", Ok(i32::MAX)),
            ("1a80000000", Err(Error::Overflow)),
            ("3a7fffffff", Ok(i32::MIN)),
            ("3a80000000", Err(Error::Overflow)),
        ];
        for (v, expected) in i32_cases {
            assert_eq!(
                Decoder::new(hex::decode(v).unwrap()).i32(),
                expected,
                "{}",
                v
            );
        }
    }

    #[test]
    fn encoder_uses_shortest_form() {
        let cases: [(u32, &str); 8] = [
            (23, "17"),
            (24, "1818"),
            (255, "18ff"),
            (256, "190100"),
            (65535, "19ffff"),
            (65536, "1a00010000"),
            (u32::MAX, "1affffffff"),
            (0, "00"),
        ];
        for (n, v) in cases {
            let mut e = Encoder::new();
            e.u32(n);
            assert_eq!(e.into_bytes(), hex::decode(v).unwrap(), "{}", n);
        }
        let mut e = Encoder::new();
        e.i32(-24);
        e.i32(-25);
        e.i32(i32::MIN);
        e.tag(u64::MAX);
        assert_eq!(
            e.into_bytes(),
            hex::decode("3738183a7fffffffdbffffffffffffffff").unwrap()
        );
    }

    #[test]
    fn non_shortest_is_accepted() {
        for v in ["1805", "190005", "1a00000005", "1b0000000000000005"] {
            assert_eq!(
                roundtrip(&hex::decode(v).unwrap()),
                Ok(hex::decode("05").unwrap()),
                "{}",
                v
            );
        }
        assert_eq!(
            roundtrip(&hex::decode("580161").unwrap()),
            Ok(hex::decode("4161").unwrap())
        );
    }

    #[test]
    fn malformed_input() {
        let cases = [
            ("5affffffff", Error::Eof),     // byte string longer than the input
            ("9affffffff", Error::Eof),     // array with more items than bytes left
            ("baffffffff", Error::Eof),     // map with more items than bytes left
            ("62c328", Error::InvalidUtf8), // invalid UTF-8 in a text string
            ("61ff", Error::InvalidUtf8),
        ];
        for (v, err) in cases {
            assert_eq!(roundtrip(&hex::decode(v).unwrap()), Err(err), "{}", v);
        }
    }

    #[test]
    fn wrong_type_does_not_advance() {
        let mut d = Decoder::new(hex::decode("6161").unwrap());
        assert_eq!(d.bytes(), Err(Error::UnexpectedType(Type::Text)));
        assert_eq!(d.i32(), Err(Error::UnexpectedType(Type::Text)));
        assert_eq!(d.null(), Err(Error::UnexpectedType(Type::Text)));
        assert_eq!(d.text(), Ok("a".to_string()));
        assert_eq!(d.peek(), Err(Error::Eof));
    }
}
