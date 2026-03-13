//! poorly written non-json-compliant json parser

use std::{collections::HashMap, io::{BufReader, Bytes, Read}, iter::{Enumerate, Peekable}};


#[derive(Debug)]
pub enum JsonError {
    NotObject,
    NotString,
    NotNumber,
    NumberOverflow,
    KeyNotFound(String),
    UnexpectedEof,
    InvalidByte(usize),
    Io(std::io::Error),
}

impl std::error::Error for JsonError {}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JsonError::NotObject => write!(f, "not an object"),
            JsonError::NotString => write!(f, "not a string"),
            JsonError::NotNumber => write!(f, "not a number"),
            JsonError::NumberOverflow => write!(f, "number does not fit the specified type"),
            JsonError::KeyNotFound(s) => write!(f, "key not found: {s}"),
            JsonError::UnexpectedEof => write!(f, "unexpected eof while parsing json"),
            JsonError::InvalidByte(pos) => write!(f, "invalid byte at pos: {pos}"),
            JsonError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl From<std::io::Error> for JsonError {
    fn from(err: std::io::Error) -> Self {
        JsonError::Io(err)
    }
}

trait SkipWhitespace {
    fn skip_whitespaces(&mut self);
    fn next_or_err(&mut self) -> Result<Option<(usize, u8)>, std::io::Error>;
    fn next_if_or_err(&mut self, func: impl FnOnce(&(usize, u8)) -> bool) -> Result<Option<(usize, u8)>, std::io::Error>;
    fn ws_next(&mut self) -> Result<Option<(usize, u8)>, std::io::Error>;
    fn peek_or_err(&mut self) -> Result<Option<(usize, u8)>, std::io::Error>;
    fn ws_peek(&mut self) -> Result<Option<(usize, u8)>, std::io::Error>;
}

impl<I: Iterator<Item = Result<u8, std::io::Error>>> SkipWhitespace for Peekable<Enumerate<I>> {
    fn skip_whitespaces(&mut self) {
        while self.next_if(|(_, c)|
                c.as_ref().is_ok_and(|c| [b' ', b'\t', b'\n'].contains(c))
            ).is_some() {};
    }

    fn next_or_err(&mut self) -> Result<Option<(usize, u8)>, std::io::Error> {
        match self.next() {
            Some((_, Err(err))) => Err(err),
            Some((pos, Ok(c))) => Ok(Some((pos, c))),
            None => Ok(None),
        }
    }

    fn next_if_or_err(&mut self, func: impl FnOnce(&(usize, u8)) -> bool) -> Result<Option<(usize, u8)>, std::io::Error> {
        match self.peek_or_err()? {
            Some(v) => {
                if func(&v) {
                    self.next_or_err()
                } else {
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }

    fn ws_next(&mut self) -> Result<Option<(usize, u8)>, std::io::Error> {
        self.skip_whitespaces();
        self.next_or_err()
    }

    fn peek_or_err(&mut self) -> Result<Option<(usize, u8)>, std::io::Error> {
        match self.peek() {
            Some((_, Err(_))) => {
                self.next().expect("should not fail").1?;
                unreachable!();
            },
            Some((pos, Ok(c))) => Ok(Some((*pos, *c))),
            None => Ok(None),
        }
    }

    fn ws_peek(&mut self) -> Result<Option<(usize, u8)>, std::io::Error> {
        self.skip_whitespaces();
        self.peek_or_err()
    }
}

#[derive(Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Object(JsonObject),
    Array(Vec<JsonValue>),
}

impl JsonValue {
    fn read<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<Self, JsonError> {
        let (pos, c) = stream.ws_peek()?
            .ok_or(JsonError::UnexpectedEof)?;

        let value = match c {
            b'{' => Self::Object(JsonObject::read(stream)?),
            b'-'|b'0'..=b'9' => Self::read_uint(stream)?,
            b'"' => Self::String(Self::read_string(stream)?),
            b'[' => Self::Array(Self::read_array(stream)?),
            c if c.is_ascii_alphanumeric() => {
                match Self::read_ident(stream)?.as_ref() {
                    "null" => Self::Null,
                    "true" => Self::Bool(true),
                    "false" => Self::Bool(false),
                    _ => return Err(JsonError::InvalidByte(pos)),
                }
            }
            _ => return Err(JsonError::InvalidByte(pos)),
        };

        Ok(value)
    }

    fn read_string<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<String, JsonError> {
        let (pos, c) = stream.ws_next()?.ok_or(JsonError::UnexpectedEof)?;
        if c != b'"' {
            return Err(JsonError::InvalidByte(pos));
        }

        let mut s = Vec::new();
        while let Some((_, c)) = stream.next_or_err()? && c != b'"' {
            s.push(c);
        }

        let s = String::from_utf8(s)
            .map_err(std::io::Error::other)?;
        Ok(s)
    }

    fn read_uint<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<Self, JsonError> {
        let _ = stream.ws_peek()?
            .ok_or(JsonError::UnexpectedEof)?;
        let minus = stream.next_if_or_err(|(_, c)| *c == b'-')?.is_some();

        let mut s = Vec::new();
        if minus {
            s.push(b'-');
        }

        while let Some((_, c)) = stream.next_if_or_err(|(_, c)| c.is_ascii_digit())? {
            s.push(c);
        }

        let s = String::from_utf8(s)
            .map_err(std::io::Error::other)?;

        let value = if minus {
            let value: i64 = s.parse().map_err(std::io::Error::other)?;
            Self::Number(value as u64)
        } else {
            let value: u64 = s.parse().map_err(std::io::Error::other)?;
            Self::Number(value)
        };

        Ok(value)
    }

    fn read_array<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<Vec<Self>, JsonError> {
        let (pos, c) = stream.ws_next()?.ok_or(JsonError::UnexpectedEof)?;
        if c != b'[' {
            return Err(JsonError::InvalidByte(pos));
        }

        let mut values = Vec::new();

        loop {
            let value = match stream.ws_peek()?.ok_or(JsonError::UnexpectedEof)?.1 {
                b']' => break,
                _ => Self::read(stream)?,
            };
            values.push(value);

            match stream.ws_peek()?.ok_or(JsonError::UnexpectedEof)? {
                (_, b',') => {
                    stream.next();
                },
                (_, b']') => break,
                (pos, _) => return Err(JsonError::InvalidByte(pos)),
            }
        }

        stream.next_or_err()?;

        Ok(values)
    }

    fn read_ident<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<String, JsonError> {
        let mut s = Vec::new();
        while let Some((_, c)) = stream.next_if_or_err(|(_, c)| c.is_ascii_alphanumeric())? {
            s.push(c);
        }

        let s = String::from_utf8(s)
            .map_err(std::io::Error::other)?;
        Ok(s)
    }

    pub fn object(&self) -> Result<&JsonObject, JsonError> {
        if let Self::Object(obj) = self {
            Ok(obj)
        } else {
            Err(JsonError::NotObject)
        }
    }

    pub fn into_object(self) -> Result<JsonObject, JsonError> {
        if let Self::Object(obj) = self {
            Ok(obj)
        } else {
            Err(JsonError::NotObject)
        }
    }

    pub fn str(&self) -> Result<&str, JsonError> {
        if let Self::String(s) = self {
            Ok(s)
        } else {
            Err(JsonError::NotString)
        }
    }

    pub fn string(self) -> Result<String, JsonError> {
        if let Self::String(s) = self {
            Ok(s)
        } else {
            Err(JsonError::NotString)
        }
    }

    pub fn u8(&self) -> Result<u8, JsonError> {
        if let Self::Number(num) = self {
            let value = (*num)
                .try_into()
                .map_err(|_| JsonError::NumberOverflow)?;
            Ok(value)
        } else {
            Err(JsonError::NotNumber)
        }
    }

    pub fn i8(&self) -> Result<i8, JsonError> {
        self.u8().map(|num| num as i8)
    }

    pub fn u32(&self) -> Result<u32, JsonError> {
        if let Self::Number(num) = self {
            let value = (*num)
                .try_into()
                .map_err(|_| JsonError::NumberOverflow)?;
            Ok(value)
        } else {
            Err(JsonError::NotNumber)
        }
    }

    pub fn i32(&self) -> Result<i32, JsonError> {
        self.u32().map(|num| num as i32)
    }

    pub fn u64(&self) -> Result<u64, JsonError> {
        if let Self::Number(num) = self {
            Ok(*num)
        } else {
            Err(JsonError::NotNumber)
        }
    }

    pub fn i64(&self) -> Result<i64, JsonError> {
        self.u64().map(|num| num as i64)
    }
}

#[derive(Debug, PartialEq)]
pub struct JsonObject {
    pub fields: HashMap<String, JsonValue>,
}

impl JsonObject {
    fn read<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<Self, JsonError> {
        let (pos, c) = stream.ws_next()?.ok_or(JsonError::UnexpectedEof)?;
        if c != b'{' {
            return Err(JsonError::InvalidByte(pos));
        }

        let mut fields = HashMap::new();

        loop {
            let (key, value) = match stream.ws_peek()?.ok_or(JsonError::UnexpectedEof)? {
                (_, b'"') => Self::read_key_value(stream)?,
                (_, b'}') => {
                    break;
                },
                (pos, _) => return Err(JsonError::InvalidByte(pos)),
            };
            fields.insert(key, value);

            match stream.ws_peek()?.ok_or(JsonError::UnexpectedEof)? {
                (_, b',') => {
                    stream.next();
                },
                (_, b'}') => {
                    break;
                },
                (pos, _) => return Err(JsonError::InvalidByte(pos)),
            }
        }

        stream.next_or_err()?;

        Ok(Self {
            fields,
        })
    }

    fn read_key_value<R: Read>(stream: &mut Peekable<Enumerate<Bytes<R>>>) -> Result<(String, JsonValue), JsonError> {
        let key = JsonValue::read_string(stream)?;

        match stream.ws_next()? {
            Some((_, b':')) => (),
            Some((pos, _)) => return Err(JsonError::InvalidByte(pos)),
            None => return Err(JsonError::UnexpectedEof),
        }

        let value = JsonValue::read(stream)?;

        Ok((key, value))
    }

    pub fn get(&self, key: &str) -> Result<&JsonValue, JsonError> {
        self.fields.get(key)
            .ok_or_else(|| JsonError::KeyNotFound(key.to_string()))
    }

    pub fn remove(&mut self, key: &str) -> Result<JsonValue, JsonError> {
        self.fields.remove(key)
            .ok_or_else(|| JsonError::KeyNotFound(key.to_string()))
    }
}

pub struct Json;

impl Json {
    pub fn read<R: Read>(stream: R) -> Result<JsonValue, JsonError> {
        let mut stream = BufReader::new(stream)
            .bytes()
            .enumerate()
            .peekable();

        JsonValue::read(&mut stream)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque};

    use crate::helper::json::*;

    #[test]
    fn test_json_read() {
        let json_str = b"{\"test\": \"123klasdfoijenvon4\", \"a\": 1, \"b\": null  , \"c\":[1,2,3,[3,4,5,{},{ \"d\": false }]], \"d\": -3}";
        let mut stream = VecDeque::from(*json_str);
        let expected = JsonValue::Object(
            JsonObject {
                fields: HashMap::from([
                    ("test".to_string(), JsonValue::String("123klasdfoijenvon4".to_string())),
                    ("a".to_string(), JsonValue::Number(1)),
                    ("b".to_string(), JsonValue::Null),
                    ("c".to_string(), JsonValue::Array(vec![
                        JsonValue::Number(1),
                        JsonValue::Number(2),
                        JsonValue::Number(3),
                        JsonValue::Array(vec![
                            JsonValue::Number(3),
                            JsonValue::Number(4),
                            JsonValue::Number(5),
                            JsonValue::Object(
                                JsonObject { fields: HashMap::new() }
                            ),
                            JsonValue::Object(
                                JsonObject { fields: HashMap::from([
                                    ("d".to_string(), JsonValue::Bool(false))
                                ])}
                            )
                        ])
                    ])),
                    ("d".to_string(), JsonValue::Number(-3i64 as u64)),
                ])
            }
        );
        assert_eq!(Json::read(&mut stream).unwrap(), expected);
    }
}