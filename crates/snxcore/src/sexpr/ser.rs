use std::collections::BTreeMap;

use serde::{
    Serialize,
    de::value::Error,
    ser::{self, Error as _},
};

use super::{NAMED_MARKER, RAW_MARKER, SExpression};

pub(super) fn to_sexpr<T: Serialize + ?Sized>(value: &T) -> Result<SExpression, Error> {
    value.serialize(Serializer)
}

struct Serializer;

fn value<T: ToString>(v: T) -> Result<SExpression, Error> {
    Ok(SExpression::Value(v.to_string()))
}

fn variant(name: &str, value: SExpression) -> SExpression {
    SExpression::Object(None, BTreeMap::from([(name.to_owned(), value)]))
}

impl ser::Serializer for Serializer {
    type Ok = SExpression;
    type Error = Error;
    type SerializeSeq = SeqSerializer;
    type SerializeTuple = SeqSerializer;
    type SerializeTupleStruct = SeqSerializer;
    type SerializeTupleVariant = VariantSerializer<SeqSerializer>;
    type SerializeMap = MapSerializer;
    type SerializeStruct = MapSerializer;
    type SerializeStructVariant = VariantSerializer<MapSerializer>;

    fn serialize_bool(self, v: bool) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_i8(self, v: i8) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_i16(self, v: i16) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_i32(self, v: i32) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_i64(self, v: i64) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_u8(self, v: u8) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_u16(self, v: u16) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_u32(self, v: u32) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_u64(self, v: u64) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_f32(self, v: f32) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_f64(self, v: f64) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_char(self, v: char) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_str(self, v: &str) -> Result<SExpression, Error> {
        value(v)
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<SExpression, Error> {
        Err(Error::custom("byte arrays cannot be encoded as an S-expression"))
    }

    fn serialize_none(self) -> Result<SExpression, Error> {
        Ok(SExpression::Null)
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<SExpression, Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<SExpression, Error> {
        Ok(SExpression::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<SExpression, Error> {
        Ok(SExpression::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<SExpression, Error> {
        value(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<SExpression, Error> {
        let expr = value.serialize(self)?;
        match name {
            NAMED_MARKER => match expr {
                SExpression::Array(mut parts) if parts.len() == 2 => match (parts.remove(0), parts.remove(0)) {
                    (SExpression::Value(name), SExpression::Object(None, fields)) => {
                        Ok(SExpression::Object(Some(name), fields))
                    }
                    _ => Err(Error::custom("a named S-expression object must be a struct")),
                },
                _ => Err(Error::custom("invalid named S-expression object")),
            },
            RAW_MARKER => match expr {
                SExpression::Value(text) => text.parse().map_err(Error::custom),
                other => Ok(other),
            },
            _ => Ok(expr),
        }
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        name: &'static str,
        value: &T,
    ) -> Result<SExpression, Error> {
        Ok(variant(name, value.serialize(self)?))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<SeqSerializer, Error> {
        Ok(SeqSerializer(Vec::with_capacity(len.unwrap_or_default())))
    }

    fn serialize_tuple(self, len: usize) -> Result<SeqSerializer, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<SeqSerializer, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        name: &'static str,
        len: usize,
    ) -> Result<VariantSerializer<SeqSerializer>, Error> {
        Ok(VariantSerializer(name, self.serialize_seq(Some(len))?))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<MapSerializer, Error> {
        Ok(MapSerializer::default())
    }

    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<MapSerializer, Error> {
        Ok(MapSerializer::default())
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        name: &'static str,
        _len: usize,
    ) -> Result<VariantSerializer<MapSerializer>, Error> {
        Ok(VariantSerializer(name, MapSerializer::default()))
    }
}

struct SeqSerializer(Vec<SExpression>);

impl SeqSerializer {
    fn push<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.0.push(value.serialize(Serializer)?);
        Ok(())
    }
}

impl ser::SerializeSeq for SeqSerializer {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.push(value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(SExpression::Array(self.0))
    }
}

impl ser::SerializeTuple for SeqSerializer {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.push(value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(SExpression::Array(self.0))
    }
}

impl ser::SerializeTupleStruct for SeqSerializer {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.push(value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(SExpression::Array(self.0))
    }
}

#[derive(Default)]
struct MapSerializer {
    fields: BTreeMap<String, SExpression>,
    key: Option<String>,
}

impl MapSerializer {
    fn insert<T: Serialize + ?Sized>(&mut self, key: String, value: &T) -> Result<(), Error> {
        self.fields.insert(key, value.serialize(Serializer)?);
        Ok(())
    }
}

impl ser::SerializeMap for MapSerializer {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        match key.serialize(Serializer)? {
            SExpression::Value(key) => {
                self.key = Some(key);
                Ok(())
            }
            _ => Err(Error::custom("S-expression field names must be strings or numbers")),
        }
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::custom("map value without a key"))?;
        self.insert(key, value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(SExpression::Object(None, self.fields))
    }
}

impl ser::SerializeStruct for MapSerializer {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Error> {
        self.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(SExpression::Object(None, self.fields))
    }
}

struct VariantSerializer<S>(&'static str, S);

impl ser::SerializeTupleVariant for VariantSerializer<SeqSerializer> {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.1.push(value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(variant(self.0, SExpression::Array(self.1.0)))
    }
}

impl ser::SerializeStructVariant for VariantSerializer<MapSerializer> {
    type Ok = SExpression;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Error> {
        self.1.insert(key.to_owned(), value)
    }

    fn end(self) -> Result<SExpression, Error> {
        Ok(variant(self.0, SExpression::Object(None, self.1.fields)))
    }
}
