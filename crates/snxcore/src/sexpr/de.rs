use std::{collections::BTreeMap, iter};

use num_traits::Num;
use serde::{
    de::{
        DeserializeOwned, DeserializeSeed, EnumAccess, Error as _, IntoDeserializer, Unexpected, VariantAccess,
        Visitor,
        value::{Error, MapDeserializer, SeqDeserializer},
    },
    forward_to_deserialize_any,
};

use super::{NAMED_MARKER, RAW_MARKER, SExpression};

static NO_FIELDS: BTreeMap<String, SExpression> = BTreeMap::new();

/// S-expression values carry no type, so each value is parsed as the type the target field asks for.
pub(super) fn from_sexpr<T: DeserializeOwned>(expr: &SExpression) -> Result<T, Error> {
    T::deserialize(Node::Expr(expr))
}

#[derive(Clone, Copy)]
enum Node<'a> {
    Expr(&'a SExpression),
    Fields(&'a BTreeMap<String, SExpression>),
    Name(&'a str),
}

impl<'a> Node<'a> {
    fn value(self) -> Option<&'a str> {
        match self {
            Node::Expr(SExpression::Value(v)) => Some(v),
            Node::Name(v) => Some(v),
            _ => None,
        }
    }

    fn unexpected(self) -> Unexpected<'a> {
        match self {
            Node::Expr(SExpression::Null) => Unexpected::Unit,
            Node::Expr(SExpression::Value(v)) => Unexpected::Str(v),
            Node::Name(v) => Unexpected::Str(v),
            Node::Expr(SExpression::Object(..)) | Node::Fields(_) => Unexpected::Map,
            Node::Expr(SExpression::Array(_)) => Unexpected::Seq,
        }
    }

    fn is_empty(self) -> bool {
        matches!(self, Node::Expr(SExpression::Null)) || self.value().is_some_and(str::is_empty)
    }
}

fn parse_int<T: Num>(v: &str) -> Result<T, Error> {
    match v.strip_prefix("0x") {
        Some(hex) => T::from_str_radix(hex, 16),
        None => T::from_str_radix(v, 10),
    }
    .map_err(|_| Error::invalid_value(Unexpected::Str(v), &"an integer"))
}

macro_rules! deserialize_parsed {
    ($($method:ident => $visit:ident: $parse:expr,)*) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
                match self.value() {
                    Some(v) => visitor.$visit($parse(v)?),
                    None => self.deserialize_any(visitor),
                }
            }
        )*
    };
}

impl<'de> serde::Deserializer<'de> for Node<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Node::Expr(SExpression::Null) => visitor.visit_unit(),
            Node::Expr(SExpression::Value(v)) => visitor.visit_str(v),
            Node::Name(v) => visitor.visit_str(v),
            Node::Expr(SExpression::Object(_, fields)) | Node::Fields(fields) => {
                let mut map = MapDeserializer::new(fields.iter().map(|(k, v)| (k.as_str(), Node::Expr(v))));
                let value = visitor.visit_map(&mut map)?;
                map.end()?;
                Ok(value)
            }
            Node::Expr(SExpression::Array(items)) => {
                let mut seq = SeqDeserializer::new(items.iter().map(Node::Expr));
                let value = visitor.visit_seq(&mut seq)?;
                seq.end()?;
                Ok(value)
            }
        }
    }

    deserialize_parsed! {
        deserialize_bool => visit_bool: |v: &str| v.parse().map_err(|_| Error::invalid_value(Unexpected::Str(v), &"a boolean")),
        deserialize_i8 => visit_i8: parse_int,
        deserialize_i16 => visit_i16: parse_int,
        deserialize_i32 => visit_i32: parse_int,
        deserialize_i64 => visit_i64: parse_int,
        deserialize_u8 => visit_u8: parse_int,
        deserialize_u16 => visit_u16: parse_int,
        deserialize_u32 => visit_u32: parse_int,
        deserialize_u64 => visit_u64: parse_int,
        deserialize_f32 => visit_f32: |v: &str| v.parse().map_err(|_| Error::invalid_value(Unexpected::Str(v), &"a number")),
        deserialize_f64 => visit_f64: |v: &str| v.parse().map_err(|_| Error::invalid_value(Unexpected::Str(v), &"a number")),
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_empty() {
            visitor.visit_seq(SeqDeserializer::new(iter::empty::<Node>()))
        } else {
            self.deserialize_any(visitor)
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.is_empty() {
            visitor.visit_map(MapDeserializer::new(iter::empty::<(&str, Node)>()))
        } else {
            self.deserialize_any(visitor)
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, Error> {
        match name {
            NAMED_MARKER => {
                let (name, fields) = match self {
                    Node::Expr(SExpression::Object(name, fields)) => (name.as_deref().unwrap_or_default(), fields),
                    Node::Expr(SExpression::Value(name)) => (name.as_str(), &NO_FIELDS),
                    _ => return Err(Error::invalid_type(self.unexpected(), &visitor)),
                };
                let mut seq = SeqDeserializer::new([Node::Name(name), Node::Fields(fields)].into_iter());
                let value = visitor.visit_seq(&mut seq)?;
                seq.end()?;
                Ok(value)
            }
            RAW_MARKER => match self {
                Node::Expr(SExpression::Object(Some(name), fields)) => visitor.visit_enum(NamedFields { name, fields }),
                _ => self.deserialize_any(visitor),
            },
            _ => visitor.visit_newtype_struct(self),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self.value() {
            Some(v) => visitor.visit_enum(v.into_deserializer()),
            None => self.deserialize_any(visitor),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    forward_to_deserialize_any! {
        char str string bytes byte_buf tuple tuple_struct identifier
    }
}

/// Hands a named object to the `SExpression` visitor as an enum variant whose name is the object name.
struct NamedFields<'a> {
    name: &'a str,
    fields: &'a BTreeMap<String, SExpression>,
}

impl<'de> EnumAccess<'de> for NamedFields<'_> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), Error> {
        Ok((seed.deserialize(Node::Name(self.name))?, self))
    }
}

impl<'de> VariantAccess<'de> for NamedFields<'_> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        Err(Error::invalid_type(Unexpected::Map, &"unit variant"))
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        seed.deserialize(Node::Fields(self.fields))
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        serde::Deserializer::deserialize_any(Node::Fields(self.fields), visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Error> {
        serde::Deserializer::deserialize_map(Node::Fields(self.fields), visitor)
    }
}

impl IntoDeserializer<'_, Error> for Node<'_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}
