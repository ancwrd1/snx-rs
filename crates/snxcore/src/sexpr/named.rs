use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, SeqAccess, Visitor},
};

/// Recognized by the S-expression serializer and deserializer, which carry the object name out of band.
pub(super) const NAMED_MARKER: &str = "$snxcore::sexpr::Named";

/// A type that is sent or received as a named S-expression object: `(name :field (value) ...)`.
pub trait NamedObject {
    const NAME: &'static str;
}

impl<T: NamedObject> NamedObject for &T {
    const NAME: &'static str = T::NAME;
}

/// Wraps a [`NamedObject`] so that it is encoded with its name, at any nesting level.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Named<T>(pub T);

impl<T: NamedObject + Serialize> Serialize for Named<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct(NAMED_MARKER, &(T::NAME, &self.0))
    }
}

impl<'de, T: NamedObject + Deserialize<'de>> Deserialize<'de> for Named<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_newtype_struct(NAMED_MARKER, NamedVisitor(PhantomData))
    }
}

struct NamedVisitor<T>(PhantomData<T>);

impl<'de, T: NamedObject + Deserialize<'de>> Visitor<'de> for NamedVisitor<T> {
    type Value = Named<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "`{}` object", T::NAME)
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_tuple(2, self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let name: String = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(0, &self))?;
        if name != T::NAME {
            let found = if name.is_empty() {
                "an unnamed object".to_owned()
            } else {
                format!("`{name}`")
            };
            return Err(A::Error::custom(format_args!(
                "expected `{}` object, found {found}",
                T::NAME
            )));
        }
        let value = seq.next_element()?.ok_or_else(|| A::Error::invalid_length(1, &self))?;
        Ok(Named(value))
    }
}
