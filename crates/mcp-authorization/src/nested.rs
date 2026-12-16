//! Gates on types nested inside a tool's input or output.
//!
//! schemars puts a named nested type's schema in `$defs`, shared by every place
//! that refers to it. `#[derive(AuthSchema)]` collects, for each field type that
//! also derives `AuthSchema` (directly or inside `Option`, `Vec`, `Box`, maps,
//! ...), that type's gates keyed by its `$defs` name; shaping then applies them
//! inside `$defs`.

use std::borrow::Cow;
use std::marker::PhantomData;

use schemars::JsonSchema;

use crate::metadata::{AuthSchemaMetadata, NestedRequirements};

/// Append `T`'s gates (if it has a `$defs` entry) and those of the types
/// nested in it. Each type is visited once, which also ends recursion.
///
/// # Panics
///
/// If `T` has gates but schemars inlines its schema (no `$defs` entry to shape),
/// or if two different nested types share a `$defs` name.
pub fn collect<T: AuthSchemaMetadata + JsonSchema + ?Sized>(out: &mut Vec<NestedRequirements>) {
    if T::inline_schema() {
        // Containers (`Option`, `Vec`, ...) are inlined and gate nothing
        // themselves: look inside. A gated type that is inlined cannot be
        // shaped, so refuse rather than leak.
        assert!(
            T::requirements().is_empty() && T::sensitive().is_empty(),
            "`{}` has #[requires] or #[sensitive] markers but its schema is inlined \
             (#[schemars(inline)]), so they cannot be applied; remove the inline attribute",
            T::schema_name(),
        );
        T::nested_requirements(out);
        return;
    }
    let id = T::schema_id();
    if out.iter().any(|n| n.schema_id == id) {
        return;
    }
    let name = T::schema_name();
    if let Some(other) = out.iter().find(|n| n.definition == name) {
        panic!(
            "two different nested types, `{}` and `{id}`, share the schema name `{name}`; \
             schemars renames one of them in `$defs`, so their #[requires] gates cannot be \
             matched — give one a distinct #[schemars(rename = \"..\")]",
            other.schema_id,
        );
    }
    out.push(NestedRequirements {
        definition: name,
        schema_id: id,
        requirements: Cow::Borrowed(T::requirements()),
        sensitive: T::sensitive(),
    });
    T::nested_requirements(out);
}

/// `T`'s fields are merged into the enclosing schema, so its gates have no
/// definition to apply to. Refuse rather than leak.
///
/// # Panics
///
/// If `T` has `#[requires]` gates.
pub fn assert_flatten_ungated<T: AuthSchemaMetadata + JsonSchema + ?Sized>() {
    let mut nested = Vec::new();
    T::nested_requirements(&mut nested);
    assert!(
        T::requirements().is_empty() && nested.iter().all(|n| n.requirements.is_empty()),
        "`{}` is #[serde(flatten)]ed and has #[requires] gates, which are not supported \
         on flattened types; gate the fields of the enclosing type instead",
        T::schema_name(),
    );
}

/// Dispatch on whether a field type implements `AuthSchemaMetadata`, without
/// requiring it to (autoref specialization; only for concrete types — a field
/// whose type is a generic parameter is not traversed).
pub struct Probe<T: ?Sized>(PhantomData<T>);

impl<T: ?Sized> Probe<T> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

pub trait ViaMetadata {
    fn nested_requirements(&self, out: &mut Vec<NestedRequirements>);
    fn assert_flatten_ungated(&self);
}

impl<T: AuthSchemaMetadata + JsonSchema + ?Sized> ViaMetadata for Probe<T> {
    fn nested_requirements(&self, out: &mut Vec<NestedRequirements>) {
        collect::<T>(out);
    }
    fn assert_flatten_ungated(&self) {
        assert_flatten_ungated::<T>();
    }
}

pub trait ViaNothing {
    fn nested_requirements(&self, out: &mut Vec<NestedRequirements>);
    fn assert_flatten_ungated(&self);
}

impl<T: ?Sized> ViaNothing for &Probe<T> {
    fn nested_requirements(&self, _: &mut Vec<NestedRequirements>) {}
    fn assert_flatten_ungated(&self) {}
}

/// Containers schemars inlines: no gates of their own, look inside.
macro_rules! container {
    ($(impl<$($p:ident),*> for $ty:ty => $inner:ident $(where $($w:tt)*)?;)*) => {$(
        impl<$($p),*> AuthSchemaMetadata for $ty
        where
            $inner: AuthSchemaMetadata + JsonSchema,
            $ty: JsonSchema,
            $($($w)*)?
        {
            fn requirements() -> &'static [crate::Requirement] {
                &[]
            }
            fn nested_requirements(out: &mut Vec<NestedRequirements>) {
                collect::<$inner>(out);
            }
        }
    )*};
}

container! {
    impl<T> for Option<T> => T;
    impl<T> for Vec<T> => T;
    impl<T> for std::collections::VecDeque<T> => T;
    impl<T> for std::collections::BTreeSet<T> => T;
    impl<T, S> for std::collections::HashSet<T, S> => T;
    impl<T> for Box<T> => T;
    impl<T> for std::sync::Arc<T> => T;
    impl<T> for std::rc::Rc<T> => T;
    impl<K, V> for std::collections::BTreeMap<K, V> => V;
    impl<K, V, S> for std::collections::HashMap<K, V, S> => V;
}

impl<T, const N: usize> AuthSchemaMetadata for [T; N]
where
    T: AuthSchemaMetadata + JsonSchema,
{
    fn requirements() -> &'static [crate::Requirement] {
        &[]
    }
    fn nested_requirements(out: &mut Vec<NestedRequirements>) {
        collect::<T>(out);
    }
}
