//! The subset of `#[serde(..)]` / `#[schemars(..)]` that decides the names a
//! field or variant has in the generated JSON Schema.
//!
//! `#[requires]` gates by schema name, so the derive must compute the same
//! name serde (and schemars, which follows serde) would: a gate keyed on the
//! Rust name of a renamed field matches nothing and leaves it visible.

use syn::meta::ParseNestedMeta;
use syn::{Attribute, LitStr, Token};

/// serde's `rename_all` rules.
#[derive(Clone, Copy)]
pub enum RenameRule {
    Lower,
    Upper,
    Pascal,
    Camel,
    Snake,
    ScreamingSnake,
    Kebab,
    ScreamingKebab,
}

impl RenameRule {
    fn parse(lit: &LitStr) -> syn::Result<Self> {
        Ok(match lit.value().as_str() {
            "lowercase" => Self::Lower,
            "UPPERCASE" => Self::Upper,
            "PascalCase" => Self::Pascal,
            "camelCase" => Self::Camel,
            "snake_case" => Self::Snake,
            "SCREAMING_SNAKE_CASE" => Self::ScreamingSnake,
            "kebab-case" => Self::Kebab,
            "SCREAMING-KEBAB-CASE" => Self::ScreamingKebab,
            other => {
                return Err(syn::Error::new(
                    lit.span(),
                    format!("unknown rename rule `{other}`"),
                ))
            }
        })
    }

    /// Mirrors `serde_derive`'s `RenameRule::apply_to_variant`.
    pub fn apply_to_variant(self, variant: &str) -> String {
        match self {
            Self::Pascal => variant.to_owned(),
            Self::Lower => variant.to_ascii_lowercase(),
            Self::Upper => variant.to_ascii_uppercase(),
            Self::Camel => variant[..1].to_ascii_lowercase() + &variant[1..],
            Self::Snake => {
                let mut snake = String::new();
                for (i, ch) in variant.char_indices() {
                    if i > 0 && ch.is_uppercase() {
                        snake.push('_');
                    }
                    snake.push(ch.to_ascii_lowercase());
                }
                snake
            }
            Self::ScreamingSnake => Self::Snake.apply_to_variant(variant).to_ascii_uppercase(),
            Self::Kebab => Self::Snake.apply_to_variant(variant).replace('_', "-"),
            Self::ScreamingKebab => Self::ScreamingSnake
                .apply_to_variant(variant)
                .replace('_', "-"),
        }
    }

    /// Mirrors `serde_derive`'s `RenameRule::apply_to_field`.
    pub fn apply_to_field(self, field: &str) -> String {
        match self {
            Self::Lower | Self::Snake => field.to_owned(),
            Self::Upper | Self::ScreamingSnake => field.to_ascii_uppercase(),
            Self::Pascal => {
                let mut pascal = String::new();
                let mut capitalize = true;
                for ch in field.chars() {
                    if ch == '_' {
                        capitalize = true;
                    } else if capitalize {
                        pascal.push(ch.to_ascii_uppercase());
                        capitalize = false;
                    } else {
                        pascal.push(ch);
                    }
                }
                pascal
            }
            Self::Camel => {
                let pascal = Self::Pascal.apply_to_field(field);
                pascal[..1].to_ascii_lowercase() + &pascal[1..]
            }
            Self::Kebab => field.replace('_', "-"),
            Self::ScreamingKebab => field.to_ascii_uppercase().replace('_', "-"),
        }
    }
}

/// A value that may differ between the serialize and deserialize directions,
/// as in `rename(serialize = "..", deserialize = "..")`.
#[derive(Clone)]
pub struct Directional<T> {
    pub serialize: Option<T>,
    pub deserialize: Option<T>,
}

impl<T> Default for Directional<T> {
    fn default() -> Self {
        Self {
            serialize: None,
            deserialize: None,
        }
    }
}

impl<T: Clone> Directional<T> {
    fn set_both(&mut self, value: T) {
        self.serialize = Some(value.clone());
        self.deserialize = Some(value);
    }

    /// Fill unset directions from `other` (used to let `#[schemars]` override
    /// `#[serde]`: schemars attributes are read first).
    fn or(mut self, other: Self) -> Self {
        self.serialize = self.serialize.or(other.serialize);
        self.deserialize = self.deserialize.or(other.deserialize);
        self
    }
}

/// Container-level attributes.
#[derive(Default)]
pub struct Container {
    pub rename_all: Directional<RenameRule>,
    pub untagged: bool,
}

/// Field- or variant-level attributes.
#[derive(Default)]
pub struct Item {
    pub rename: Directional<String>,
    pub flatten: bool,
    /// `#[serde(skip)]`: absent from the schema in both directions.
    pub skip: bool,
}

/// Consume the value of a key we don't interpret (`= expr` or `(..)`).
fn skip(meta: &ParseNestedMeta) -> syn::Result<()> {
    if meta.input.peek(Token![=]) {
        meta.value()?.parse::<syn::Expr>()?;
    } else if meta.input.peek(syn::token::Paren) {
        meta.input.parse::<proc_macro2::Group>()?;
    }
    Ok(())
}

/// `key = ".."` or `key(serialize = "..", deserialize = "..")`.
fn directional<T: Clone>(
    meta: &ParseNestedMeta,
    out: &mut Directional<T>,
    parse: impl Fn(&LitStr) -> syn::Result<T>,
) -> syn::Result<()> {
    if meta.input.peek(Token![=]) {
        out.set_both(parse(&meta.value()?.parse()?)?);
        return Ok(());
    }
    meta.parse_nested_meta(|inner| {
        let value = parse(&inner.value()?.parse()?)?;
        if inner.path.is_ident("serialize") {
            out.serialize = Some(value);
        } else if inner.path.is_ident("deserialize") {
            out.deserialize = Some(value);
        } else {
            return Err(inner.error("expected `serialize` or `deserialize`"));
        }
        Ok(())
    })
}

/// Attributes in priority order: `#[schemars]` overrides `#[serde]`.
fn tool_attrs(attrs: &[Attribute]) -> impl Iterator<Item = &Attribute> {
    let by = |name: &'static str| attrs.iter().filter(move |a| a.path().is_ident(name));
    by("schemars").chain(by("serde"))
}

impl Container {
    pub fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        for attr in tool_attrs(attrs) {
            let mut this = Directional::default();
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename_all") {
                    directional(&meta, &mut this, RenameRule::parse)
                } else if meta.path.is_ident("untagged") {
                    out.untagged = true;
                    Ok(())
                } else {
                    skip(&meta)
                }
            })?;
            out.rename_all = out.rename_all.or(this);
        }
        Ok(out)
    }
}

impl Item {
    pub fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        for attr in tool_attrs(attrs) {
            let mut this = Directional::default();
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    directional(&meta, &mut this, |lit| Ok(lit.value()))
                } else if meta.path.is_ident("flatten") {
                    out.flatten = true;
                    Ok(())
                } else if meta.path.is_ident("skip") {
                    out.skip = true;
                    Ok(())
                } else {
                    skip(&meta)
                }
            })?;
            out.rename = out.rename.or(this);
        }
        Ok(out)
    }

    /// The (serialize, deserialize) schema names of an item whose Rust name is
    /// `ident`, renamed by `rule` unless it has an explicit `rename`.
    pub fn names(
        &self,
        ident: &str,
        rule: &Directional<RenameRule>,
        apply: fn(RenameRule, &str) -> String,
    ) -> (String, String) {
        let name = |explicit: &Option<String>, rule: Option<RenameRule>| {
            explicit
                .clone()
                .unwrap_or_else(|| rule.map_or_else(|| ident.to_owned(), |r| apply(r, ident)))
        };
        (
            name(&self.rename.serialize, rule.serialize),
            name(&self.rename.deserialize, rule.deserialize),
        )
    }
}
