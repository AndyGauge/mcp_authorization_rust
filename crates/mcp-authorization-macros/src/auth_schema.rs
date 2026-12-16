use proc_macro2::TokenStream;
use quote::quote;
use syn::ext::IdentExt;
use syn::{Attribute, Data, DeriveInput, Fields, LitStr};

use crate::serde_attrs::{Container, Item, RenameRule};

pub fn derive_auth_schema(input: DeriveInput) -> TokenStream {
    match expand(&input) {
        Ok(tokens) => tokens,
        Err(err) => err.to_compile_error(),
    }
}

fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let name = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let container = Container::parse(&input.attrs)?;

    let requirements = match &input.data {
        Data::Struct(data) => struct_requirements(&data.fields, &container)?,
        Data::Enum(data) => enum_requirements(data, &container)?,
        Data::Union(_) => {
            return Err(syn::Error::new_spanned(
                &input.ident,
                "AuthSchema cannot be derived for unions",
            ));
        }
    };

    let sensitive = match &input.data {
        Data::Struct(data) => struct_sensitive(&data.fields, &container)?,
        Data::Enum(data) => enum_sensitive(data, &container)?,
        Data::Union(_) => unreachable!(),
    };

    let probes = match &input.data {
        Data::Struct(data) => field_probes(&data.fields)?,
        Data::Enum(data) => {
            let mut probes = Vec::new();
            for variant in &data.variants {
                if !Item::parse(&variant.attrs)?.skip {
                    probes.extend(field_probes(&variant.fields)?);
                }
            }
            probes
        }
        Data::Union(_) => unreachable!(),
    };

    Ok(quote! {
        impl #impl_generics ::mcp_authorization::AuthSchemaMetadata for #name #ty_generics #where_clause {
            fn requirements() -> &'static [::mcp_authorization::Requirement] {
                const REQUIREMENTS: &[::mcp_authorization::Requirement] = &[#(#requirements),*];
                REQUIREMENTS
            }

            fn sensitive() -> &'static [&'static str] {
                &[#(#sensitive),*]
            }

            fn nested_requirements(
                out: &mut ::std::vec::Vec<::mcp_authorization::NestedRequirements>,
            ) {
                #[allow(unused_imports)]
                use ::mcp_authorization::__private::{ViaMetadata as _, ViaNothing as _};
                #(#probes)*
                let _ = out;
            }
        }
    })
}

/// Whether `attrs` carry `#[sensitive]`. It takes no arguments: an argument
/// (e.g. a capability, as if it were a gate) is an error rather than ignored.
fn is_sensitive(attrs: &[Attribute]) -> syn::Result<bool> {
    let mut found = false;
    for attr in attrs.iter().filter(|a| a.path().is_ident("sensitive")) {
        if !matches!(attr.meta, syn::Meta::Path(_)) {
            return Err(syn::Error::new_spanned(
                attr,
                "#[sensitive] takes no arguments; it marks the item for redaction without \
                 hiding it (use #[requires(..)] to gate it)",
            ));
        }
        found = true;
    }
    Ok(found)
}

/// Both schema names of each `#[sensitive]` field.
fn struct_sensitive(fields: &Fields, container: &Container) -> syn::Result<Vec<String>> {
    let mut out = Vec::new();
    for field in fields {
        if !is_sensitive(&field.attrs)? {
            continue;
        }
        let Some(ident) = &field.ident else {
            return Err(syn::Error::new_spanned(
                field,
                "#[sensitive] needs a named field: tuple fields have no schema property to mark",
            ));
        };
        let (ser, de) = Item::parse(&field.attrs)?.names(
            &ident.unraw().to_string(),
            &container.rename_all,
            RenameRule::apply_to_field,
        );
        out.push(ser.clone());
        if de != ser {
            out.push(de);
        }
    }
    Ok(out)
}

/// Both schema names of each `#[sensitive]` variant.
fn enum_sensitive(data: &syn::DataEnum, container: &Container) -> syn::Result<Vec<String>> {
    let mut out = Vec::new();
    for variant in &data.variants {
        for field in &variant.fields {
            if is_sensitive(&field.attrs)? {
                return Err(syn::Error::new_spanned(
                    field,
                    "#[sensitive] on a field of an enum variant is not supported: \
                     mark the whole variant, or move the fields into a struct",
                ));
            }
        }
        if !is_sensitive(&variant.attrs)? {
            continue;
        }
        if variant.fields.is_empty() {
            return Err(syn::Error::new_spanned(
                variant,
                "#[sensitive] on a unit variant marks nothing: it carries no data",
            ));
        }
        let (ser, de) = Item::parse(&variant.attrs)?.names(
            &variant.ident.unraw().to_string(),
            &container.rename_all,
            RenameRule::apply_to_variant,
        );
        out.push(ser.clone());
        if de != ser {
            out.push(de);
        }
    }
    Ok(out)
}

/// For each field, collect the gates of its type if that type implements
/// `AuthSchemaMetadata` (resolved by autoref specialization on `Probe`, so other
/// types are fine). Flattened types must be ungated: their fields merge into
/// this schema, where their gates have no definition to apply to.
fn field_probes(fields: &Fields) -> syn::Result<Vec<TokenStream>> {
    let mut out = Vec::new();
    for field in fields {
        let item = Item::parse(&field.attrs)?;
        if item.skip {
            continue;
        }
        let ty = &field.ty;
        out.push(if item.flatten {
            quote! { (&::mcp_authorization::__private::Probe::<#ty>::new()).assert_flatten_ungated(); }
        } else {
            quote! { (&::mcp_authorization::__private::Probe::<#ty>::new()).nested_requirements(out); }
        });
    }
    Ok(out)
}

/// One `Requirement` per capability for each schema name of the item. A field
/// renamed differently per direction appears under both names (removing an
/// absent property is a no-op); several `#[requires]` mean all are needed.
fn requirements_for(names: (String, String), caps: &[TokenStream]) -> Vec<TokenStream> {
    let (ser, de) = names;
    let mut names = vec![ser];
    if !names.contains(&de) {
        names.push(de);
    }
    names
        .iter()
        .flat_map(|name| {
            caps.iter()
                .map(move |cap| quote! { ::mcp_authorization::Requirement::new(#name, #cap) })
        })
        .collect()
}

/// `#[requires("capability")]` on struct fields.
fn struct_requirements(fields: &Fields, container: &Container) -> syn::Result<Vec<TokenStream>> {
    let mut out = Vec::new();
    for field in fields {
        let caps = requires_attrs(&field.attrs)?;
        if caps.is_empty() {
            continue;
        }
        let Some(ident) = &field.ident else {
            return Err(syn::Error::new_spanned(
                field,
                "#[requires] needs a named field: tuple fields have no schema property to hide",
            ));
        };
        let item = Item::parse(&field.attrs)?;
        if item.flatten {
            return Err(syn::Error::new_spanned(
                field,
                "#[requires] is not supported on a #[serde(flatten)] field: \
                 gate the fields of the flattened type instead",
            ));
        }
        let names = item.names(
            &ident.unraw().to_string(),
            &container.rename_all,
            RenameRule::apply_to_field,
        );
        out.extend(requirements_for(names, &caps));
    }
    Ok(out)
}

/// `#[requires("capability")]` on enum variants.
fn enum_requirements(data: &syn::DataEnum, container: &Container) -> syn::Result<Vec<TokenStream>> {
    let mut out = Vec::new();
    for variant in &data.variants {
        for field in &variant.fields {
            if !requires_attrs(&field.attrs)?.is_empty() {
                return Err(syn::Error::new_spanned(
                    field,
                    "#[requires] on a field of an enum variant is not supported: \
                     gate the whole variant, or move the fields into a struct",
                ));
            }
        }
        let caps = requires_attrs(&variant.attrs)?;
        if caps.is_empty() {
            continue;
        }
        if container.untagged {
            return Err(syn::Error::new_spanned(
                variant,
                "#[requires] is not supported on a variant of a #[serde(untagged)] enum: \
                 its schema carries no variant names to match",
            ));
        }
        let item = Item::parse(&variant.attrs)?;
        let names = item.names(
            &variant.ident.unraw().to_string(),
            &container.rename_all,
            RenameRule::apply_to_variant,
        );
        out.extend(requirements_for(names, &caps));
    }
    Ok(out)
}

/// Every `#[requires(..)]` in `attrs`, as a `const` expression for the
/// capability's wire name: a string literal, or a `Capability` type (whose
/// `NAME` is used, so a typo is a compile error). Anything else spelled
/// `#[requires]` is an error: ignoring it would leave the item ungated.
fn requires_attrs(attrs: &[Attribute]) -> syn::Result<Vec<TokenStream>> {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("requires"))
        .map(|attr| {
            if let Ok(name) = attr.parse_args::<LitStr>() {
                return Ok(quote! { #name });
            }
            match attr.parse_args::<syn::TypePath>() {
                Ok(ty) => Ok(quote! { <#ty as ::mcp_authorization::Capability>::NAME }),
                Err(_) => Err(syn::Error::new_spanned(
                    attr,
                    "expected #[requires(CapabilityType)] or #[requires(\"capability_name\")]",
                )),
            }
        })
        .collect()
}
