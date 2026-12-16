//! Schema shaping: the single implementation behind both
//! [`SchemaShaper`](crate::SchemaShaper) and
//! [`AuthToolRegistry::materialize`](crate::AuthToolRegistry::materialize).

use std::sync::Arc;

use serde_json::Value;

use crate::capability::AuthContext;
use crate::metadata::Requirement;

pub(crate) type JsonObject = serde_json::Map<String, Value>;

/// Names in `requirements` whose capability `auth` lacks.
fn denied<'r>(requirements: &'r [Requirement], auth: &AuthContext) -> Vec<&'r str> {
    requirements
        .iter()
        .filter(|req| !auth.has(&req.capability))
        .map(|req| req.name.as_ref())
        .collect()
}

/// `schema` with the properties and variants `auth` may not see removed.
/// Returns the same `Arc` when nothing is removed.
///
/// Both kinds of removal apply in both directions: an output may be a struct
/// with gated fields, and an input may be an enum with gated variants.
pub(crate) fn shape(
    schema: &Arc<JsonObject>,
    requirements: &[Requirement],
    auth: &AuthContext,
) -> Arc<JsonObject> {
    let names = denied(requirements, auth);
    if names.is_empty() {
        return schema.clone();
    }
    let mut shaped = (**schema).clone();
    remove_variants(&mut shaped, &names);
    remove_properties(&mut shaped, &names);
    Arc::new(shaped)
}

/// Remove properties from a JSON Schema object and its `required` array.
fn remove_properties(schema: &mut JsonObject, fields: &[&str]) {
    // Remove from top-level "properties"
    if let Some(Value::Object(props)) = schema.get_mut("properties") {
        for field in fields {
            props.remove(*field);
        }
    }

    // Remove from "required" array
    if let Some(Value::Array(required)) = schema.get_mut("required") {
        required.retain(|v| v.as_str().is_none_or(|name| !fields.contains(&name)));
    }

    // Handle $defs-based schemas: if properties are referenced via $ref,
    // also check nested allOf/anyOf/oneOf at the top level
    for key in &["allOf", "anyOf", "oneOf"] {
        if let Some(Value::Array(variants)) = schema.get_mut(*key) {
            for variant in variants.iter_mut() {
                if let Value::Object(obj) = variant {
                    remove_properties(obj, fields);
                }
            }
        }
    }
}

/// Remove enum variants named in `variants`.
///
/// schemars represents a variant differently per serde enum representation,
/// so a variant is recognised structurally:
///
/// - **unit variants**: values of a string `enum` (at the root for an all-unit
///   enum, or one `oneOf` item grouping the unit variants), or a `const`;
/// - **externally tagged** (serde's default):
///   `{"additionalProperties": false, "properties": {"Name": ..}, "required": ["Name"]}`;
/// - **internally / adjacently tagged**: a required property whose schema is
///   `{"const": "Name"}` (the tag);
/// - a `title` equal to the name, or a bare `{"$ref": "#/$defs/Name"}`, for
///   hand-written schemas.
///
/// Untagged enums carry no variant names; the derive rejects `#[requires]` on
/// them.
fn remove_variants(schema: &mut JsonObject, variants: &[&str]) {
    retain_unit_values(schema, variants);
    for key in ["oneOf", "anyOf"] {
        if let Some(Value::Array(items)) = schema.get_mut(key) {
            items.retain_mut(|item| match item {
                Value::Object(obj) => {
                    !is_variant(obj, variants) && retain_unit_values(obj, variants)
                }
                _ => true,
            });
        }
    }

    // Also clean up $defs — remove definitions that are no longer referenced
    if let Some(Value::Object(defs)) = schema.get("$defs") {
        let def_names: Vec<String> = defs.keys().cloned().collect();
        let schema_str = serde_json::to_string(&schema).unwrap_or_default();
        let unused: Vec<String> = def_names
            .into_iter()
            .filter(|name| {
                let ref_str = format!("#/$defs/{}", name);
                !schema_str.contains(&ref_str) || variants.contains(&name.as_str())
            })
            .collect();

        if !unused.is_empty() {
            if let Some(Value::Object(defs)) = schema.get_mut("$defs") {
                for name in &unused {
                    // Only remove if it's a variant we're filtering
                    if variants.contains(&name.as_str()) {
                        defs.remove(name);
                    }
                }
            }
        }
    }
}

/// Drop gated names from a string `enum` (or a gated `const`). Returns whether
/// any value is left.
fn retain_unit_values(obj: &mut JsonObject, variants: &[&str]) -> bool {
    if let Some(Value::Array(values)) = obj.get_mut("enum") {
        values.retain(|v| v.as_str().is_none_or(|name| !variants.contains(&name)));
        return !values.is_empty();
    }
    !matches!(obj.get("const"), Some(Value::String(c)) if variants.contains(&c.as_str()))
}

/// Whether a `oneOf`/`anyOf` item is the schema of one of `variants`.
fn is_variant(obj: &JsonObject, variants: &[&str]) -> bool {
    let named = |name: &str| variants.contains(&name);

    if let Some(Value::String(title)) = obj.get("title") {
        if named(title) {
            return true;
        }
    }

    // A bare reference to a definition named after the variant. (A `$ref`
    // alongside other keys is e.g. an internally tagged newtype's inner type,
    // whose name says nothing about the variant.)
    if let (1, Some(Value::String(reference))) = (obj.len(), obj.get("$ref")) {
        if reference.rsplit('/').next().is_some_and(named) {
            return true;
        }
    }

    let Some(Value::Object(props)) = obj.get("properties") else {
        return false;
    };
    let required: Vec<&str> = match obj.get("required") {
        Some(Value::Array(required)) => required.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };

    // Externally tagged: an object with exactly one, required, key.
    if obj.get("additionalProperties") == Some(&Value::Bool(false)) && props.len() == 1 {
        if let Some(key) = props.keys().next() {
            if required == [key.as_str()] && named(key) {
                return true;
            }
        }
    }

    // Internally / adjacently tagged: the tag is a required `const` property.
    props.iter().any(|(key, schema)| {
        required.contains(&key.as_str())
            && matches!(schema.get("const"), Some(Value::String(c)) if named(c))
    })
}
