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

/// `schema` with the properties `auth` may not see removed. Returns the same
/// `Arc` when nothing is removed.
pub(crate) fn shape_input(
    schema: &Arc<JsonObject>,
    requirements: &[Requirement],
    auth: &AuthContext,
) -> Arc<JsonObject> {
    let fields = denied(requirements, auth);
    if fields.is_empty() {
        return schema.clone();
    }
    let mut shaped = (**schema).clone();
    remove_properties(&mut shaped, &fields);
    Arc::new(shaped)
}

/// `schema` with the variants `auth` may not see removed. Returns the same
/// `Arc` when nothing is removed.
pub(crate) fn shape_output(
    schema: &Arc<JsonObject>,
    requirements: &[Requirement],
    auth: &AuthContext,
) -> Arc<JsonObject> {
    let variants = denied(requirements, auth);
    if variants.is_empty() {
        return schema.clone();
    }
    let mut shaped = (**schema).clone();
    remove_variants(&mut shaped, &variants);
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

/// Remove variants from oneOf/anyOf in a JSON Schema.
///
/// Matches variants by checking:
/// 1. `title` field
/// 2. `$ref` ending (e.g. `#/$defs/ReroutedSuccess`)
/// 3. Internally tagged enum discriminator value
fn remove_variants(schema: &mut JsonObject, variants: &[&str]) {
    for key in &["oneOf", "anyOf"] {
        if let Some(Value::Array(items)) = schema.get_mut(*key) {
            items.retain(|item| {
                let name = variant_name(item);
                match name {
                    Some(n) => !variants.contains(&n.as_str()),
                    None => true, // keep unrecognized variants
                }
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

/// Extract a variant's name from its JSON Schema representation.
fn variant_name(item: &Value) -> Option<String> {
    let obj = item.as_object()?;

    // Check "title" field first
    if let Some(Value::String(title)) = obj.get("title") {
        return Some(title.clone());
    }

    // Check $ref (e.g. "#/$defs/ReroutedSuccess")
    if let Some(Value::String(ref_str)) = obj.get("$ref") {
        return ref_str.rsplit('/').next().map(String::from);
    }

    // Check internally tagged enum: {"properties": {"type": {"const": "VariantName"}}}
    if let Some(Value::Object(props)) = obj.get("properties") {
        if let Some(Value::Object(type_prop)) = props.get("type") {
            if let Some(Value::String(const_val)) = type_prop.get("const") {
                return Some(const_val.clone());
            }
        }
    }

    None
}
