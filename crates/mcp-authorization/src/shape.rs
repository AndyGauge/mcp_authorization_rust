//! Schema shaping: the single implementation behind both
//! [`SchemaShaper`](crate::SchemaShaper) and
//! [`AuthToolRegistry::materialize`](crate::AuthToolRegistry::materialize).

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::Value;

use crate::capability::AuthContext;
use crate::metadata::{NestedRequirements, Requirement};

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
///
/// `nested` gates apply inside `$defs`. Definitions no longer reachable from
/// the root afterwards (e.g. the payload type of a removed variant) are
/// dropped, so their shape is not disclosed either.
pub(crate) fn shape(
    schema: &Arc<JsonObject>,
    requirements: &[Requirement],
    nested: &[NestedRequirements],
    auth: &AuthContext,
) -> Arc<JsonObject> {
    let names = denied(requirements, auth);
    let nested: Vec<(&str, Vec<&str>)> = nested
        .iter()
        .map(|n| (n.definition.as_ref(), denied(&n.requirements, auth)))
        .filter(|(_, names)| !names.is_empty())
        .collect();
    if names.is_empty() && nested.is_empty() {
        return schema.clone();
    }
    let mut shaped = (**schema).clone();
    remove_gated(&mut shaped, &names);
    if let Some(Value::Object(defs)) = shaped.get_mut("$defs") {
        for (definition, names) in &nested {
            if let Some(Value::Object(def)) = defs.get_mut(*definition) {
                remove_gated(def, names);
            }
        }
    }
    prune_unreachable_defs(&mut shaped);
    Arc::new(shaped)
}

/// Mark the properties or variants named in `root` (at the root) and in each
/// nested type's `sensitive` (in its `$defs` entry) `"x-sensitive": true`.
pub(crate) fn mark_sensitive(
    schema: &mut JsonObject,
    root: &[&str],
    nested: &[NestedRequirements],
) {
    mark(schema, root);
    if let Some(Value::Object(defs)) = schema.get_mut("$defs") {
        for n in nested {
            if let Some(Value::Object(def)) = defs.get_mut(n.definition.as_ref()) {
                mark(def, n.sensitive);
            }
        }
    }
}

fn mark(schema: &mut JsonObject, names: &[&str]) {
    if names.is_empty() {
        return;
    }
    let flag = |target: &mut Value| match target {
        Value::Object(obj) => {
            obj.insert("x-sensitive".into(), Value::Bool(true));
        }
        // `true` (any value, e.g. `serde_json::Value`) — keep it permissive.
        Value::Bool(true) => *target = serde_json::json!({ "x-sensitive": true }),
        _ => {}
    };
    if let Some(Value::Object(props)) = schema.get_mut("properties") {
        for name in names {
            if let Some(prop) = props.get_mut(*name) {
                flag(prop);
            }
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(Value::Array(items)) = schema.get_mut(key) {
            for item in items {
                if matches!(item, Value::Object(obj) if is_variant(obj, names)) {
                    flag(item);
                }
            }
        }
    }
}

fn remove_gated(schema: &mut JsonObject, names: &[&str]) {
    remove_variants(schema, names);
    remove_properties(schema, names);
}

/// Drop `$defs` entries not reachable from the rest of the schema.
fn prune_unreachable_defs(schema: &mut JsonObject) {
    let Some(Value::Object(defs)) = schema.get("$defs") else {
        return;
    };
    let mut pending = Vec::new();
    for (key, value) in schema.iter() {
        if key != "$defs" {
            collect_refs(value, &mut pending);
        }
    }
    let mut reachable = HashSet::new();
    while let Some(name) = pending.pop() {
        if let Some(def) = defs.get(&name) {
            if reachable.insert(name) {
                collect_refs(def, &mut pending);
            }
        }
    }
    if let Some(Value::Object(defs)) = schema.get_mut("$defs") {
        defs.retain(|name, _| reachable.contains(name));
        if defs.is_empty() {
            schema.remove("$defs");
        }
    }
}

/// The `$defs` names referenced (as `#/$defs/<name>`) anywhere in `value`.
fn collect_refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(obj) => {
            for (key, value) in obj {
                match (key.as_str(), value) {
                    ("$ref", Value::String(reference)) => {
                        if let Some(name) = reference.strip_prefix("#/$defs/") {
                            // JSON Pointer escapes: `~1` is `/`, `~0` is `~`.
                            out.push(name.replace("~1", "/").replace("~0", "~"));
                        }
                    }
                    _ => collect_refs(value, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_refs(item, out)),
        _ => {}
    }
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
