//! Call-time enforcement: project a tool's arguments and structured output
//! onto the *caller's* shaped schema, so a gated field is unreachable even when
//! a client sends it raw or a handler emits it by mistake.
//!
//! This is not a general JSON Schema validator. It understands the subset
//! schemars generates — `properties` / `required` / `additionalProperties`,
//! `items` / `prefixItems`, local `$ref`s, `allOf`, `oneOf` / `anyOf` (choosing
//! the branch the value matches by `type`, `const`, `enum` and the above), and
//! nullability — which is what it needs to decide which keys a value may carry.
//! Everything else (formats, ranges, ...) is left to the handler's
//! deserializer.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::shape::JsonObject;

/// What went wrong, by JSON path (`filters[0].include_deleted`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Violations {
    /// Keys the caller's schema does not declare — undeclared, or gated
    /// behind a capability the caller lacks (deliberately indistinguishable).
    pub unknown: Vec<String>,
    /// Required keys that are absent, or `null` where null is not allowed.
    pub missing: Vec<String>,
    /// Values matching none of the forms the caller may use — e.g. a gated
    /// enum variant.
    pub unmatched: Vec<String>,
}

impl Violations {
    pub fn is_empty(&self) -> bool {
        self.unknown.is_empty() && self.missing.is_empty() && self.unmatched.is_empty()
    }

    fn mismatch_count(&self) -> usize {
        self.unknown.len() + self.missing.len() + self.unmatched.len()
    }
}

/// Project `value` onto `schema` (whose `$ref`s resolve against `schema`
/// itself): undeclared keys are removed and recorded; missing required keys
/// and unmatched values are recorded.
pub(crate) fn project(value: &mut Value, schema: &JsonObject) -> Violations {
    let root = Value::Object(schema.clone());
    let mut violations = Violations::default();
    Projector { root: &root }.project(value, &root, "", &mut violations);
    violations
}

/// The top-level property names of `schema`, sorted.
pub(crate) fn accepted_keys(schema: &JsonObject) -> Vec<String> {
    let root = Value::Object(schema.clone());
    let projector = Projector { root: &root };
    let mut keys: Vec<String> = projector.object_view(&root).props.into_keys().collect();
    keys.sort();
    keys
}

struct Projector<'r> {
    root: &'r Value,
}

/// The object-shaped constraints of a schema, merged across `allOf` and a
/// `$ref` with sibling keywords.
#[derive(Default)]
struct ObjectView<'s> {
    props: BTreeMap<String, &'s Value>,
    required: BTreeSet<String>,
    /// `None`: closed (no undeclared keys). `Some(schema)`: undeclared keys
    /// allowed, each matching `schema`.
    additional: Option<&'s Value>,
    declares_properties: bool,
}

const OPEN: Value = Value::Bool(true);

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

impl<'r> Projector<'r> {
    /// Follow a `$ref` (`#` or `#/$defs/<name>`). Unknown references resolve
    /// to "anything", leaving the value to the deserializer.
    fn deref(&self, reference: &str) -> &'r Value {
        if reference == "#" {
            return self.root;
        }
        reference
            .strip_prefix("#/$defs/")
            .map(|name| name.replace("~1", "/").replace("~0", "~"))
            .and_then(|name| self.root.get("$defs")?.get(&name))
            .unwrap_or(&OPEN)
    }

    /// `schema` itself, the target of its `$ref`, and its `allOf` parts.
    fn parts<'s>(&self, schema: &'s Value, out: &mut Vec<&'s Value>)
    where
        'r: 's,
    {
        out.push(schema);
        if let Some(Value::String(reference)) = schema.get("$ref") {
            self.parts(self.deref(reference), out);
        }
        if let Some(Value::Array(all)) = schema.get("allOf") {
            for part in all {
                self.parts(part, out);
            }
        }
    }

    fn object_view<'s>(&self, schema: &'s Value) -> ObjectView<'s>
    where
        'r: 's,
    {
        let mut parts = Vec::new();
        self.parts(schema, &mut parts);
        let mut view = ObjectView::default();
        let mut open: Option<&'s Value> = None;
        for part in parts {
            if let Some(Value::Object(props)) = part.get("properties") {
                view.declares_properties = true;
                for (key, schema) in props {
                    view.props.insert(key.clone(), schema);
                }
            }
            if let Some(Value::Array(required)) = part.get("required") {
                view.required
                    .extend(required.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            match part.get("additionalProperties") {
                Some(Value::Bool(false)) | None => {}
                Some(schema) => open = Some(schema),
            }
        }
        // Closed only where properties are declared: a bare `{"type": "object"}`
        // (e.g. a `serde_json::Map`) constrains nothing.
        view.additional = match (open, view.declares_properties) {
            (Some(schema), _) => Some(schema),
            (None, false) => Some(&OPEN),
            (None, true) => None,
        };
        view
    }

    /// Whether `value` passes the scalar checks (`type`, `const`, `enum`) of
    /// every part of `schema`.
    fn scalar_ok(&self, value: &Value, schema: &Value) -> bool {
        let mut parts = Vec::new();
        self.parts(schema, &mut parts);
        parts.into_iter().all(|part| {
            let type_ok = match part.get("type") {
                Some(Value::String(t)) => type_matches(value, t),
                Some(Value::Array(types)) => types
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| type_matches(value, t)),
                _ => true,
            };
            let const_ok = part.get("const").is_none_or(|c| c == value);
            let enum_ok = match part.get("enum") {
                Some(Value::Array(values)) => values.contains(value),
                _ => true,
            };
            type_ok && const_ok && enum_ok && part != &Value::Bool(false)
        })
    }

    fn admits_null(&self, schema: &Value) -> bool {
        let mut probe = Value::Null;
        let mut violations = Violations::default();
        self.project(&mut probe, schema, "", &mut violations);
        violations.is_empty()
    }

    fn project(&self, value: &mut Value, schema: &Value, path: &str, out: &mut Violations) {
        // A bare reference stands for its target.
        if let Some(Value::String(reference)) = schema.get("$ref") {
            if schema.as_object().is_some_and(|o| o.len() == 1) {
                return self.project(value, self.deref(reference), path, out);
            }
        }

        if !self.scalar_ok(value, schema) {
            out.unmatched.push(path_or_root(path));
            return;
        }

        if let Some(Value::Array(branches)) = schema.get("oneOf").or(schema.get("anyOf")) {
            // Each branch together with the schema's other keywords.
            let mut rest = schema.as_object().cloned().unwrap_or_default();
            rest.remove("oneOf");
            rest.remove("anyOf");
            let combined: Vec<Value> = branches
                .iter()
                .map(|branch| {
                    if rest.is_empty() {
                        branch.clone()
                    } else {
                        serde_json::json!({ "allOf": [Value::Object(rest.clone()), branch] })
                    }
                })
                .collect();
            let trials: Vec<Violations> = combined
                .iter()
                .map(|branch| {
                    let mut trial = Violations::default();
                    self.project(&mut value.clone(), branch, path, &mut trial);
                    trial
                })
                .collect();
            // The first branch the value fits exactly. If none does, report the
            // closest branch whose form matched (e.g. one unknown key), else
            // that the value is in no form this caller may use (e.g. a gated
            // variant).
            if let Some(i) = trials.iter().position(Violations::is_empty) {
                self.project(value, &combined[i], path, &mut Violations::default());
                return;
            }
            let closest = trials
                .into_iter()
                .zip(&combined)
                .filter(|(trial, _)| trial.unmatched.is_empty())
                .min_by_key(|(trial, _)| trial.mismatch_count());
            match closest {
                Some((_, branch)) => self.project(value, branch, path, out),
                None => out.unmatched.push(path_or_root(path)),
            }
            return;
        }

        match value {
            Value::Object(object) => {
                let view = self.object_view(schema);
                for key in &view.required {
                    let present = object.get(key).is_some_and(|v| {
                        !v.is_null() || view.props.get(key).is_some_and(|s| self.admits_null(s))
                    });
                    if !present {
                        out.missing.push(join(path, key));
                    }
                }
                let keys: Vec<String> = object.keys().cloned().collect();
                for key in keys {
                    let child_path = join(path, &key);
                    let child_schema = match (view.props.get(&key), view.additional) {
                        (Some(schema), _) => *schema,
                        (None, Some(additional)) => additional,
                        (None, None) => {
                            object.remove(&key);
                            out.unknown.push(child_path);
                            continue;
                        }
                    };
                    if let Some(child) = object.get_mut(&key) {
                        self.project(child, child_schema, &child_path, out);
                    }
                }
            }
            Value::Array(items) => {
                let mut parts = Vec::new();
                self.parts(schema, &mut parts);
                let prefix = parts.iter().find_map(|p| p.get("prefixItems")?.as_array());
                let rest = parts.iter().find_map(|p| p.get("items"));
                for (i, item) in items.iter_mut().enumerate() {
                    let item_schema = prefix.and_then(|p| p.get(i)).or(rest);
                    if let Some(item_schema) = item_schema {
                        self.project(item, item_schema, &format!("{path}[{i}]"), out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn path_or_root(path: &str) -> String {
    if path.is_empty() {
        "(arguments)".to_owned()
    } else {
        path.to_owned()
    }
}

fn type_matches(value: &Value, ty: &str) -> bool {
    match ty {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        _ => true,
    }
}

/// The in-band error for rejected arguments, written for the model that reads
/// it (ported from the Ruby gem): it must not "fix" the call by dropping a
/// filter and re-running it unfiltered.
pub(crate) fn rejection_message(
    tool: &str,
    violations: &Violations,
    accepted: &[String],
) -> String {
    let accepted = if accepted.is_empty() {
        "(none)".to_owned()
    } else {
        accepted.join(", ")
    };
    let mut parts = Vec::new();
    if !violations.unknown.is_empty() {
        parts.push(format!(
            "Unknown parameters: {}. Nothing was executed. Accepted parameters: {accepted}. \
             If your task depends on a rejected parameter (for example filtering by it), do not \
             re-run this call without it: the result would be unfiltered. Do not substitute \
             another parameter to approximate it. Use a tool that supports it, or tell the user \
             it is not possible.",
            violations.unknown.join(", ")
        ));
    }
    if !violations.missing.is_empty() {
        parts.push(format!(
            "Missing required parameter{}: {}. Nothing was executed. Accepted parameters: \
             {accepted}. Re-send the call with {}.",
            if violations.missing.len() == 1 {
                ""
            } else {
                "s"
            },
            violations.missing.join(", "),
            if violations.missing.len() == 1 {
                "it"
            } else {
                "them"
            },
        ));
    }
    if !violations.unmatched.is_empty() {
        parts.push(format!(
            "Parameter{} {} {} not in a form this tool accepts. Nothing was executed.",
            if violations.unmatched.len() == 1 {
                ""
            } else {
                "s"
            },
            violations.unmatched.join(", "),
            if violations.unmatched.len() == 1 {
                "is"
            } else {
                "are"
            },
        ));
    }
    format!("{tool}: {}", parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj(v: Value) -> JsonObject {
        let Value::Object(o) = v else { panic!() };
        o
    }

    #[test]
    fn closed_object_rejects_and_strips_unknown_keys() {
        let schema = obj(json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"],
        }));
        let mut value = json!({ "id": "1", "data": 2 });
        let v = project(&mut value, &schema);
        assert_eq!(v.unknown, ["data"]);
        assert_eq!(value, json!({ "id": "1" }));
    }

    #[test]
    fn missing_and_null_required() {
        let schema = obj(json!({
            "type": "object",
            "properties": { "id": { "type": "string" }, "n": { "type": ["string", "null"] } },
            "required": ["id", "n"],
        }));
        assert_eq!(project(&mut json!({}), &schema).missing, ["id", "n"]);
        assert_eq!(
            project(&mut json!({ "id": null, "n": null }), &schema).missing,
            ["id"]
        );
    }

    #[test]
    fn open_maps_and_bare_objects_are_not_closed() {
        let schema = obj(json!({
            "type": "object",
            "properties": {
                "map": { "type": "object", "additionalProperties": { "type": "string" } },
                "any": { "type": "object" },
                "value": true,
            },
        }));
        let mut value = json!({ "map": { "a": "x" }, "any": { "b": 1 }, "value": { "c": [] } });
        assert!(project(&mut value, &schema).is_empty());
    }

    #[test]
    fn nested_keys_through_refs_arrays_and_nullable() {
        let schema = obj(json!({
            "type": "object",
            "properties": {
                "one": { "$ref": "#/$defs/F" },
                "maybe": { "anyOf": [{ "$ref": "#/$defs/F" }, { "type": "null" }] },
                "many": { "type": "array", "items": { "$ref": "#/$defs/F" } },
            },
            "$defs": { "F": { "type": "object", "properties": { "field": { "type": "string" } } } },
        }));
        let mut value = json!({
            "one": { "field": "a", "x": 1 },
            "maybe": null,
            "many": [{ "field": "b" }, { "field": "c", "y": 2 }],
        });
        let v = project(&mut value, &schema);
        assert_eq!(v.unknown, ["many[1].y", "one.x"]);
        assert_eq!(
            project(&mut json!({ "maybe": { "z": 1 } }), &schema).unknown,
            ["maybe.z"]
        );
    }

    #[test]
    fn tagged_variant_selection_and_removed_variants() {
        let schema = obj(json!({
            "oneOf": [
                { "type": "object", "properties": { "action": { "const": "Advance" }, "id": { "type": "string" } }, "required": ["action", "id"] },
            ],
        }));
        assert!(project(&mut json!({ "action": "Advance", "id": "1" }), &schema).is_empty());
        let v = project(
            &mut json!({ "action": "Reroute", "id": "1", "stage": "x" }),
            &schema,
        );
        assert_eq!(v.unmatched, ["(arguments)"]);
    }

    #[test]
    fn recursive_root_reference() {
        let schema = obj(json!({
            "type": "object",
            "properties": { "name": { "type": "string" }, "children": { "type": "array", "items": { "$ref": "#" } } },
        }));
        let mut value = json!({ "name": "a", "children": [{ "name": "b", "owner": "x" }] });
        assert_eq!(project(&mut value, &schema).unknown, ["children[0].owner"]);
    }
}
