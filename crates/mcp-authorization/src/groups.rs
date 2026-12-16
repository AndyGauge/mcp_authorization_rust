//! Tool groups: present many tools as a few category *facade* tools.
//!
//! A large catalog crowds a model's context with every tool's schema. With
//! groups, `tools/list` shows one facade per group — `<group>_tools` — whose
//! description summarises the group and lists the tools *this caller* may use,
//! and a `tools/call` on a facade names the inner tool and its arguments.
//! Dispatch resolves the inner tool against the caller's own tool list and then
//! takes exactly the path of a direct call (visibility, argument enforcement,
//! output projection), so a facade never widens what a caller can do.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use rmcp::model::Tool;
use serde_json::{json, Value};

use crate::cache::fnv1a;
use crate::shape::JsonObject;

/// How a facade advertises its tools' input schemas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupSchemas {
    /// Each tool's (caller-shaped) input schema under the vendor extension
    /// `x-tool-input-schemas`, keyed by tool name — inert to validators.
    #[default]
    VendorExtension,
    /// Names and one-line descriptions only; arguments are checked against
    /// the tool's schema when the call is dispatched. Smallest listing.
    Lazy,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Groups {
    /// Tool name → group.
    member_of: HashMap<String, String>,
    summaries: BTreeMap<String, String>,
    pub(crate) schemas: GroupSchemas,
}

pub(crate) fn facade_name(group: &str) -> String {
    format!("{group}_tools")
}

impl Groups {
    pub fn is_empty(&self) -> bool {
        self.member_of.is_empty()
    }

    pub fn assign(&mut self, tool: String, group: String) {
        self.member_of.insert(tool, group);
    }

    pub fn summarise(&mut self, group: String, summary: String) {
        self.summaries.insert(group, summary);
    }

    pub fn group_of(&self, tool: &str) -> Option<&str> {
        self.member_of.get(tool).map(String::as_str)
    }

    /// The group whose facade is named `name`.
    pub fn facade_group(&self, name: &str) -> Option<&str> {
        let group = name.strip_suffix("_tools")?;
        self.member_of
            .values()
            .find(|g| g.as_str() == group)
            .map(String::as_str)
    }

    /// Every facade name.
    pub fn facade_names(&self) -> Vec<String> {
        let mut groups: Vec<&String> = self.member_of.values().collect();
        groups.sort();
        groups.dedup();
        groups.into_iter().map(|g| facade_name(g)).collect()
    }

    /// A stable encoding of the configuration, for cache fingerprints.
    pub fn fingerprint(&self, mut hash: u64) -> u64 {
        let mut members: Vec<_> = self.member_of.iter().collect();
        members.sort();
        for (tool, group) in members {
            hash = fnv1a(tool.as_bytes(), fnv1a(group.as_bytes(), hash));
        }
        for (group, summary) in &self.summaries {
            hash = fnv1a(summary.as_bytes(), fnv1a(group.as_bytes(), hash));
        }
        fnv1a(&[self.schemas as u8], hash)
    }

    /// The caller's tool list as presented: grouped tools replaced by their
    /// group's facade (placed where the group's first tool was), ungrouped
    /// tools as they are. A group with no tool visible to the caller has no
    /// facade.
    pub fn present(&self, tools: &[Tool]) -> Vec<Tool> {
        let mut order: Vec<Result<&Tool, &str>> = Vec::new();
        let mut members: HashMap<&str, Vec<&Tool>> = HashMap::new();
        for tool in tools {
            match self.group_of(&tool.name) {
                Some(group) => {
                    let bucket = members.entry(group).or_default();
                    if bucket.is_empty() {
                        order.push(Err(group));
                    }
                    bucket.push(tool);
                }
                None => order.push(Ok(tool)),
            }
        }
        order
            .into_iter()
            .map(|entry| match entry {
                Ok(tool) => tool.clone(),
                Err(group) => self.facade(group, &members[group]),
            })
            .collect()
    }

    fn facade(&self, group: &str, tools: &[&Tool]) -> Tool {
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        let mut description = self
            .summaries
            .get(group)
            .cloned()
            .unwrap_or_else(|| format!("Tools in the {group} group."));
        description.push_str("\n\nCall with `tool_name` set to one of these, and that tool's parameters in `arguments`:");
        for tool in tools {
            let line = tool
                .description
                .as_deref()
                .and_then(|d| d.lines().next())
                .unwrap_or("");
            description.push_str(&format!("\n- `{}`: {line}", tool.name));
        }

        let mut schema = json!({
            "type": "object",
            "properties": {
                "tool_name": { "type": "string", "enum": names },
                "arguments": {
                    "type": "object",
                    "description": "The parameters of the tool named by `tool_name`.",
                },
            },
            "required": ["tool_name"],
        });
        if self.schemas == GroupSchemas::VendorExtension {
            let schemas: serde_json::Map<String, Value> = tools
                .iter()
                .map(|t| (t.name.to_string(), Value::Object((*t.input_schema).clone())))
                .collect();
            schema["x-tool-input-schemas"] = Value::Object(schemas);
        }
        let Value::Object(schema) = schema else {
            unreachable!()
        };
        Tool::new(facade_name(group), description, Arc::new(schema))
    }

    /// Resolve a call on `group`'s facade to the inner tool's name and
    /// arguments, against the caller's own tool list. `Err` is a message for
    /// the model; nothing has been executed.
    pub fn dispatch(
        &self,
        group: &str,
        arguments: Option<JsonObject>,
        tools: &[Tool],
    ) -> Result<(String, Option<JsonObject>), String> {
        let facade = facade_name(group);
        let available: Vec<&Tool> = tools
            .iter()
            .filter(|t| self.group_of(&t.name) == Some(group))
            .collect();
        let listing = available
            .iter()
            .map(|t| t.name.as_ref())
            .collect::<Vec<_>>()
            .join(", ");
        let mut arguments = arguments.unwrap_or_default();

        let name = match arguments.remove("tool_name") {
            Some(Value::String(name)) => name,
            _ => {
                return Err(format!(
                    "{facade}: `tool_name` is required. Nothing was executed. Tools in this group: {listing}."
                ))
            }
        };
        let Some(tool) = available.iter().find(|t| t.name == name) else {
            return Err(format!(
                "{facade}: `{name}` is not a tool in this group. Nothing was executed. Tools in this group: {listing}."
            ));
        };

        let inner = match arguments.remove("arguments") {
            None | Some(Value::Null) => None,
            Some(Value::Object(args)) => Some(args),
            // Models sometimes send the object JSON-encoded.
            Some(Value::String(text)) => match serde_json::from_str(&text) {
                Ok(Value::Object(args)) => Some(args),
                _ => return Err(bad_arguments(&facade)),
            },
            Some(_) => return Err(bad_arguments(&facade)),
        };
        if let Some(key) = arguments.keys().next() {
            return Err(format!(
                "{facade}: Unknown parameters: {key}. Nothing was executed. Pass `{name}`'s parameters inside `arguments`."
            ));
        }
        Ok((
            name.clone(),
            inner.map(|args| coerce(args, &tool.input_schema)),
        ))
    }
}

fn bad_arguments(facade: &str) -> String {
    format!(
        "{facade}: `arguments` must be an object of the tool's parameters (or a JSON string of one). Nothing was executed."
    )
}

/// Decode top-level parameters that arrived JSON-encoded where the target
/// schema expects an object or array.
fn coerce(mut args: JsonObject, schema: &JsonObject) -> JsonObject {
    let Some(Value::Object(props)) = schema.get("properties") else {
        return args;
    };
    for (key, value) in args.iter_mut() {
        let Value::String(text) = value else { continue };
        let expects_structure = props.get(key).and_then(|p| p.get("type")).is_some_and(|t| {
            let is = |t: &Value| matches!(t.as_str(), Some("object" | "array"));
            is(t) || t.as_array().is_some_and(|ts| ts.iter().any(is))
        });
        if expects_structure {
            if let Ok(parsed @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str(text) {
                *value = parsed;
            }
        }
    }
    args
}
