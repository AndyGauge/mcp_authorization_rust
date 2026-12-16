use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use schemars::JsonSchema;
use serde_json::Value;

use crate::capability::AuthContext;
use crate::metadata::{AuthSchemaMetadata, Requirement};

/// A tool definition with authorization metadata attached.
///
/// Build one from Rust types with [`AuthToolDef::typed`], or from a tool whose
/// schemas are only known at runtime with [`AuthToolDef::new`] and the
/// `with_*` methods. It is `#[non_exhaustive]`, so fields may be added without
/// a breaking release.
///
/// ```
/// use std::sync::Arc;
/// use mcp_authorization::{AuthToolDef, Requirement};
///
/// // A generated tool: schema and gates come from configuration, not types.
/// let schema = serde_json::json!({
///     "type": "object",
///     "properties": { "id": { "type": "string" }, "note": { "type": "string" } },
/// });
/// let serde_json::Value::Object(schema) = schema else { unreachable!() };
/// let tool = rmcp::model::Tool::new("generated", "A generated tool", Arc::new(schema));
///
/// let def = AuthToolDef::new(tool)
///     .with_authorization(String::from("manage"))
///     .with_input_requirements(vec![Requirement::owned("note", "annotate")]);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthToolDef {
    /// The base rmcp tool (name, description, full schemas)
    pub base_tool: rmcp::model::Tool,
    /// Tool-level gate: entire tool hidden if user lacks this capability
    pub authorization: Option<Cow<'static, str>>,
    /// Field-level requirements for input schema shaping
    pub input_requirements: Cow<'static, [Requirement]>,
    /// Variant-level requirements for output schema shaping
    pub output_requirements: Cow<'static, [Requirement]>,
}

impl AuthToolDef {
    /// A definition for `tool` with no gates.
    pub fn new(tool: rmcp::model::Tool) -> Self {
        Self {
            base_tool: tool,
            authorization: None,
            input_requirements: Cow::Borrowed(&[]),
            output_requirements: Cow::Borrowed(&[]),
        }
    }

    /// A definition whose schemas and field/variant gates come from `I` and `O`.
    pub fn typed<I, O>(name: impl Into<String>, description: impl Into<String>) -> Self
    where
        I: JsonSchema + AuthSchemaMetadata + serde::de::DeserializeOwned + 'static,
        O: JsonSchema + AuthSchemaMetadata + serde::Serialize + 'static,
    {
        let full_input = rmcp::handler::server::tool::schema_for_type::<I>();
        let full_output = rmcp::handler::server::tool::schema_for_output::<O>();
        let tool = rmcp::model::Tool::new(name.into(), description.into(), full_input)
            .with_raw_output_schema(full_output);
        Self::new(tool)
            .with_input_requirements(I::requirements())
            .with_output_requirements(O::requirements())
    }

    /// Hide the whole tool from callers who lack `capability`.
    pub fn with_authorization(mut self, capability: impl Into<Cow<'static, str>>) -> Self {
        self.authorization = Some(capability.into());
        self
    }

    /// Gate input properties.
    pub fn with_input_requirements(
        mut self,
        requirements: impl Into<Cow<'static, [Requirement]>>,
    ) -> Self {
        self.input_requirements = requirements.into();
        self
    }

    /// Gate output variants.
    pub fn with_output_requirements(
        mut self,
        requirements: impl Into<Cow<'static, [Requirement]>>,
    ) -> Self {
        self.output_requirements = requirements.into();
        self
    }
}

/// [`AuthToolRegistry::set_authorization`] named a tool that is not registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownToolError {
    /// The name that was not found.
    pub tool: String,
    /// The names that are registered.
    pub registered: Vec<String>,
}

impl std::fmt::Display for UnknownToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "authorize({:?}): no tool of that name is registered, so the gate would be \
             silently dropped (registered tools: {:?})",
            self.tool, self.registered
        )
    }
}

impl std::error::Error for UnknownToolError {}

/// Registry of tools with authorization metadata.
///
/// On each request, `materialize` produces per-user tool lists with
/// shaped schemas — the same concept as `ToolRegistry.tool_classes_for`
/// in the Ruby gem.
pub struct AuthToolRegistry {
    tools: HashMap<String, AuthToolDef>,
    /// Insertion order for deterministic tool listing
    order: Vec<String>,
}

impl AuthToolRegistry {
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
            order: Vec::new(),
        }
    }

    /// Register a tool with its authorization metadata.
    pub fn register(&mut self, def: AuthToolDef) {
        let name = def.base_tool.name.to_string();
        if !self.tools.contains_key(&name) {
            self.order.push(name.clone());
        }
        self.tools.insert(name, def);
    }

    /// Register a tool using type information for schema and auth metadata.
    ///
    /// This is the ergonomic builder method:
    /// ```ignore
    /// registry.register_typed::<AdvanceStepInput, AdvanceStepOutput>(
    ///     "advance_step",
    ///     "Advance an applicant in their workflow",
    /// );
    /// ```
    pub fn register_typed<I, O>(&mut self, name: impl Into<String>, description: impl Into<String>)
    where
        I: JsonSchema + AuthSchemaMetadata + serde::de::DeserializeOwned + 'static,
        O: JsonSchema + AuthSchemaMetadata + serde::Serialize + 'static,
    {
        self.register(AuthToolDef::typed::<I, O>(name, description));
    }

    /// Set tool-level authorization for a named tool.
    ///
    /// Fails if no tool of that name is registered: ignoring the call would
    /// leave the intended tool ungated.
    pub fn set_authorization(
        &mut self,
        tool_name: &str,
        capability: impl Into<Cow<'static, str>>,
    ) -> Result<(), UnknownToolError> {
        match self.tools.get_mut(tool_name) {
            Some(def) => {
                def.authorization = Some(capability.into());
                Ok(())
            }
            None => Err(UnknownToolError {
                tool: tool_name.to_owned(),
                registered: self.order.clone(),
            }),
        }
    }

    /// Materialize tools for a specific user: filter hidden tools, shape schemas.
    ///
    /// This is the per-request method, equivalent to `ToolRegistry.tool_classes_for`
    /// in the Ruby gem.
    pub fn materialize(&self, auth: &AuthContext) -> Vec<rmcp::model::Tool> {
        self.order
            .iter()
            .filter_map(|name| {
                let def = self.tools.get(name)?;

                // Tool-level gate
                if let Some(required) = &def.authorization {
                    if !auth.has(required) {
                        return None;
                    }
                }

                let mut tool = def.base_tool.clone();

                // Shape input schema
                if !def.input_requirements.is_empty() {
                    let fields_to_remove: Vec<&str> = def
                        .input_requirements
                        .iter()
                        .filter(|req| !auth.has(&req.capability))
                        .map(|req| req.name.as_ref())
                        .collect();

                    if !fields_to_remove.is_empty() {
                        let mut schema = (*tool.input_schema).clone();
                        remove_properties(&mut schema, &fields_to_remove);
                        tool.input_schema = Arc::new(schema);
                    }
                }

                // Shape output schema
                if !def.output_requirements.is_empty() {
                    if let Some(ref output) = tool.output_schema {
                        let variants_to_remove: Vec<&str> = def
                            .output_requirements
                            .iter()
                            .filter(|req| !auth.has(&req.capability))
                            .map(|req| req.name.as_ref())
                            .collect();

                        if !variants_to_remove.is_empty() {
                            let mut schema = (**output).clone();
                            remove_variants(&mut schema, &variants_to_remove);
                            tool.output_schema = Some(Arc::new(schema));
                        }
                    }
                }

                Some(tool)
            })
            .collect()
    }

    /// Check if a tool is visible to the given auth context.
    pub fn is_visible(&self, tool_name: &str, auth: &AuthContext) -> bool {
        self.tools
            .get(tool_name)
            .is_some_and(|def| def.authorization.as_deref().is_none_or(|cap| auth.has(cap)))
    }

    /// Get a tool definition by name (unshaped).
    pub fn get(&self, tool_name: &str) -> Option<&AuthToolDef> {
        self.tools.get(tool_name)
    }
}

impl Default for AuthToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// Schema manipulation helpers (duplicated from schema.rs to avoid
// coupling the registry to the generic SchemaShaper)

fn remove_properties(schema: &mut serde_json::Map<String, Value>, fields: &[&str]) {
    if let Some(Value::Object(props)) = schema.get_mut("properties") {
        for field in fields {
            props.remove(*field);
        }
    }
    if let Some(Value::Array(required)) = schema.get_mut("required") {
        required.retain(|v| v.as_str().is_none_or(|name| !fields.contains(&name)));
    }
}

fn remove_variants(schema: &mut serde_json::Map<String, Value>, variants: &[&str]) {
    for key in &["oneOf", "anyOf"] {
        if let Some(Value::Array(items)) = schema.get_mut(*key) {
            items.retain(|item| {
                let name = variant_name(item);
                match name {
                    Some(n) => !variants.contains(&n.as_str()),
                    None => true,
                }
            });
        }
    }
}

fn variant_name(item: &Value) -> Option<String> {
    let obj = item.as_object()?;
    if let Some(Value::String(title)) = obj.get("title") {
        return Some(title.clone());
    }
    if let Some(Value::String(ref_str)) = obj.get("$ref") {
        return ref_str.rsplit('/').next().map(String::from);
    }
    if let Some(Value::Object(props)) = obj.get("properties") {
        if let Some(Value::Object(type_prop)) = props.get("type") {
            if let Some(Value::String(const_val)) = type_prop.get("const") {
                return Some(const_val.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Input {
        pub name: String,
        pub secret: Option<String>,
    }

    impl AuthSchemaMetadata for Input {
        fn requirements() -> &'static [Requirement] {
            const R: &[Requirement] = &[Requirement::new("secret", "admin")];
            R
        }
    }

    #[derive(serde::Serialize, JsonSchema)]
    #[serde(tag = "type")]
    #[allow(dead_code)]
    enum Output {
        Ok { id: String },
        AdminOk { id: String, detail: String },
    }

    impl AuthSchemaMetadata for Output {
        fn requirements() -> &'static [Requirement] {
            const R: &[Requirement] = &[Requirement::new("AdminOk", "admin")];
            R
        }
    }

    #[test]
    fn materialize_hides_unauthorized_tools() {
        let mut reg = AuthToolRegistry::new();
        reg.register_typed::<Input, Output>("my_tool", "A tool");
        reg.set_authorization("my_tool", "admin").unwrap();

        let no_auth = AuthContext::new(Vec::<String>::new());
        assert!(reg.materialize(&no_auth).is_empty());

        let admin = AuthContext::new(vec!["admin"]);
        assert_eq!(reg.materialize(&admin).len(), 1);
    }

    #[test]
    fn materialize_shapes_input_schema() {
        let mut reg = AuthToolRegistry::new();
        reg.register_typed::<Input, Output>("my_tool", "A tool");

        let no_auth = AuthContext::new(Vec::<String>::new());
        let tools = reg.materialize(&no_auth);
        let schema = &tools[0].input_schema;
        let props = schema.get("properties").unwrap().as_object().unwrap();
        assert!(props.contains_key("name"));
        assert!(!props.contains_key("secret"));
    }

    #[test]
    fn dynamic_definition_with_owned_names() {
        let serde_json::Value::Object(schema) = serde_json::json!({
            "type": "object",
            "properties": { "id": { "type": "string" }, "note": { "type": "string" } },
            "required": ["id", "note"],
        }) else {
            unreachable!()
        };
        let tool = rmcp::model::Tool::new(format!("gen_{}", 1), "generated", Arc::new(schema));
        let mut reg = AuthToolRegistry::new();
        reg.register(
            AuthToolDef::new(tool)
                .with_authorization(String::from("manage"))
                .with_input_requirements(vec![Requirement::owned(
                    String::from("note"),
                    "annotate",
                )]),
        );

        assert!(reg.materialize(&AuthContext::empty()).is_empty());
        let tools = reg.materialize(&AuthContext::new(["manage"]));
        let schema = &tools[0].input_schema;
        assert!(!schema["properties"]
            .as_object()
            .unwrap()
            .contains_key("note"));
        assert_eq!(schema["required"], serde_json::json!(["id"]));
    }

    #[test]
    fn set_authorization_rejects_unknown_tool() {
        let mut reg = AuthToolRegistry::new();
        reg.register_typed::<Input, Output>("my_tool", "A tool");
        let err = reg.set_authorization("my_tol", "admin").unwrap_err();
        assert_eq!(err.tool, "my_tol");
        assert_eq!(err.registered, ["my_tool"]);
    }

    #[test]
    fn is_visible_checks_tool_authorization() {
        let mut reg = AuthToolRegistry::new();
        reg.register_typed::<Input, Output>("my_tool", "A tool");
        reg.set_authorization("my_tool", "admin").unwrap();

        let no_auth = AuthContext::new(Vec::<String>::new());
        assert!(!reg.is_visible("my_tool", &no_auth));

        let admin = AuthContext::new(vec!["admin"]);
        assert!(reg.is_visible("my_tool", &admin));
    }
}
