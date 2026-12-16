use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

use schemars::JsonSchema;

use crate::cache::{fnv1a, MemoryToolListCache, ToolListCache, ToolListKey, FNV_OFFSET};
use crate::capability::{AuthContext, IntoCapability};
use crate::groups::{GroupSchemas, Groups};
use crate::metadata::{AuthSchemaMetadata, NestedRequirements, Requirement};
use crate::shape;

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
    /// Gates of types nested in the input, applied inside its `$defs`
    pub input_nested: Cow<'static, [NestedRequirements]>,
    /// Gates of types nested in the output, applied inside its `$defs`
    pub output_nested: Cow<'static, [NestedRequirements]>,
}

impl AuthToolDef {
    /// A definition for `tool` with no gates.
    pub fn new(tool: rmcp::model::Tool) -> Self {
        Self {
            base_tool: tool,
            authorization: None,
            input_requirements: Cow::Borrowed(&[]),
            output_requirements: Cow::Borrowed(&[]),
            input_nested: Cow::Borrowed(&[]),
            output_nested: Cow::Borrowed(&[]),
        }
    }

    /// A definition whose schemas and field/variant gates come from `I` and `O`.
    pub fn typed<I, O>(name: impl Into<String>, description: impl Into<String>) -> Self
    where
        I: JsonSchema + AuthSchemaMetadata + serde::de::DeserializeOwned + 'static,
        O: JsonSchema + AuthSchemaMetadata + serde::Serialize + 'static,
    {
        let input_nested = crate::schema::nested::<I>();
        let output_nested = crate::schema::nested::<O>();
        let full_input = crate::schema::full_input::<I>(&input_nested);
        let full_output = crate::schema::full_output::<O>(&output_nested);
        let tool = rmcp::model::Tool::new(name.into(), description.into(), full_input)
            .with_raw_output_schema(full_output);
        Self::new(tool)
            .with_input_requirements(I::requirements())
            .with_output_requirements(O::requirements())
            .with_input_nested(input_nested)
            .with_output_nested(output_nested)
    }

    /// Hide the whole tool from callers who lack `capability`.
    pub fn with_authorization(mut self, capability: impl IntoCapability) -> Self {
        self.authorization = Some(capability.into_capability());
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

    /// Gate fields or variants of types nested in the input, by `$defs` name.
    pub fn with_input_nested(
        mut self,
        nested: impl Into<Cow<'static, [NestedRequirements]>>,
    ) -> Self {
        self.input_nested = nested.into();
        self
    }

    /// Gate fields or variants of types nested in the output, by `$defs` name.
    pub fn with_output_nested(
        mut self,
        nested: impl Into<Cow<'static, [NestedRequirements]>>,
    ) -> Self {
        self.output_nested = nested.into();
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
    cache: Arc<dyn ToolListCache>,
    /// The capability vocabulary and fingerprint, computed on first use and
    /// reset by every mutation.
    index: OnceLock<Index>,
    groups: Groups,
}

struct Index {
    /// Every capability any gate checks, sorted: bit `i` of a cache key is
    /// whether the caller holds `vocabulary[i]`.
    vocabulary: Vec<String>,
    fingerprint: u64,
    /// Of the presented (grouped) list: the definitions plus the groups.
    presented_fingerprint: u64,
}

impl AuthToolRegistry {
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
            order: Vec::new(),
            cache: Arc::new(MemoryToolListCache::default()),
            index: OnceLock::new(),
            groups: Groups::default(),
        }
    }

    /// Where shaped tool lists are cached. Defaults to a
    /// [`MemoryToolListCache`] of [`MemoryToolListCache::DEFAULT_CAPACITY`]
    /// entries; [`NoToolListCache`](crate::NoToolListCache) disables caching.
    pub fn set_cache(&mut self, cache: impl ToolListCache + 'static) {
        self.cache = Arc::new(cache);
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let mut vocabulary = BTreeSet::new();
            let mut fingerprint = FNV_OFFSET;
            for name in &self.order {
                let def = &self.tools[name];
                vocabulary.extend(def.authorization.iter().map(|c| c.to_string()));
                // The base tool (schemas included) and every gate, in a stable
                // encoding, so the fingerprint can key a shared store.
                let tool = serde_json::to_vec(&def.base_tool).unwrap_or_default();
                fingerprint = fnv1a(&tool, fingerprint);
                fingerprint = fnv1a(
                    def.authorization.as_deref().unwrap_or("").as_bytes(),
                    fingerprint,
                );
                let gates = [
                    ("", &def.input_requirements),
                    ("", &def.output_requirements),
                ]
                .into_iter()
                .chain(
                    def.input_nested
                        .iter()
                        .map(|n| (n.definition.as_ref(), &n.requirements)),
                )
                .chain(
                    def.output_nested
                        .iter()
                        .map(|n| (n.definition.as_ref(), &n.requirements)),
                );
                for (definition, requirements) in gates {
                    for req in requirements.iter() {
                        vocabulary.insert(req.capability.to_string());
                        for part in [definition, &req.name, &req.capability] {
                            fingerprint = fnv1a(part.as_bytes(), fingerprint);
                            fingerprint = fnv1a(&[0], fingerprint);
                        }
                    }
                }
            }
            Index {
                vocabulary: vocabulary.into_iter().collect(),
                fingerprint,
                presented_fingerprint: self.groups.fingerprint(fnv1a(b"presented", fingerprint)),
            }
        })
    }

    /// The cache key for `auth`: this registry's fingerprint and which of the
    /// capabilities it checks `auth` holds. Callers with equal keys see
    /// identical tool lists.
    pub fn cache_key(&self, auth: &AuthContext) -> ToolListKey {
        let index = self.index();
        let mut decisions = vec![0u64; index.vocabulary.len().div_ceil(64)];
        for (i, capability) in index.vocabulary.iter().enumerate() {
            if auth.has(capability) {
                decisions[i / 64] |= 1 << (i % 64);
            }
        }
        ToolListKey {
            registry: index.fingerprint,
            decisions: decisions.into_boxed_slice(),
        }
    }

    /// Present `tool` inside `group`'s facade (see [`groups`](crate::groups)).
    pub fn set_group(
        &mut self,
        tool: &str,
        group: impl Into<String>,
    ) -> Result<(), UnknownToolError> {
        if !self.tools.contains_key(tool) {
            return Err(UnknownToolError {
                tool: tool.to_owned(),
                registered: self.order.clone(),
            });
        }
        self.index = OnceLock::new();
        self.groups.assign(tool.to_owned(), group.into());
        Ok(())
    }

    /// The summary at the top of `group`'s facade description.
    pub fn set_group_summary(&mut self, group: impl Into<String>, summary: impl Into<String>) {
        self.index = OnceLock::new();
        self.groups.summarise(group.into(), summary.into());
    }

    /// How facades advertise their tools' input schemas.
    pub fn set_group_schemas(&mut self, schemas: GroupSchemas) {
        self.index = OnceLock::new();
        self.groups.schemas = schemas;
    }

    /// Fails if a facade name (`<group>_tools`) is also a registered tool's
    /// name: the facade would shadow it.
    pub fn check_groups(&self) -> Result<(), String> {
        for facade in self.groups.facade_names() {
            if self.tools.contains_key(&facade) {
                return Err(format!(
                    "the facade for a tool group is named `{facade}`, which is also a registered tool"
                ));
            }
        }
        Ok(())
    }

    /// The group whose facade is named `name`, if any.
    pub fn facade_group(&self, name: &str) -> Option<&str> {
        self.groups.facade_group(name)
    }

    pub(crate) fn groups(&self) -> &Groups {
        &self.groups
    }

    /// What `tools/list` shows `auth`: the [`materialized`](Self::materialized)
    /// tools, with grouped tools replaced by their groups' facades. Cached
    /// like the flat list.
    pub fn presented(&self, auth: &AuthContext) -> Arc<[rmcp::model::Tool]> {
        let flat = self.materialized(auth);
        if self.groups.is_empty() {
            return flat;
        }
        let mut key = self.cache_key(auth);
        key.registry = self.index().presented_fingerprint;
        if let Some(tools) = self.cache.get(&key) {
            return tools;
        }
        let tools: Arc<[rmcp::model::Tool]> = self.groups.present(&flat).into();
        self.cache.insert(key, tools.clone());
        tools
    }

    /// Register a tool with its authorization metadata.
    pub fn register(&mut self, def: AuthToolDef) {
        self.index = OnceLock::new();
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
        capability: impl IntoCapability,
    ) -> Result<(), UnknownToolError> {
        self.index = OnceLock::new();
        match self.tools.get_mut(tool_name) {
            Some(def) => {
                def.authorization = Some(capability.into_capability());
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
        self.materialized(auth).to_vec()
    }

    /// Like [`materialize`](Self::materialize), shared: served from the cache
    /// when a caller with the same capability decisions was seen before.
    pub fn materialized(&self, auth: &AuthContext) -> Arc<[rmcp::model::Tool]> {
        let key = self.cache_key(auth);
        if let Some(tools) = self.cache.get(&key) {
            return tools;
        }
        let tools: Arc<[rmcp::model::Tool]> = self.materialize_uncached(auth).into();
        self.cache.insert(key, tools.clone());
        tools
    }

    fn materialize_uncached(&self, auth: &AuthContext) -> Vec<rmcp::model::Tool> {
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
                tool.input_schema = shape::shape(
                    &tool.input_schema,
                    &def.input_requirements,
                    &def.input_nested,
                    auth,
                );
                if let Some(output) = &tool.output_schema {
                    tool.output_schema = Some(shape::shape(
                        output,
                        &def.output_requirements,
                        &def.output_nested,
                        auth,
                    ));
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
    fn registry_and_schema_shaper_agree() {
        let mut reg = AuthToolRegistry::new();
        reg.register_typed::<Input, Output>("my_tool", "A tool");
        for auth in [AuthContext::empty(), AuthContext::new(["admin"])] {
            let tool = &reg.materialize(&auth)[0];
            assert_eq!(
                *tool.input_schema,
                *crate::SchemaShaper::shape_input::<Input>(&auth)
            );
            assert_eq!(
                **tool.output_schema.as_ref().unwrap(),
                *crate::SchemaShaper::shape_output::<Output>(&auth)
            );
        }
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
