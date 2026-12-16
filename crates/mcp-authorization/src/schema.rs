use std::sync::Arc;

use schemars::JsonSchema;
use serde_json::Value;

use crate::capability::AuthContext;
use crate::metadata::{AuthSchemaMetadata, NestedRequirements};
use crate::shape;

/// The gates of the types nested in `T` (not `T` itself, whose schema is the
/// root — including when it refers to itself recursively as `#`).
pub(crate) fn nested<T: JsonSchema + AuthSchemaMetadata>() -> Vec<NestedRequirements> {
    let mut nested = Vec::new();
    T::nested_requirements(&mut nested);
    let root = T::schema_id();
    nested
        .retain(|n| n.schema_id != root && !(n.requirements.is_empty() && n.sensitive.is_empty()));
    nested
}

/// `schema` with `T`'s (and its nested types') `#[sensitive]` markers applied.
fn marked<T: JsonSchema + AuthSchemaMetadata>(
    schema: Arc<serde_json::Map<String, Value>>,
    nested: &[NestedRequirements],
) -> Arc<serde_json::Map<String, Value>> {
    if T::sensitive().is_empty() && nested.iter().all(|n| n.sensitive.is_empty()) {
        return schema;
    }
    let mut schema = (*schema).clone();
    shape::mark_sensitive(&mut schema, T::sensitive(), nested);
    Arc::new(schema)
}

/// The full input schema of `T`, with sensitivity markers.
pub(crate) fn full_input<T: JsonSchema + AuthSchemaMetadata + 'static>(
    nested: &[NestedRequirements],
) -> Arc<serde_json::Map<String, Value>> {
    marked::<T>(rmcp::handler::server::tool::schema_for_type::<T>(), nested)
}

/// The full output schema of `T`, with sensitivity markers.
pub(crate) fn full_output<T: JsonSchema + AuthSchemaMetadata + 'static>(
    nested: &[NestedRequirements],
) -> Arc<serde_json::Map<String, Value>> {
    marked::<T>(
        rmcp::handler::server::tool::schema_for_output::<T>(),
        nested,
    )
}

/// Shapes JSON Schema at runtime by removing fields or variants that the
/// current user lacks capabilities for.
///
/// This is the Rust equivalent of `RbsSchemaCompiler` in the Ruby gem:
/// the full schema is generated once at compile time (via `schemars`),
/// then filtered per-request based on the user's `AuthContext`.
pub struct SchemaShaper;

impl SchemaShaper {
    /// Generate a shaped input schema for type `T`.
    ///
    /// Starts from the full schemars-generated schema (the deserialize
    /// contract), then removes the properties — or, for an enum, the variants —
    /// whose `AuthSchemaMetadata` requirements the given `AuthContext` does
    /// not satisfy.
    pub fn shape_input<T: JsonSchema + AuthSchemaMetadata + 'static>(
        auth: &AuthContext,
    ) -> Arc<serde_json::Map<String, Value>> {
        let nested = nested::<T>();
        shape::shape(&full_input::<T>(&nested), T::requirements(), &nested, auth)
    }

    /// Generate a shaped output schema for type `T`.
    ///
    /// Like [`shape_input`](Self::shape_input), over the serialize contract:
    /// removes the variants — or, for a struct, the properties — whose
    /// `AuthSchemaMetadata` requirements are not satisfied. Every serde enum
    /// representation except `untagged` is supported.
    pub fn shape_output<T: JsonSchema + AuthSchemaMetadata + 'static>(
        auth: &AuthContext,
    ) -> Arc<serde_json::Map<String, Value>> {
        let nested = nested::<T>();
        shape::shape(&full_output::<T>(&nested), T::requirements(), &nested, auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthSchemaMetadata, Requirement};
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct TestInput {
        pub name: String,
        pub public_field: String,
        pub secret_field: Option<String>,
        pub admin_field: Option<i32>,
    }

    impl AuthSchemaMetadata for TestInput {
        fn requirements() -> &'static [Requirement] {
            const R: &[Requirement] = &[
                Requirement::new("secret_field", "view_secrets"),
                Requirement::new("admin_field", "admin"),
            ];
            R
        }
    }

    #[test]
    fn shape_input_removes_unauthorized_fields() {
        let auth = AuthContext::new(Vec::<String>::new());
        let schema = SchemaShaper::shape_input::<TestInput>(&auth);

        let props = schema.get("properties").unwrap().as_object().unwrap();
        assert!(props.contains_key("name"));
        assert!(props.contains_key("public_field"));
        assert!(!props.contains_key("secret_field"));
        assert!(!props.contains_key("admin_field"));
    }

    #[test]
    fn shape_input_keeps_authorized_fields() {
        let auth = AuthContext::new(vec!["view_secrets", "admin"]);
        let schema = SchemaShaper::shape_input::<TestInput>(&auth);

        let props = schema.get("properties").unwrap().as_object().unwrap();
        assert!(props.contains_key("name"));
        assert!(props.contains_key("secret_field"));
        assert!(props.contains_key("admin_field"));
    }

    #[test]
    fn shape_input_partial_authorization() {
        let auth = AuthContext::new(vec!["view_secrets"]);
        let schema = SchemaShaper::shape_input::<TestInput>(&auth);

        let props = schema.get("properties").unwrap().as_object().unwrap();
        assert!(props.contains_key("secret_field"));
        assert!(!props.contains_key("admin_field"));
    }

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct NoAuthInput {
        pub name: String,
    }

    impl AuthSchemaMetadata for NoAuthInput {
        fn requirements() -> &'static [Requirement] {
            &[]
        }
    }

    #[test]
    fn shape_input_no_requirements_returns_full_schema() {
        let auth = AuthContext::new(Vec::<String>::new());
        let shaped = SchemaShaper::shape_input::<NoAuthInput>(&auth);
        let full = rmcp::handler::server::tool::schema_for_type::<NoAuthInput>();
        // Same Arc — no clone happened
        assert!(Arc::ptr_eq(&shaped, &full));
    }

    #[test]
    fn shape_input_removes_from_required_array() {
        let auth = AuthContext::new(Vec::<String>::new());
        let schema = SchemaShaper::shape_input::<TestInput>(&auth);

        if let Some(Value::Array(required)) = schema.get("required") {
            let names: Vec<&str> = required.iter().filter_map(|v| v.as_str()).collect();
            assert!(!names.contains(&"secret_field"));
            assert!(!names.contains(&"admin_field"));
        }
    }

    // Output variant filtering tests

    #[derive(Serialize, JsonSchema)]
    #[serde(tag = "type")]
    #[allow(dead_code)]
    enum TestOutput {
        Success { id: String },
        AdminDetail { id: String, secret: String },
        Error { message: String },
    }

    impl AuthSchemaMetadata for TestOutput {
        fn requirements() -> &'static [Requirement] {
            const R: &[Requirement] = &[Requirement::new("AdminDetail", "admin")];
            R
        }
    }

    #[test]
    fn shape_output_removes_unauthorized_variants() {
        let auth = AuthContext::new(Vec::<String>::new());
        let schema = SchemaShaper::shape_output::<TestOutput>(&auth);

        let schema_str = serde_json::to_string(&*schema).unwrap();
        assert!(!schema_str.contains("AdminDetail"));
        assert!(schema_str.contains("Success"));
        assert!(schema_str.contains("Error"));
    }

    #[test]
    fn shape_output_keeps_all_when_authorized() {
        let auth = AuthContext::new(vec!["admin"]);
        let schema = SchemaShaper::shape_output::<TestOutput>(&auth);

        let schema_str = serde_json::to_string(&*schema).unwrap();
        assert!(schema_str.contains("AdminDetail"));
        assert!(schema_str.contains("Success"));
    }
}
