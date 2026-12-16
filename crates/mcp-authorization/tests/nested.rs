//! Gates inside nested types, and `$defs` pruning.

use std::collections::HashMap;

use mcp_authorization::{
    AuthContext, AuthSchema, AuthSchemaMetadata, AuthToolRegistry, SchemaShaper,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn input<T: JsonSchema + AuthSchemaMetadata + 'static>(caps: &[&str]) -> Value {
    Value::Object(
        (*SchemaShaper::shape_input::<T>(&AuthContext::new(caps.iter().copied()))).clone(),
    )
}

fn output<T: JsonSchema + AuthSchemaMetadata + 'static>(caps: &[&str]) -> Value {
    Value::Object(
        (*SchemaShaper::shape_output::<T>(&AuthContext::new(caps.iter().copied()))).clone(),
    )
}

fn def_props(schema: &Value, def: &str) -> Vec<String> {
    schema["$defs"][def]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("no $defs/{def} in {schema}"))
        .keys()
        .cloned()
        .collect()
}

// --- the probe's leak: a removed variant's payload type stayed in $defs ----

/// Internal audit payload
#[derive(Serialize, JsonSchema)]
#[allow(dead_code)]
struct SecretDetail {
    ssn_last4: String,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum Out {
    Ok {
        id: String,
    },
    #[requires("admin")]
    AdminOk {
        detail: SecretDetail,
    },
}

#[test]
fn removed_variant_takes_its_payload_definition_with_it() {
    let shaped = serde_json::to_string(&output::<Out>(&[])).unwrap();
    assert!(!shaped.contains("SecretDetail"), "{shaped}");
    assert!(!shaped.contains("ssn_last4"), "{shaped}");
    assert!(!shaped.contains("Internal audit payload"), "{shaped}");
    assert!(output::<Out>(&["admin"])["$defs"]["SecretDetail"].is_object());
}

#[derive(Serialize, JsonSchema)]
#[allow(dead_code)]
struct Shared {
    v: String,
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
enum SharedPayload {
    Public(Shared),
    #[requires("admin")]
    Private(Shared),
}

#[test]
fn still_referenced_definitions_are_kept() {
    assert!(output::<SharedPayload>(&[])["$defs"]["Shared"].is_object());
}

// --- gates inside nested types (Ruby gem #23) -------------------------------

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Filter {
    field: String,
    #[requires("admin")]
    include_deleted: Option<bool>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Search {
    query: String,
    one: Filter,
    maybe: Option<Filter>,
    many: Vec<Filter>,
    boxed: Box<Filter>,
    keyed: HashMap<String, Filter>,
}

#[test]
fn gate_inside_a_nested_type_through_containers() {
    assert_eq!(def_props(&input::<Search>(&[]), "Filter"), ["field"]);
    assert_eq!(
        def_props(&input::<Search>(&["admin"]), "Filter"),
        ["field", "include_deleted"]
    );
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Leaf {
    id: String,
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Middle {
    leaf: Leaf,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Top {
    middle: Middle,
}

#[test]
fn gate_two_levels_down() {
    assert_eq!(def_props(&input::<Top>(&[]), "Leaf"), ["id"]);
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
enum Status {
    Open,
    #[requires("admin")]
    Quarantined,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct WithStatus {
    status: Status,
}

#[test]
fn gated_variant_of_a_nested_enum() {
    assert_eq!(
        input::<WithStatus>(&[])["$defs"]["Status"]["enum"],
        serde_json::json!(["Open"])
    );
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Node {
    name: String,
    #[requires("admin")]
    owner: Option<String>,
    children: Vec<Node>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Tree {
    root: Node,
}

#[test]
fn recursive_types() {
    // As the root, `Node` refers to itself as `#`: its own gate applies at the root.
    let root = input::<Node>(&[]);
    assert!(!root["properties"]
        .as_object()
        .unwrap()
        .contains_key("owner"));
    // Nested, it lives in $defs and refers to itself there.
    assert_eq!(def_props(&input::<Tree>(&[]), "Node"), ["children", "name"]);
}

#[test]
fn registry_applies_nested_gates() {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<Search, Out>("search", "Search");
    let tool = &reg.materialize(&AuthContext::empty())[0];
    let schema = Value::Object((*tool.input_schema).clone());
    assert_eq!(def_props(&schema, "Filter"), ["field"]);
}

// --- configurations that cannot be shaped fail loudly ----------------------

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[schemars(inline)]
#[allow(dead_code)]
struct Inlined {
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct HasInlined {
    inner: Inlined,
}

#[test]
#[should_panic(expected = "is inlined")]
fn gated_inline_type_panics() {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<HasInlined, Out>("t", "t");
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Extra {
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct HasFlattened {
    id: String,
    #[serde(flatten)]
    extra: Extra,
}

#[test]
#[should_panic(expected = "flatten")]
fn gated_flattened_type_panics() {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<HasFlattened, Out>("t", "t");
}

mod a {
    #[derive(serde::Deserialize, schemars::JsonSchema, mcp_authorization::AuthSchema)]
    #[allow(dead_code)]
    pub struct Same {
        #[requires("admin")]
        pub x: Option<String>,
    }
}

mod b {
    #[derive(serde::Deserialize, schemars::JsonSchema, mcp_authorization::AuthSchema)]
    #[allow(dead_code)]
    pub struct Same {
        #[requires("admin")]
        pub y: Option<String>,
    }
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Colliding {
    a: a::Same,
    b: b::Same,
}

#[test]
#[should_panic(expected = "share the schema name")]
fn colliding_definition_names_panic() {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<Colliding, Out>("t", "t");
}
