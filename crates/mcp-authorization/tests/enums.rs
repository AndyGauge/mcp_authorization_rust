//! Gated enum variants are removed in every serde enum representation, and
//! gating works in both directions (output structs, input enums).

use mcp_authorization::{AuthContext, AuthSchema, AuthSchemaMetadata, SchemaShaper};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize, JsonSchema)]
#[allow(dead_code)]
struct Payload {
    x: String,
}

/// The variants left in the shaped output schema, by the names serde writes.
fn variant_count<T: JsonSchema + AuthSchemaMetadata + 'static>(caps: &[&str]) -> (usize, String) {
    let schema = SchemaShaper::shape_output::<T>(&AuthContext::new(caps.iter().copied()));
    let items = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    (items, serde_json::to_string(&*schema).unwrap())
}

fn assert_hidden<T: JsonSchema + AuthSchemaMetadata + 'static>(kept: &[&str], hidden: &[&str]) {
    let (_, shaped) = variant_count::<T>(&[]);
    for name in kept {
        assert!(shaped.contains(name), "{name} missing from {shaped}");
    }
    for name in hidden {
        assert!(!shaped.contains(name), "{name} leaked in {shaped}");
    }
    let (_, full) = variant_count::<T>(&["admin"]);
    for name in hidden {
        assert!(
            full.contains(name),
            "{name} missing for a privileged caller"
        );
    }
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
enum External {
    PublicUnit,
    #[requires("admin")]
    SecretUnit,
    PublicStruct {
        id: String,
    },
    #[requires("admin")]
    SecretTuple(String),
    #[requires("admin")]
    SecretNewtype(Payload),
    #[requires("admin")]
    SecretStruct {
        id: String,
    },
}

#[test]
fn externally_tagged() {
    assert_hidden::<External>(
        &["PublicUnit", "PublicStruct"],
        &["SecretUnit", "SecretTuple", "SecretNewtype", "SecretStruct"],
    );
    assert_eq!(variant_count::<External>(&[]).0, 2);
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
enum AllUnit {
    Low,
    #[requires("admin")]
    Critical,
}

#[test]
fn all_unit() {
    let shaped = SchemaShaper::shape_output::<AllUnit>(&AuthContext::empty());
    assert_eq!(shaped["enum"], serde_json::json!(["Low"]));
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "kind")]
#[allow(dead_code)]
enum Internal {
    PublicUnit,
    #[requires("admin")]
    SecretUnit,
    PublicStruct {
        id: String,
    },
    #[requires("admin")]
    SecretNewtype(Payload),
    #[requires("admin")]
    SecretStruct {
        id: String,
    },
}

#[test]
fn internally_tagged_with_any_tag() {
    assert_hidden::<Internal>(
        &["PublicUnit", "PublicStruct"],
        &["SecretUnit", "SecretNewtype", "SecretStruct"],
    );
    assert_eq!(variant_count::<Internal>(&[]).0, 2);
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "t", content = "c")]
#[allow(dead_code)]
enum Adjacent {
    PublicUnit,
    #[requires("admin")]
    SecretUnit,
    #[requires("admin")]
    SecretTuple(String),
    #[requires("admin")]
    SecretStruct {
        id: String,
    },
}

#[test]
fn adjacently_tagged() {
    assert_hidden::<Adjacent>(
        &["PublicUnit"],
        &["SecretUnit", "SecretTuple", "SecretStruct"],
    );
    assert_eq!(variant_count::<Adjacent>(&[]).0, 1);
}

/// An internally tagged newtype carries its inner type's `$ref`; that name
/// must not be mistaken for the variant's.
#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum NewtypeNamedLikeItsPayload {
    Payload(Payload),
    #[requires("admin")]
    Other {
        id: String,
    },
}

#[test]
fn inner_ref_is_not_the_variant_name() {
    let (count, shaped) = variant_count::<NewtypeNamedLikeItsPayload>(&[]);
    assert_eq!(count, 1);
    assert!(shaped.contains("\"const\":\"Payload\""));
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct StructOutput {
    id: String,
    #[requires("admin")]
    audit_trail: Vec<String>,
}

#[test]
fn gated_field_on_an_output_struct() {
    let shaped = SchemaShaper::shape_output::<StructOutput>(&AuthContext::empty());
    let props = shaped["properties"].as_object().unwrap();
    assert!(props.contains_key("id"));
    assert!(!props.contains_key("audit_trail"));
    assert!(!shaped["required"]
        .as_array()
        .unwrap()
        .contains(&Value::from("audit_trail")));
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[serde(tag = "action")]
#[allow(dead_code)]
enum InputEnum {
    Advance {
        id: String,
    },
    #[requires("admin")]
    Reroute {
        id: String,
        stage: String,
    },
}

#[test]
fn gated_variant_on_an_input_enum() {
    let shaped = SchemaShaper::shape_input::<InputEnum>(&AuthContext::empty());
    let text = serde_json::to_string(&*shaped).unwrap();
    assert!(text.contains("Advance"));
    assert!(!text.contains("Reroute"));
}
