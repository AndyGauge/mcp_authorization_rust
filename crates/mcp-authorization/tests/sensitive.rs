//! `#[sensitive]` marks schemas `"x-sensitive": true` without hiding them.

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

#[derive(Deserialize, Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Contact {
    name: String,
    #[sensitive]
    phone: String,
}

#[derive(Deserialize, Serialize, JsonSchema, AuthSchema)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct Applicant {
    applicant_id: String,
    #[sensitive]
    date_of_birth: String,
    #[sensitive]
    contacts: Vec<Contact>,
    #[sensitive]
    #[requires("admin")]
    ssn: Option<String>,
    #[sensitive]
    raw: serde_json::Value,
}

#[test]
fn fields_are_marked_not_hidden() {
    let schema = input::<Applicant>(&[]);
    let props = &schema["properties"];
    assert_eq!(props["dateOfBirth"]["x-sensitive"], true);
    assert_eq!(props["raw"]["x-sensitive"], true);
    assert!(props["applicantId"].get("x-sensitive").is_none());
    // An array keeps its element schema (and the element type's own markers).
    assert_eq!(props["contacts"]["x-sensitive"], true);
    assert_eq!(props["contacts"]["items"]["$ref"], "#/$defs/Contact");
    assert_eq!(
        schema["$defs"]["Contact"]["properties"]["phone"]["x-sensitive"],
        true
    );
    assert!(schema["$defs"]["Contact"]["properties"]["name"]
        .get("x-sensitive")
        .is_none());
}

#[test]
fn gated_and_sensitive() {
    assert!(input::<Applicant>(&[])["properties"].get("ssn").is_none());
    assert_eq!(
        input::<Applicant>(&["admin"])["properties"]["ssn"]["x-sensitive"],
        true
    );
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type")]
#[allow(dead_code)]
enum Lookup {
    Found {
        id: String,
    },
    #[sensitive]
    FoundWithPii {
        id: String,
        address: String,
    },
}

#[test]
fn variants_are_marked() {
    let schema = SchemaShaper::shape_output::<Lookup>(&AuthContext::empty());
    let items = schema["oneOf"].as_array().unwrap();
    let marked: Vec<bool> = items
        .iter()
        .map(|i| i.get("x-sensitive").is_some())
        .collect();
    assert_eq!(marked, [false, true]);
}

#[test]
fn registered_tools_carry_markers() {
    let mut reg = AuthToolRegistry::new();
    reg.register_typed::<Applicant, Lookup>("lookup", "Lookup");
    let tool = &reg.materialize(&AuthContext::empty())[0];
    assert_eq!(
        tool.input_schema["properties"]["dateOfBirth"]["x-sensitive"],
        true
    );
    assert_eq!(
        tool.output_schema.as_ref().unwrap()["oneOf"][1]["x-sensitive"],
        true
    );
}
