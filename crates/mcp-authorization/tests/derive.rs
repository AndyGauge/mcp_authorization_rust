//! `#[derive(AuthSchema)]` output.

use mcp_authorization::{AuthSchema, AuthSchemaMetadata, Requirement};

fn names<T: AuthSchemaMetadata>() -> Vec<(&'static str, &'static str)> {
    T::requirements()
        .iter()
        .map(|r| match (&r.name, &r.capability) {
            (std::borrow::Cow::Borrowed(n), std::borrow::Cow::Borrowed(c)) => (*n, *c),
            _ => panic!("derived requirements are static: {r:?}"),
        })
        .collect()
}

#[derive(AuthSchema)]
#[allow(dead_code)]
struct Plain {
    id: String,
    #[requires("admin")]
    secret: Option<String>,
}

#[derive(AuthSchema)]
#[allow(dead_code)]
struct Generic<T> {
    id: T,
    #[requires("admin")]
    extra: Option<T>,
}

#[derive(AuthSchema)]
#[allow(dead_code)]
enum Out {
    Ok,
    #[requires("admin")]
    Detailed {
        id: String,
    },
}

#[test]
fn struct_fields() {
    assert_eq!(names::<Plain>(), [("secret", "admin")]);
    assert_eq!(names::<Generic<u8>>(), [("extra", "admin")]);
}

#[test]
fn enum_variants() {
    assert_eq!(names::<Out>(), [("Detailed", "admin")]);
}

#[test]
fn requirement_is_const_constructible() {
    const R: Requirement = Requirement::new("a", "b");
    assert_eq!(R, Requirement::owned("a", String::from("b")));
}

// --- serde naming -----------------------------------------------------------
//
// Each case asserts against the schema schemars actually generates, so the
// derive's names cannot drift from serde's.

use mcp_authorization::{AuthContext, SchemaShaper};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn props<T: JsonSchema + AuthSchemaMetadata + 'static>(caps: &[&str]) -> Vec<String> {
    let schema = SchemaShaper::shape_input::<T>(&AuthContext::new(caps.iter().copied()));
    schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

/// The gated property is hidden without `admin`, shown with it, and nothing
/// else changes.
fn assert_gates<T: JsonSchema + AuthSchemaMetadata + 'static>(gated: &str) {
    let full = props::<T>(&["admin"]);
    assert!(full.iter().any(|p| p == gated), "{gated} not in {full:?}");
    let mut shaped = props::<T>(&[]);
    shaped.push(gated.to_owned());
    shaped.sort();
    let mut full = full;
    full.sort();
    assert_eq!(shaped, full);
}

macro_rules! rename_all_case {
    ($name:ident, $rule:literal, $expected:literal) => {
        #[derive(Deserialize, JsonSchema, AuthSchema)]
        #[serde(rename_all = $rule)]
        #[allow(dead_code)]
        struct $name {
            applicant_id: String,
            #[requires("admin")]
            stage_id: Option<String>,
        }
    };
}

rename_all_case!(Lower, "lowercase", "stage_id");
rename_all_case!(Upper, "UPPERCASE", "STAGE_ID");
rename_all_case!(Pascal, "PascalCase", "StageId");
rename_all_case!(Camel, "camelCase", "stageId");
rename_all_case!(Snake, "snake_case", "stage_id");
rename_all_case!(ScreamingSnake, "SCREAMING_SNAKE_CASE", "STAGE_ID");
rename_all_case!(Kebab, "kebab-case", "stage-id");
rename_all_case!(ScreamingKebab, "SCREAMING-KEBAB-CASE", "STAGE-ID");

#[test]
fn rename_all_rules_match_serde() {
    assert_gates::<Lower>("stage_id");
    assert_gates::<Upper>("STAGE_ID");
    assert_gates::<Pascal>("StageId");
    assert_gates::<Camel>("stageId");
    assert_gates::<Snake>("stage_id");
    assert_gates::<ScreamingSnake>("STAGE_ID");
    assert_gates::<Kebab>("stage-id");
    assert_gates::<ScreamingKebab>("STAGE-ID");
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct ExplicitRename {
    id: String,
    #[serde(rename = "routingTarget", default)]
    #[requires("admin")]
    stage_id: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct SchemarsRename {
    id: String,
    #[serde(rename = "serde_name")]
    #[schemars(rename = "schema_name")]
    #[requires("admin")]
    stage_id: Option<String>,
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct RawIdent {
    id: String,
    #[requires("admin")]
    r#type: Option<String>,
}

#[test]
fn explicit_and_schemars_renames() {
    assert_gates::<ExplicitRename>("routingTarget");
    assert_gates::<SchemarsRename>("schema_name");
    assert_gates::<RawIdent>("type");
}

#[derive(Deserialize, Serialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Directional {
    id: String,
    #[serde(rename(serialize = "outName", deserialize = "inName"))]
    #[requires("admin")]
    value: Option<String>,
}

#[test]
fn directional_rename_gates_both_names() {
    assert_gates::<Directional>("inName");
    assert_eq!(
        names::<Directional>(),
        [("outName", "admin"), ("inName", "admin")]
    );
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct AllOf {
    id: String,
    #[requires("admin")]
    #[requires("audit")]
    reason: Option<String>,
}

#[test]
fn several_requires_need_all() {
    assert!(!props::<AllOf>(&["admin"]).contains(&"reason".to_owned()));
    assert!(!props::<AllOf>(&["audit"]).contains(&"reason".to_owned()));
    assert!(props::<AllOf>(&["admin", "audit"]).contains(&"reason".to_owned()));
}

#[derive(Serialize, JsonSchema, AuthSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(dead_code)]
enum RenamedVariants {
    Success {
        id: String,
    },
    #[requires("admin")]
    ReroutedSuccess {
        id: String,
    },
    #[serde(rename = "boom")]
    #[requires("admin")]
    Failure {
        message: String,
    },
}

#[test]
fn variant_renames() {
    assert_eq!(
        names::<RenamedVariants>(),
        [("rerouted_success", "admin"), ("boom", "admin")]
    );
    let shaped = SchemaShaper::shape_output::<RenamedVariants>(&AuthContext::empty());
    let text = serde_json::to_string(&*shaped).unwrap();
    assert!(text.contains("success"));
    assert!(!text.contains("rerouted_success"));
    assert!(!text.contains("boom"));
}

// --- typed capabilities -----------------------------------------------------

struct BackwardRouting;
impl mcp_authorization::Capability for BackwardRouting {
    const NAME: &'static str = "backward_routing";
}

#[derive(Deserialize, JsonSchema, AuthSchema)]
#[allow(dead_code)]
struct Typed {
    id: String,
    #[requires(BackwardRouting)]
    stage_id: Option<String>,
    #[requires(self::BackwardRouting)]
    reason: Option<String>,
}

#[test]
fn requires_accepts_a_capability_type() {
    assert_eq!(
        names::<Typed>(),
        [
            ("stage_id", "backward_routing"),
            ("reason", "backward_routing")
        ]
    );
}
