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
