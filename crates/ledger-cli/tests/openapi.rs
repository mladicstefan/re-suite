//! `ledger-cli --openapi` on a ledger filed and checked here, judged by the validator
//! the flake pins (openapi-spec-validator).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use ledger_checkers::{check_claim, checker_of, is_about};
use ledger_core::{
    Claim, ClaimKind, Event, EvidenceKind, HttpExchange, RequestBodySchema, RequestHeader,
    ResponseHeader, ResponseSchema, StatusSet, admit,
};
use ledger_store::Store;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The validator, found by the absolute path the flake sets.
fn validate(file: &Path) -> Result<Output, Box<dyn std::error::Error>> {
    let validator = std::env::var_os("LEDGER_TEST_OPENAPI")
        .ok_or("LEDGER_TEST_OPENAPI is not set: run the tests inside `nix develop`")?;
    Ok(Command::new(validator).arg(file).output()?)
}

fn exchange(method: &str, url: &str, request: &Value, status: u16, response: &Value) -> Value {
    // A part given without headers has none, and one without a body has no body.
    let part = |given: &Value| {
        let mut part =
            json!({"headers": given.get("headers").cloned().unwrap_or_else(|| json!([]))});
        if let Some(body) = given.get("body") {
            part["body"] = body.clone();
        }
        part
    };
    let (mut request, mut response) = (part(request), part(response));
    request["method"] = json!(method);
    request["url"] = json!(url);
    response["status"] = json!(status);
    json!({"request": request, "response": response})
}

/// Users, two GraphQL operations, a page and a file, as stored captures.
fn captures() -> Vec<Value> {
    let json_type = json!([{"name": "Content-Type", "value": "application/json"}, {"name": "X-Frame-Options", "value": "DENY"}]);
    let none = json!({});
    let user = |id: u32, status: u16, body: &Value| {
        let response = json!({"headers": json_type, "body": {"text": body.to_string()}});
        let url = format!("https://api.shop.example/v1/users/{id}");
        exchange("GET", &url, &none, status, &response)
    };
    let graphql = |operation: &str, n: u32| {
        let body = json!({"operationName": operation, "variables": {"n": n}}).to_string();
        let request =
            json!({"headers": [{"name": "x-client", "value": "web"}], "body": {"text": body}});
        let response = json!({"headers": json_type, "body": {"text": "{\"data\": {}}"}});
        exchange(
            "POST",
            "https://api.shop.example/graphql",
            &request,
            200,
            &response,
        )
    };
    let typed = |media: &str| json!({"headers": [{"name": "content-type", "value": media}]});
    let (page, file) = (typed("text/html"), typed("image/png"));
    vec![
        user(42, 200, &json!({"id": 42, "name": "ann"})),
        user(7, 200, &json!({"id": 7, "name": "bo"})),
        user(999, 404, &json!({"error": "not found"})),
        graphql("GetCart", 1),
        graphql("GetCart", 2),
        graphql("AddItem", 1),
        exchange("GET", "https://shop.example/about", &none, 200, &page),
        exchange("GET", "https://shop.example/logo.png", &none, 200, &file),
    ]
}

fn claims() -> Vec<ClaimKind> {
    let users = "GET api.shop.example/v1/users/{id}";
    let graphql = "POST api.shop.example/graphql";
    vec![
        ClaimKind::StatusSet(StatusSet {
            endpoint: users.into(),
            statuses: [200, 404].into(),
        }),
        // Wrong: a user that does not exist answers 404. Refuted, so it is left out.
        ClaimKind::StatusSet(StatusSet {
            endpoint: users.into(),
            statuses: [200].into(),
        }),
        ClaimKind::ResponseSchema(ResponseSchema {
            endpoint: format!("{users} type=application/json"),
            status: 200,
            schema: json!({"required": ["id", "name"]}),
        }),
        ClaimKind::ResponseHeader(ResponseHeader {
            endpoint: users.into(),
            status: 200,
            header: "x-frame-options".into(),
            value: json!({"const": "DENY"}),
        }),
        ClaimKind::RequestHeader(RequestHeader {
            endpoint: graphql.into(),
            header: "x-client".into(),
            value: json!({"const": "web"}),
        }),
        ClaimKind::RequestBodySchema(RequestBodySchema {
            endpoint: format!("{graphql} body.operationName=GetCart"),
            schema: json!({"required": ["variables"]}),
        }),
        // Held, and left out: OpenAPI has no statuses of a media type.
        ClaimKind::StatusSet(StatusSet {
            endpoint: "GET shop.example/{page} type=text/html".into(),
            statuses: [200].into(),
        }),
    ]
}

/// A ledger file with the captures, and each claim checked on every capture it is about.
fn filed(db: &Path) -> TestResult {
    let store = Store::open(db)?;
    let mut stored = Vec::new();
    for capture in captures() {
        let bytes = serde_json::to_vec(&capture)?;
        let id = store.add_evidence(EvidenceKind::HttpExchange, &bytes)?;
        let exchange: HttpExchange = serde_json::from_slice(&bytes)?;
        stored.push((id, bytes, exchange));
    }
    for kind in claims() {
        let claim = Claim {
            kind: kind.clone(),
            premises: BTreeSet::new(),
        };
        let id = claim.id()?;
        store.append(Event::Proposed {
            claim: admit(claim)?,
        })?;
        let about: Vec<_> = stored
            .iter()
            .filter(|(_, _, e)| is_about(&kind, e))
            .collect();
        let raw: Vec<_> = (about.iter())
            .map(|(id, bytes, _)| (id.clone(), EvidenceKind::HttpExchange, &bytes[..]))
            .collect();
        let verdict = check_claim(&id, &kind, &raw, Duration::from_secs(5))?;
        store.append(Event::Checked {
            claim: id,
            evidence: about.iter().map(|(id, _, _)| id.clone()).collect(),
            verdict,
            checker: Some(checker_of(&kind)),
        })?;
    }
    Ok(())
}

#[test]
fn the_exported_document_is_valid_openapi_and_a_broken_one_is_not() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("l.db");
    filed(&db)?;
    let out = dir.path().join("api.json");
    let cli = Command::new(env!("CARGO_BIN_EXE_ledger-cli"))
        .arg(&db)
        .arg("--openapi")
        .arg(&out)
        .output()?;
    let said = String::from_utf8_lossy(&cli.stdout);
    assert!(
        cli.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&cli.stderr)
    );
    assert!(
        said.contains("2 operations, 5 statements, 2 claims left out"),
        "{said}"
    );
    let verdict = validate(&out)?;
    let report = String::from_utf8_lossy(&verdict.stdout).into_owned();
    assert!(
        verdict.status.success() && report.contains("OK"),
        "{report}"
    );
    // The validator does refuse: a path parameter that no one declares is an error.
    let mut broken: Value = serde_json::from_slice(&std::fs::read(&out)?)?;
    let item = broken["paths"]["/v1/users/{id}"]
        .as_object_mut()
        .ok_or("no users path")?;
    item.remove("parameters").ok_or("no path parameters")?;
    let broken_file = dir.path().join("broken.json");
    std::fs::write(&broken_file, broken.to_string())?;
    assert!(
        !validate(&broken_file)?.status.success(),
        "the broken document was accepted"
    );
    Ok(())
}
