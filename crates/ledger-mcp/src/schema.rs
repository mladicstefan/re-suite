//! The input schemas the server lists, written so a local model server can turn them
//! into a grammar. llama.cpp follows a `$ref` and drops the keywords beside it, reads
//! only the branches of a `oneOf`, and refuses a schema written `true`. What the server
//! accepts is serde's and does not change with them.

use std::sync::Arc;

use rmcp::model::JsonObject;
use rmcp::serde_json::{Map, Value};
use schemars::generate::SchemaSettings;
use schemars::transform::{RecursiveTransform, ReplaceBoolSchemas};
use schemars::{JsonSchema, Schema};

/// `T`'s schema with every subschema written in place, `{}` for `true`, and what sits
/// beside a union in each of its branches: a claim's `premises` in each kind.
pub fn plain<T: JsonSchema>() -> Arc<JsonObject> {
    let mut settings = SchemaSettings::draft2020_12();
    settings.inline_subschemas = true;
    let mut bools = ReplaceBoolSchemas::default();
    // llama.cpp reads `additionalProperties: false` as it is.
    bools.skip_additional_properties = true;
    let generator = (settings.with_transform(bools))
        .with_transform(RecursiveTransform(into_branches))
        .into_generator();
    let mut schema = generator.into_root_schema_for::<T>();
    let mut object = schema.as_object_mut().map_or_default(std::mem::take);
    // As rmcp lists one: the arguments type's own name and doc say nothing to a model.
    object.remove("title");
    object.remove("description");
    Arc::new(object)
}

/// Moves the properties beside a `oneOf` or `anyOf`, and which of them are required,
/// into each branch, after the branch's own.
fn into_branches(schema: &mut Schema) {
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    let Some(union) = ["oneOf", "anyOf"]
        .into_iter()
        .find(|k| object.contains_key(*k))
    else {
        return;
    };
    let Some(Value::Object(shared)) = object.remove("properties") else {
        return;
    };
    let required = object.remove("required");
    let Some(Value::Array(branches)) = object.get_mut(union) else {
        return;
    };
    for branch in branches.iter_mut().filter_map(Value::as_object_mut) {
        let own = branch
            .entry("properties")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(own) = own {
            own.extend(shared.clone());
        }
        if let Some(Value::Array(required)) = &required
            && let Value::Array(own) = branch
                .entry("required")
                .or_insert_with(|| Value::Array(vec![]))
        {
            own.extend(required.iter().cloned());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rmcp::serde_json::{self, json};
    use schemars::transform::Transform as _;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// One claim of each kind, as the playbooks, the trials or other tests write it.
    const CLAIMS: &[&str] = &[
        r#"{"kind": "format", "type_name": "ShaderCache", "spec": {
            "meta": {"id": "cache", "endian": "le"},
            "doc": "Says nothing about the bytes.",
            "seq": [
                {"id": "magic", "contents": "CACH"},
                {"id": "count", "type": "u4", "valid": {"max": 64}},
                {"id": "entries", "type": "entry", "repeat": "expr", "repeat-expr": "count"}
            ],
            "types": {"entry": {"seq": [{"id": "len", "type": "u2"}, {"id": "body", "size": "len"}]}}
        }}"#,
        r#"{"kind": "call_edge", "binary": "UnityCrashHandler64.exe", "caller": {"name": "fcn.140009c40"}, "callee": {"name": "HttpOpenRequestA"}}"#,
        r#"{"kind": "uses_technology", "host": "shop.example", "technology": "Nginx", "version": "1.25.3"}"#,
        r#"{"kind": "response_header", "endpoint": "GET shop.example/logo.png", "status": 200, "header": "content-type", "value": {"const": "image/png"}}"#,
        r#"{"kind": "string_table", "type_name": "CacheFile", "start": 64, "len": 40, "count": 5, "min_chars": 1}"#,
        r#"{"kind": "tagged_records", "type_name": "CacheFile", "start": 32, "size_len": 4, "tag_len": 2, "count": 3, "tags": [1, 2, 7]}"#,
        r#"{"kind": "field_relation", "type_name": "CacheFile", "field": {"offset": 4, "len": 4}, "equals": "snapshot_length"}"#,
        r#"{"kind": "record_array", "type_name": "CacheFile", "count_offset": 16, "count_len": 4,
            "first": 20, "stride": 12, "exact": false, "fields": [
            {"name": "id", "offset": 0, "len": 4, "is": {"uint": {"min": 1, "max": 4096}}}
        ]}"#,
        r#"{"kind": "status_set", "endpoint": "GET api.shop.example/v1/users/{id}", "statuses": [200, 404]}"#,
        r#"{"kind": "request_body_schema", "endpoint": "POST api.shop.example/graphql body.operationName=GetCart", "schema": {"properties": {"operationName": {"const": "GetCart"}}}}"#,
        r#"{"kind": "request_header", "endpoint": "POST api.shop.example/graphql body.operationName=GetCart", "header": "content-type", "value": true}"#,
        r#"{"kind": "memory_layout", "type_name": "CacheFile", "size": 24, "fields": [
            {"name": "magic",   "offset": 0,  "len": 4, "is": {"bytes": "4a534156"}},
            {"name": "version", "offset": 4,  "len": 4, "is": {"uint": {"min": 113, "max": 113}}},
            {"name": "mode",    "offset": 8,  "len": 4, "is": {"one_of": [0, 1, 5]}},
            {"name": "scale",   "offset": 12, "len": 4, "is": {"float": {"min": 0, "max": 100}}},
            {"name": "padding", "offset": 16, "len": 8, "is": "zero"}
        ]}"#,
        r#"{"kind":"memory_layout","type_name":"Player","size":32,"fields":[{"name":"hp","offset":0,"len":4},{"name":"pos","offset":8,"len":12}],"premises":[]}"#,
        r#"{"kind": "request_signature", "endpoint": "POST api.shop.example/v1/orders", "header": "x-signature", "algorithm": "hmac_sha256", "encoding": "hex", "key": "<secret id>", "signed": [{"header": "x-timestamp"}, {"text": "."}, "body"]}"#,
        r#"{"kind": "response_schema", "endpoint": "GET api.shop.example/v1/cart/me", "status": 200, "schema": {"required": ["items", "total"]}}"#,
        r#"{"kind": "names_endpoint", "script": "https://shop.example/static/js/main.4f2a.js", "endpoint": "POST api.shop.example/v1/orders"}"#,
        r#"{"kind": "message_schema", "endpoint": "WS chat.example/live body.type=subscribe", "direction": "sent", "schema": {"required": ["channel"], "properties": {"channel": {"type": "string"}}}}"#,
        r#"{"kind": "sent_from", "endpoint": "GET api.shop.example/v1/cart/{id}", "script": "https://shop.example/static/js/main.js", "module": "module-318.js"}"#,
        r#"{"kind": "flows_from", "endpoint": "GET api.shop.example/v1/me", "place": "header:authorization", "source": "POST api.shop.example/v1/{action}", "source_place": "body:/token"}"#,
        r#"{"kind": "graphql_operation", "endpoint": "POST api.shop.example/graphql body.operationName=GetCart", "operation": "GetCart", "type": "query", "fields": ["cart", "me"]}"#,
        r#"{"kind": "module_interface", "module": "https://shop.example/pricing.wasm",
            "direction": "export", "name": "total", "item": "func",
            "signature": "(i32, i32) -> (i32)"}"#,
    ];

    /// Each tool's name and the input schema the server lists for it.
    fn listed() -> Vec<(String, Value)> {
        let tools = crate::LedgerServer::tool_router().list_all();
        let schema = |tool: rmcp::model::Tool| Value::Object(tool.input_schema.as_ref().clone());
        tools
            .into_iter()
            .map(|t| (t.name.to_string(), schema(t)))
            .collect()
    }

    /// The branches of `propose`'s claim, one per kind.
    fn kinds(propose: &Value) -> &[Value] {
        let branches = propose.pointer("/properties/claim/oneOf");
        branches
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// What in a schema a model server cannot read: a schema written as a boolean, a
    /// `$ref` with keywords beside it, a definition nothing refers to.
    fn unreadable(schema: Value) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut schema = Schema::try_from(schema)?;
        let (mut found, mut refs) = (Vec::new(), BTreeSet::new());
        let mut visit = |at: &mut Schema| {
            if let Some(b) = at.as_bool() {
                found.push(format!("the schema {b}"));
            }
            let Some(object) = at.as_object_mut() else {
                return;
            };
            if object.get("additionalProperties") == Some(&Value::Bool(false)) {
                // A keyword llama.cpp reads, so it is not walked as a schema.
                object.remove("additionalProperties");
            }
            if let Some(Value::String(to)) = object.get("$ref") {
                refs.insert(to.clone());
                if ["properties", "required", "type"]
                    .iter()
                    .any(|k| object.contains_key(*k))
                {
                    found.push(format!("{to} beside other keywords"));
                }
            }
        };
        RecursiveTransform(&mut visit).transform(&mut schema);
        let defs = schema.get("$defs").and_then(Value::as_object);
        for name in defs.into_iter().flat_map(Map::keys) {
            if !refs.contains(&format!("#/$defs/{name}")) {
                found.push(format!("{name} defined and not referred to"));
            }
        }
        Ok(found)
    }

    #[test]
    fn every_listed_schema_is_plain() -> TestResult {
        let tools = listed();
        assert_eq!(tools.len(), 5, "one schema per tool");
        for (name, schema) in &tools {
            assert_eq!(schema["type"], "object", "{name}: MCP lists an object");
            assert_eq!(unreadable(schema.clone())?, Vec::<String>::new(), "{name}");
        }
        let propose = tools.iter().find(|(name, _)| name == "propose");
        let branches = kinds(&propose.ok_or("propose is listed")?.1);
        assert!(!branches.is_empty(), "the claim lists its kinds");
        for branch in branches {
            let kind = branch.pointer("/properties/kind/const");
            assert!(kind.is_some_and(Value::is_string), "{branch}");
            assert_eq!(
                branch["required"][0], "kind",
                "{kind:?}: the kind comes first"
            );
            assert!(branch["properties"].get("premises").is_some(), "{kind:?}");
            assert!(branch.get("$ref").is_none(), "{kind:?} is written in place");
        }
        Ok(())
    }

    #[test]
    fn a_claim_of_each_kind_fits_the_listed_schema_and_needs_its_kind() -> TestResult {
        let tools = listed();
        let propose = tools.iter().find(|(name, _)| name == "propose");
        let propose = &propose.ok_or("propose is listed")?.1;
        let fits = jsonschema::validator_for(propose)?;
        let mut filed = BTreeSet::new();
        for text in CLAIMS {
            let claim: Value = serde_json::from_str(text)?;
            let args = json!({"claim": claim});
            // What the server accepts, which the schema must let through.
            let read = serde_json::from_value::<crate::ProposeArgs>(args.clone())?;
            crate::tools::claim_of(read.claim).map_err(|r| r.to_string())?;
            fits.validate(&args).map_err(|e| format!("{text}: {e}"))?;
            filed.insert(claim["kind"].as_str().unwrap_or_default().to_owned());
            let mut kindless = claim;
            if let Some(claim) = kindless.as_object_mut() {
                claim.remove("kind");
            }
            assert!(
                !fits.is_valid(&json!({"claim": kindless})),
                "{text} without its kind"
            );
        }
        let listed = kinds(propose)
            .iter()
            .map(|branch| branch["properties"]["kind"]["const"].as_str());
        let listed: BTreeSet<_> = listed
            .map(|kind| kind.unwrap_or_default().to_owned())
            .collect();
        assert_eq!(filed, listed, "a claim of every kind the schema lists");
        Ok(())
    }

    #[test]
    fn a_claim_that_does_not_read_is_refused_with_a_next_step() -> TestResult {
        let status =
            json!({"kind": "status_set", "endpoint": "GET shop.example/", "statuses": [200]});
        // As a model sent one in a trial: what goes beside the claim, inside it.
        let nested =
            json!({"claim": {"claim": status, "evidence": ["0123abcd"]}, "all_captures": true});
        let mut kindless = status;
        if let Some(claim) = kindless.as_object_mut() {
            claim.remove("kind");
        }
        let mut refusals = Vec::new();
        for args in [nested, json!({"claim": kindless})] {
            let args = serde_json::from_value::<crate::ProposeArgs>(args)?;
            let refused = crate::tools::claim_of(args.claim)
                .err()
                .ok_or("read as a claim")?;
            assert_eq!(refused.code, "claim_malformed", "{refused}");
            refusals.push(refused.to_string());
        }
        assert_eq!(
            refusals,
            [
                "claim_malformed [claim]: missing field `kind`. Next: This claim holds another `claim`: give the claim itself as `claim`, an object with its `kind`, and put `evidence` and `all_captures` beside `claim`, not inside it.",
                "claim_malformed [claim]: missing field `kind`. Next: A claim is an object with its `kind` and that kind's fields, as the propose schema lists them; `evidence` and `all_captures` go beside `claim`, not inside it.",
            ]
        );
        Ok(())
    }
}
