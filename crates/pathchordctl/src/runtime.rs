use pathchord_control::{RUNTIME_RESOURCES, RequestEnvelope};
use serde_json::json;

use super::{CliError, request};

pub(super) fn query(
    kind: &str,
    name: Option<&str>,
    actor: String,
    page_size: Option<u64>,
    page_token: Option<String>,
) -> Result<RequestEnvelope, CliError> {
    let resource = RUNTIME_RESOURCES
        .iter()
        .find(|entry| entry.kind == kind)
        .ok_or_else(|| CliError::Config("unknown runtime resource; try api-resources".into()))?;
    let mut body = json!({});
    let operation = if let Some(name) = name {
        if page_size.is_some() || page_token.is_some() {
            return Err(CliError::Config("pagination applies only to lists".into()));
        }
        if name.trim().is_empty() {
            return Err(CliError::Config("missing resource name".into()));
        }
        let id = if resource.session_scoped {
            let (session, id) = name
                .split_once(':')
                .filter(|(session, id)| {
                    !session.trim().is_empty() && !id.trim().is_empty() && !id.contains(':')
                })
                .ok_or_else(|| {
                    CliError::Config(format!(
                        "{kind} require SESSION_ID:{}",
                        resource.id_key.to_ascii_uppercase()
                    ))
                })?;
            body["session_id"] = json!(session);
            id
        } else {
            name
        };
        body[resource.id_key] = json!(id);
        resource.detail
    } else {
        paginate(&mut body, page_size, page_token)?;
        resource.list
    };
    Ok(request(operation, actor, body, vec![resource.capability]))
}

pub(super) fn paginate(
    body: &mut serde_json::Value,
    page_size: Option<u64>,
    page_token: Option<String>,
) -> Result<(), CliError> {
    if let Some(size) = page_size {
        if !(1..=1000).contains(&size) {
            return Err(CliError::Config("--page-size must be in 1..=1000".into()));
        }
        body["page_size"] = json!(size);
    }
    if let Some(token) = page_token {
        if token.is_empty() || token.len() > 512 {
            return Err(CliError::Config("invalid --page-token".into()));
        }
        body["page_token"] = json!(token);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construct_queries_before_contacting_the_service() {
        for kind in ["paths", "streams"] {
            for name in ["", "1", ":1", "s:", "s:1:2"] {
                assert!(query(kind, Some(name), "test".into(), None, None).is_err());
            }
        }
        assert!(query("paths", Some("s:p"), "test".into(), Some(1), None).is_err());
        assert!(query("sessions", None, "test".into(), Some(1001), None).is_err());
        assert_eq!(
            query("streams", Some("s:3"), "test".into(), None, None)
                .unwrap()
                .body,
            json!({"session_id":"s", "stream_id":"3"})
        );
    }
}
