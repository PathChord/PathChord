//! Bind an existing private TransitProxy slot only from a local review. Neither
//! the server nor the Web gateway may choose a credential on the host.
use super::*;
use crate::{
    ownership::Definition,
    projection::{self, Credential, PrivateStore},
};
use std::collections::BTreeMap;

type Exists = dyn Fn(&str) -> bool + Send + Sync;
#[derive(Clone, Default)]
pub(super) struct References(pub Option<Arc<Exists>>);

impl PrivateStore for References {
    fn resolve(&self, reference: &str) -> Option<Credential> {
        // Reference-only projection needs existence, never the secret fields.
        (self.0.as_ref()?)(reference).then(Credential::new)
    }
    fn stage(&mut self, _: Credential) -> Option<String> {
        None
    }
}

impl Controller {
    pub fn with_private_references(
        mut self,
        exists: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.references = References(Some(Arc::new(exists)));
        self
    }
}

pub(super) fn selections(body: &Value) -> Result<BTreeMap<String, String>> {
    let Some(input) = body.get("credentials") else {
        return Ok(BTreeMap::new());
    };
    let selected: BTreeMap<String, String> = serde_json::from_value(input.clone())?;
    if selected.is_empty()
        || selected
            .iter()
            .any(|(id, slot)| !valid_id(id) || !projection::valid_slot(slot))
    {
        return Err(INVALID);
    }
    Ok(selected)
}

pub(super) fn check(change: &Value, slot: &str, store: &References) -> Result<()> {
    let content = &change["content"];
    if change["kind"] != "TransitProxy"
        || content["resource"]["kind"] != "TransitProxy"
        || content["requires"] != json!(["spec.credentialsRef"])
        || content.get("credentials").is_some()
        || !projection::plain_update(Role::Ingress, &json!({"resource":content["resource"]}))
        || store.resolve(slot).is_none()
    {
        return Err(REVIEW);
    }
    Ok(())
}

pub(super) fn binding(slot: &str) -> [u8; 32] {
    Sha256::digest(slot.as_bytes()).into()
}

pub(super) fn materialize(
    b: &Binding,
    change: &Value,
    slot: &str,
    store: &References,
) -> Result<(Definition, Value)> {
    check(change, slot, store)?;
    let content = &change["content"];
    let src = Source::new(b.settings.clone())?;
    let policy = projection::Policy::new(Role::Ingress, &src);
    let mut approved = content["resource"].clone();
    approved["spec"]["credentialsRef"] = json!(slot);
    let staged = policy
        .receive(content, Some(&approved), store)
        .map_err(|_| REVIEW)?;
    // The exact target and slot were already bound to this local preview.
    // Any further change in scope must stop rather than bypass reconfirmation.
    let document = staged
        .materialize(&mut store.clone(), || false)
        .map_err(|_| REVIEW)?;
    Ok((
        Definition::projected(content, Some(binding(slot)))?,
        document,
    ))
}
