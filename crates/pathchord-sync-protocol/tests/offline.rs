use std::collections::HashMap;

use pathchord_sync_protocol::{
    jcs::parse_strict,
    offline::{Error, OfflineQueue, Receipt, ResourceHead, Status, Version},
};
use serde_json::{Value, json};

const FRESH: &str = "4086422f-656b-4c1f-bd8a-cc89366a0bf9";

fn history() -> Vec<Value> {
    let mut fixtures =
        parse_strict(include_str!("../../../sync/fixtures/publications.json")).unwrap();
    serde_json::from_value(fixtures["history"].take()).unwrap()
}

fn commit(item: &Value) -> &Value {
    &item["body"]["commit"]
}

fn id(item: &Value) -> &str {
    commit(item)["commitId"].as_str().unwrap()
}

fn receipt(item: &Value) -> Receipt {
    serde_json::from_value(item["receipt"].clone()).unwrap()
}

fn queue(first: &Value) -> OfflineQueue {
    let mut head = receipt(first).version;
    head.revision -= 1;
    let checkpoint = first["body"]["checkpoint"]["parentDigest"]
        .as_str()
        .map(str::to_owned);
    OfflineQueue::new(head, checkpoint, HashMap::new()).unwrap()
}

fn offline_chain(items: &[Value]) -> OfflineQueue {
    let mut queue = queue(&items[0]);
    for item in items {
        queue.enqueue(commit(item).clone()).unwrap();
    }
    queue
}

#[test]
fn offline_creation_and_signed_renames_keep_their_exact_ancestry() {
    let items = history();
    assert_eq!(items.len(), 3);
    let mut queue = offline_chain(&items);
    let resource = &commit(&items[0])["changes"][0]["resourceId"];
    assert_eq!(queue.begin(&items[1]["body"]), Err(Error::State));
    for (index, item) in items.iter().enumerate() {
        assert_eq!(queue.status(id(item)), Some(Status::Ready));
        let original = queue.commit(id(item)).unwrap();
        assert_eq!(&original["changes"][0]["resourceId"], resource);
        if index > 0 {
            assert_eq!(
                original["changes"][0]["base"]["commitId"],
                id(&items[index - 1])
            );
        }
        let original_head = queue.head().clone();
        let expected = receipt(item);
        assert_eq!(serde_json::to_value(&expected).unwrap(), item["receipt"]);
        assert_eq!(queue.acknowledge(&expected), Err(Error::Receipt));
        queue.begin(&item["body"]).unwrap();
        assert_eq!(queue.status(id(item)), Some(Status::Uncertain));
        assert_eq!(queue.head(), &original_head);
        assert_eq!(queue.cancel(id(item)), Err(Error::State));
        let mut wrong = expected.clone();
        wrong.digest = "0".repeat(64);
        assert_eq!(queue.acknowledge(&wrong), Err(Error::Receipt));
        wrong = expected.clone();
        wrong.version.epoch = FRESH.to_owned();
        assert_eq!(queue.acknowledge(&wrong), Err(Error::Receipt));
        assert_eq!(queue.head(), &original_head);
        queue.acknowledge(&expected).unwrap();
        queue.acknowledge(&receipt(&items[0])).unwrap();
        assert_eq!(queue.head(), &expected.version);
        assert_eq!(queue.status(id(item)), Some(Status::Published));
        assert_eq!(queue.commit(id(item)), Some(commit(item)));
    }
    assert_eq!(
        queue.commit(id(&items[2])).unwrap()["changes"][0]["metadata"]["name"],
        "final"
    );
}

#[test]
fn wrong_scope_stale_heads_and_invalid_predecessors_have_no_effect() {
    let items = history();
    let mut queue = queue(&items[0]);
    let mut first = commit(&items[0]).clone();
    first["epoch"] = json!(FRESH);
    assert_eq!(queue.enqueue(first), Err(Error::WrongScope));
    assert_eq!(queue.enqueue(commit(&items[1]).clone()), Err(Error::Parent));
    let mut duplicate = commit(&items[0]).clone();
    duplicate["changes"][1] = duplicate["changes"][0].clone();
    assert_eq!(queue.enqueue(duplicate), Err(Error::Invalid));
    queue.enqueue(commit(&items[0]).clone()).unwrap();
    assert_eq!(
        queue.enqueue(commit(&items[0]).clone()),
        Err(Error::Duplicate)
    );
    for (field, value) in [
        ("base", json!({"commitId": id(&items[1])})),
        ("base", json!({"commitId": id(&items[2])})),
        ("base", json!({"commitId": id(&items[0]),"revision": 1})),
        ("resourceId", json!(FRESH)),
        ("operation", json!("restore")),
    ] {
        let mut second = commit(&items[1]).clone();
        second["changes"][0][field] = value;
        assert_eq!(queue.enqueue(second), Err(Error::Parent));
    }
    let mut stale = items[0]["body"].clone();
    stale["candidate"]["revision"] = json!(0);
    assert_eq!(queue.begin(&stale), Err(Error::Stale));
    let mut wrong_epoch = items[0]["body"].clone();
    wrong_epoch["candidate"]["epoch"] = json!(FRESH);
    assert_eq!(queue.begin(&wrong_epoch), Err(Error::WrongScope));
    let mut wrong_parent = items[0]["body"].clone();
    wrong_parent["checkpoint"]["parentDigest"] = json!("0".repeat(64));
    assert_eq!(queue.begin(&wrong_parent), Err(Error::Stale));
    queue.enqueue(commit(&items[1]).clone()).unwrap();
    queue.begin(&items[0]["body"]).unwrap();
    assert_eq!(queue.status(id(&items[1])), Some(Status::Waiting));
}

#[test]
fn cancellation_holds_descendants_and_recovery_requires_a_new_unsigned_commit() {
    let items = history();
    let mut queue = offline_chain(&items);
    let mut independent = commit(&items[0]).clone();
    independent["commitId"] = json!("0f6f60c6-6192-4df0-9fb0-b94badbfcf5c");
    independent["changes"] = json!([independent["changes"][0]]);
    independent["changes"][0]["resourceId"] = json!(FRESH);
    independent["signatures"] = json!([]);
    queue.enqueue(independent.clone()).unwrap();
    queue.cancel(id(&items[0])).unwrap();
    assert_eq!(queue.status(id(&items[0])), Some(Status::Cancelled));
    assert_eq!(queue.status(id(&items[1])), Some(Status::Held));
    assert_eq!(queue.status(id(&items[2])), Some(Status::Held));
    assert_eq!(
        queue.status(independent["commitId"].as_str().unwrap()),
        Some(Status::Ready)
    );

    let original = id(&items[2]);
    let mut rebuilt = commit(&items[2]).clone();
    rebuilt["changes"][0]["operation"] = json!("create");
    rebuilt["changes"][0]["base"] = Value::Null;
    rebuilt["commitId"] = json!(FRESH);
    assert_eq!(
        queue.reconstruct(original, rebuilt.clone()),
        Err(Error::Invalid)
    );
    rebuilt["signatures"] = json!([]);
    queue.reconstruct(original, rebuilt).unwrap();
    assert_eq!(queue.status(FRESH), Some(Status::Ready));
    assert_eq!(queue.replacement(original), Some(FRESH));
    for item in &items {
        assert_eq!(queue.commit(id(item)), Some(commit(item)));
    }
}

#[test]
fn cancelling_a_tip_exposes_the_previous_local_writer_and_rejection_blocks_dependents() {
    let items = history();
    let mut queue = offline_chain(&items);
    queue.cancel(id(&items[2])).unwrap();
    let mut replacement = commit(&items[2]).clone();
    replacement["commitId"] = json!(FRESH);
    replacement["signatures"] = json!([]);
    queue.enqueue(replacement).unwrap();
    assert_eq!(queue.status(FRESH), Some(Status::Waiting));
    queue.begin(&items[0]["body"]).unwrap();
    queue.reject(id(&items[0])).unwrap();
    assert_eq!(queue.status(FRESH), Some(Status::Held));
    assert_eq!(queue.status(id(&items[2])), Some(Status::Cancelled));
}

#[test]
fn restored_resource_head_accepts_the_current_revision_only() {
    let items = history();
    let first = &items[0];
    let current = receipt(first);
    let head: Version = current.version;
    let resource_id = commit(first)["changes"][0]["resourceId"].as_str().unwrap();
    let resources = HashMap::from([(
        resource_id.to_owned(),
        ResourceHead {
            revision: head.revision,
            commit_id: current.commit_id,
            deleted: false,
        },
    )]);
    let mut queue = OfflineQueue::new(
        head,
        Some(first["head"]["checkpoint"].as_str().unwrap().into()),
        resources,
    )
    .unwrap();
    let mut second = commit(&items[1]).clone();
    second["signatures"] = json!([]);
    second["changes"][0]["base"] = json!({"revision": queue.head().revision - 1});
    assert_eq!(queue.enqueue(second.clone()), Err(Error::Parent));
    second["changes"][0]["base"] = json!({"revision": queue.head().revision});
    queue.enqueue(second).unwrap();
    assert_eq!(queue.status(id(&items[1])), Some(Status::Ready));
}
