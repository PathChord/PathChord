use pathchord_sync_client::{
    delivery::{Host, Outcome, Reply, Target, run},
    outbox::{Dispatch, Lookup, Operation, Outbox, Snapshot, Submission},
    ownership::Catalog,
};
use pathchord_sync_protocol::{jcs::canonicalize, offline::Version};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;

fn snapshot(head: &Version) -> Snapshot {
    Snapshot {
        head: head.clone(),
        checkpoint: None,
        resources: Default::default(),
    }
}
#[derive(Default)]
struct Simulated {
    submitted: usize,
    lost: Option<Value>,
    queries: usize,
}
impl Host for Simulated {
    fn reconcile(
        &mut self,
        _: &Target,
        base: &Version,
        commit: &Value,
    ) -> pathchord_sync_client::outbox::Result<(Snapshot, Submission)> {
        let mut candidate = base.clone();
        candidate.revision += 1;
        Ok((
            snapshot(base),
            Submission::Publish {
                body: json!({"operation":"publish","candidate":candidate,"commit":commit,"checkpoint":null}),
                if_match: "\"head\"".into(),
            },
        ))
    }
    fn submit(&mut self, d: Dispatch) -> Reply {
        self.submitted += 1;
        let mut receipt = d.body["candidate"].clone();
        receipt["commitId"] = json!(d.lookup.commit_id);
        let digest = Sha256::digest(canonicalize(&d.body).unwrap()).iter().fold(
            String::new(),
            |mut s, b| {
                write!(s, "{b:02x}").unwrap();
                s
            },
        );
        receipt["digest"] = json!(digest);
        match self.submitted {
            1 => Reply::Receipt(receipt),
            2 => Reply::Refused,
            3 => {
                self.lost = Some(receipt);
                Reply::Unknown
            }
            _ => panic!("replayed a body"),
        }
    }
    fn lookup(&mut self, request: &Lookup) -> Option<Value> {
        assert!(request.path().contains("/receipts/"));
        self.queries += 1;
        self.lost.take()
    }
}

#[test]
fn partial_result_is_nonzero_and_retry_only_queries_the_uncertain_target() {
    let mut db = Connection::open_in_memory().unwrap();
    Catalog::initialize(&db).unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("../../../sync/fixtures/publications.json")).unwrap();
    let targets = || {
        (1..=3)
            .map(|i| Target {
                namespace: format!("00000000-0000-4000-8000-{i:012}"),
                epoch: fixture["legacy"]["body"]["candidate"]["epoch"]
                    .as_str()
                    .unwrap()
                    .into(),
                commit: format!("00000000-0000-4000-8001-{i:012}"),
                operation: Operation::Publish,
            })
            .collect::<Vec<_>>()
    };
    for target in targets() {
        let base = Version {
            namespace_id: target.namespace.clone(),
            epoch: target.epoch,
            revision: 0,
        };
        let mut outbox = Outbox::create(&mut db, snapshot(&base)).unwrap();
        let mut commit = fixture["legacy"]["body"]["commit"].clone();
        commit["commitId"] = json!(target.commit);
        commit["namespaceId"] = json!(target.namespace);
        outbox.enqueue(&mut db, commit).unwrap();
    }
    let mut host = Simulated::default();
    let first = run(&mut db, targets(), &mut host);
    assert_ne!(first.exit_code(), 0);
    assert_eq!(
        first.0.iter().map(|r| r.1).collect::<Vec<_>>(),
        [Outcome::Published, Outcome::Refused, Outcome::ReceiptOnly]
    );
    let retry = run(&mut db, targets(), &mut host);
    assert_eq!(
        retry.0.iter().map(|r| r.1).collect::<Vec<_>>(),
        [Outcome::Published, Outcome::Blocked, Outcome::Published]
    );
    assert_eq!((host.submitted, host.queries), (3, 1));
    for (i, target) in targets().iter().enumerate() {
        let outbox = Outbox::open(&db, &target.namespace, &target.epoch).unwrap();
        assert_eq!(outbox.queue().head().revision, u64::from(i != 1));
    }
}

#[test]
fn multiple_writable_sources_need_an_explicit_choice_and_never_silently_retarget() {
    use pathchord_sync_client::{delivery::destinations, ownership::Pair};
    use std::collections::BTreeSet;
    let db = Connection::open_in_memory().unwrap();
    let id = Pair {
        namespace_id: "a".into(),
        resource_id: "stable".into(),
    };
    let all = BTreeSet::from(["a".to_owned(), "b".to_owned(), "c".to_owned()]);
    let chosen = BTreeSet::from(["b".to_owned(), "c".to_owned()]);
    assert!(destinations(&db, &id, &all, None).is_err());
    assert_eq!(
        destinations(&db, &id, &all, Some((&chosen, true))).unwrap(),
        chosen
    );
    assert_eq!(destinations(&db, &id, &all, None).unwrap(), chosen);
    let other = BTreeSet::from(["a".to_owned()]);
    assert!(destinations(&db, &id, &other, None).is_err());
    assert!(destinations(&db, &id, &other, Some((&chosen, true))).is_err());
    let new = Pair {
        resource_id: "recreated".into(),
        ..id
    };
    assert!(destinations(&db, &new, &all, None).is_err());
    assert_eq!(destinations(&db, &new, &other, None).unwrap(), other);
}
