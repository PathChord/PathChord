use pathchord_config::Role;
use pathchord_sync_client::selection::{
    Barriers, Dependencies, Group, Hold, Member, Selector, requirement,
};
use pathchord_sync_protocol::offline::Version;
use semver::{Version as Release, VersionReq};
use serde_json::json;
use std::collections::BTreeSet;

fn ids(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|s| s.to_string()).collect()
}
fn group(revision: u64, values: &[&str]) -> Group {
    Group {
        version: Version {
            namespace_id: "src".into(),
            epoch: "A".into(),
            revision,
        },
        group_id: format!("{}-{revision}", values[0]),
        members: values
            .iter()
            .map(|&id| Member {
                id: id.into(),
                dependencies: Default::default(),
                compatibility: None,
                reviewed: true,
                deletion: false,
            })
            .collect(),
        complete: true,
        truncated: false,
    }
}
fn selector<'a>(
    release: &'a Release,
    barriers: &'a Barriers,
    local: &'a BTreeSet<String>,
) -> Selector<'a> {
    Selector {
        namespace: "src",
        epoch: "A",
        release,
        role: Role::Ingress,
        barriers,
        local,
        policy: Dependencies::default(),
    }
}

#[test]
fn user_ranges_narrow_and_cannot_lower_inferred_requirements() {
    let range = requirement([2, 1, 1], Some(">=1.0, <3.0")).unwrap();
    let req = VersionReq::parse(&range).unwrap();
    assert!(!req.matches(&Release::new(2, 1, 0)));
    assert!(req.matches(&Release::new(2, 1, 1)));
    assert!(!req.matches(&Release::new(3, 0, 0)));
    assert!(requirement([1, 1, 0], Some("future")).is_err());
}
#[test]
fn compatibility_falls_back_as_a_group_but_never_below_either_floor() {
    let old = Release::new(1, 0, 0);
    let new = Release::new(2, 0, 0);
    let mut groups = [
        group(1, &["a", "b"]),
        group(2, &["a", "b"]),
        group(2, &["z"]),
    ];
    groups[1].members[1].compatibility = Some(json!({"ingress":">=2.0.0"}));
    let want = ids(&["a", "b", "z"]);
    let mut floors = Barriers::default();
    let local = ids(&[]);
    for (release, expected) in [(&old, 1), (&new, 2)] {
        let plan = selector(release, &floors, &local)
            .select(&groups, &want, |_| true)
            .unwrap();
        assert!(plan.held.is_empty());
        assert_eq!(plan.units.len(), 2);
        assert_eq!(plan.units[0].len(), 1);
        assert_eq!(plan.units[0][0].version.revision, expected);
        assert_eq!(plan.units[0][0].members.len(), 2);
        assert_eq!(plan.units[1][0].version.revision, 2);
    }
    let mut egress = selector(&old, &floors, &local);
    egress.role = Role::Egress;
    assert_eq!(
        egress.select(&groups, &want, |_| true).unwrap().units[0][0]
            .version
            .revision,
        2
    );
    floors.applied.insert("b".into(), 2);
    let plan = selector(&old, &floors, &local)
        .select(&groups, &want, |_| true)
        .unwrap();
    assert_eq!(plan.held["a"], Hold::BelowFloor);
    assert_eq!(plan.units.len(), 1);
    floors.applied.clear();
    floors.deleted.insert("b".into(), 2);
    assert_eq!(
        selector(&old, &floors, &local)
            .select(&groups, &want, |_| true)
            .unwrap()
            .held["a"],
        Hold::Deleted
    );
    floors.revoked.insert("b".into());
    assert_eq!(
        selector(&new, &floors, &local)
            .select(&groups, &want, |_| true)
            .unwrap()
            .held["a"],
        Hold::Revoked
    );
    groups[0].version.epoch = "B".into();
    assert!(matches!(
        selector(&old, &floors, &local).select(&groups, &want, |_| true),
        Err(Hold::DifferentHistory)
    ));
}
#[test]
fn visibility_precedes_local_selection_and_dependencies_never_cross_sources() {
    let release = Release::new(1, 0, 0);
    let barriers = Barriers::default();
    let none = ids(&[]);
    let mut s = selector(&release, &barriers, &none);
    let mut history = [group(1, &["a"]), group(2, &["b"]), group(3, &["c"])];
    history[0].members[0].dependencies = ids(&["b"]);
    history[1].members[0].dependencies = ids(&["c"]);
    let want = ids(&["a"]);
    assert_eq!(
        s.select(&history, &want, |_| true).unwrap().held["a"],
        Hold::Prompt(ids(&["b", "c"]))
    );
    s.policy = Dependencies::Strict;
    assert_eq!(
        s.select(&history, &want, |_| true).unwrap().held["a"],
        Hold::Missing("b".into())
    );
    s.policy = Dependencies::Include;
    assert_eq!(
        s.select(&history, &want, |_| true).unwrap().units[0].len(),
        3
    );
    assert_eq!(
        s.select(&history, &want, |_| false).unwrap().held["a"],
        Hold::InvalidGraph
    );
    assert_eq!(
        s.select(&history[..1], &want, |_| true).unwrap().held["a"],
        Hold::Missing("b".into())
    );
    let available = ids(&["b"]);
    s.local = &available;
    assert_eq!(
        s.select(&history[..1], &want, |_| true).unwrap().units[0].len(),
        1
    );
    history[0].truncated = true;
    assert_eq!(
        s.select(&history, &want, |_| true).unwrap().held["a"],
        Hold::Incomplete
    );
    history[0].truncated = false;
    s.local = &none;
    let mut excluded = Barriers::default();
    excluded.excluded.insert("c".into());
    s.barriers = &excluded;
    assert_eq!(
        s.select(&history, &want, |_| true).unwrap().held["a"],
        Hold::Unauthorized
    );
    history[1].version.namespace_id = "other".into();
    assert!(matches!(
        s.select(&history, &want, |_| true),
        Err(Hold::DifferentHistory)
    ));
}

#[test]
fn pages_split_groups_but_never_change_the_selected_unit() {
    use pathchord_sync_client::selection::stage;
    let page = |id: &str, last: bool| {
        json!({
        "namespaceId":"src","epoch":"A","nextCursor":if last{None}else{Some("next")},
        "items":[{"revision":7,"groupEnd":last,"truncated":false,"commitId":"commit",
         "change":{"resourceId":id,"groupId":"ab","operation":"update","metadata":{}}}]})
    };
    let mut pages = [page("a", false), page("b", true)];
    let check = |input: &[serde_json::Value]| stage("src", "A", input, |_| (true, ids(&[])));
    assert!(matches!(check(&pages[..1]), Err(Hold::Incomplete)));
    let units = check(&pages).unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].members.len(), 2);
    pages[1]["items"][0]["truncated"] = json!(true);
    assert!(matches!(check(&pages), Err(Hold::Incomplete)));
    pages[1]["epoch"] = json!("B");
    assert!(matches!(check(&pages), Err(Hold::DifferentHistory)));
}
