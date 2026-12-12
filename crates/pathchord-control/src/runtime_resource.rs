//! Local Ingress resource operations shared by the client and dispatcher.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeResource {
    pub kind: &'static str,
    pub list: &'static str,
    pub detail: &'static str,
    pub capability: &'static str,
    pub id_key: &'static str,
    pub session_scoped: bool,
}

pub const RUNTIME_RESOURCES: [RuntimeResource; 5] = [
    RuntimeResource {
        kind: "sessions",
        list: "sessions.list",
        detail: "sessions.get",
        capability: "status:read",
        id_key: "session_id",
        session_scoped: false,
    },
    RuntimeResource {
        kind: "paths",
        list: "metrics.paths",
        detail: "paths.get",
        capability: "metrics:read",
        id_key: "path_id",
        session_scoped: true,
    },
    RuntimeResource {
        kind: "streams",
        list: "metrics.streams",
        detail: "streams.get",
        capability: "metrics:read",
        id_key: "stream_id",
        session_scoped: true,
    },
    RuntimeResource {
        kind: "listeners",
        list: "listeners.list",
        detail: "listeners.get",
        capability: "listeners:read",
        id_key: "id",
        session_scoped: false,
    },
    RuntimeResource {
        kind: "subscriptions",
        list: "subscriptions.list",
        detail: "subscriptions.get",
        capability: "status:read",
        id_key: "id",
        session_scoped: false,
    },
];
