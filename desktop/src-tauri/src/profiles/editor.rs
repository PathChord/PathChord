use super::*;
use pathchord_policy::{ConfigError, DISPLAY_NAME_ANNOTATION as DISPLAY_NAME};

pub(super) const DISABLED: &str = "# pathchord-disabled-rule ";
const KEEP: &str = "<keep-private>";

// Do not project existing provider tokens, annotations or private transport headers.
fn protected(row: &Value) -> &'static [&'static str] {
    match row["kind"].as_str() {
        Some("Subscription") => &["/metadata/annotations", "/spec/source/url"],
        Some("TransitProxy")
            if row["spec"]["options"] == KEEP
                || row.pointer("/spec/options/headers").is_some()
                || row.pointer("/spec/options/transport").is_some() =>
        {
            &["/metadata/annotations", "/spec/options"]
        }
        _ => &["/metadata/annotations"],
    }
}
fn project(mut rows: Vec<Value>) -> Vec<Value> {
    rows.retain(|r| r["kind"] != "IngressService");
    for row in &mut rows {
        if row["metadata"]["annotations"][DISPLAY_NAME]
            .as_str()
            .is_some_and(pathchord_policy::valid_display_name)
        {
            row["desktopDisplayName"] = row["metadata"]["annotations"][DISPLAY_NAME].clone();
        }
        for path in protected(row) {
            if let Some(value) = row.pointer_mut(path) {
                *value = json!(KEEP);
            }
        }
    }
    rows
}
fn restore(original: &[Value], mut rows: Vec<Value>) -> Result<String> {
    for row in &mut rows {
        if matches!(
            row["kind"].as_str(),
            Some("IngressService" | "List" | "EgressService")
        ) {
            return Err("external");
        }
        for path in protected(row) {
            if row.pointer(path).and_then(Value::as_str) != Some(KEEP) {
                continue;
            }
            let old = original
                .iter()
                .find(|r| {
                    r["kind"] == row["kind"]
                        && r["metadata"]["name"] == row["metadata"]["name"]
                        && r["metadata"]["namespace"] == row["metadata"]["namespace"]
                })
                .ok_or("privateField")?;
            // Never forward saved transport credentials to a different destination.
            if *path == "/spec/options"
                && ["host", "port", "protocol", "source"]
                    .iter()
                    .any(|key| old["spec"][key] != row["spec"][key])
            {
                return Err("privateField");
            }
            *row.pointer_mut(path).ok_or("invalid")? =
                old.pointer(path).ok_or("privateField")?.clone();
        }
        // Merge the public alias only after restoring all hidden annotations.
        if let Some(name) = row
            .as_object_mut()
            .and_then(|r| r.remove("desktopDisplayName"))
        {
            let name = name
                .as_str()
                .filter(|s| pathchord_policy::valid_display_name(s))
                .map(str::trim)
                .ok_or("displayName")?;
            let meta = row["metadata"].as_object_mut().ok_or("invalid")?;
            if meta.get("name").and_then(Value::as_str) == Some(name) {
                if let Some(map) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
                    map.remove(DISPLAY_NAME);
                }
                continue;
            }
            meta.entry("annotations")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("invalid")?
                .insert(DISPLAY_NAME.into(), json!(name));
        }
    }
    let mut comments = String::new();
    for row in &mut rows {
        if row.get("desktopDisabled").is_some() {
            if row["desktopDisabled"] != true
                || !matches!(row["kind"].as_str(), Some("ProxyRule" | "EgressRule"))
            {
                return Err("invalid");
            }
            row.as_object_mut()
                .ok_or("invalid")?
                .remove("desktopDisabled");
            comments.push_str(DISABLED);
            comments.push_str(&row.to_string());
            comments.push('\n');
            *row = Value::Null;
        }
    }
    rows.retain(|v| !v.is_null());
    rows.extend(
        original
            .iter()
            .filter(|r| r["kind"] == "IngressService")
            .cloned(),
    );
    Ok(documents(&rows)? + "\n" + &comments)
}
// The WebView represents integers as IEEE-754 doubles. Refuse lossy drafts.
fn safe_numbers(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(safe_numbers),
        Value::Object(map) => map.values().all(safe_numbers),
        Value::Number(n) => n
            .as_f64()
            .is_some_and(|v| v.abs() <= 9_007_199_254_740_991.0),
        _ => true,
    }
}
fn render(rows: Vec<Value>) -> Result<Value> {
    if !rows.iter().all(safe_numbers) {
        return Err("invalid");
    }
    let yaml = documents(&rows)?;
    if yaml.len() > MAX_CONFIGURATION_BYTES as usize || objects(&yaml)? != rows {
        return Err("invalid");
    }
    Ok(json!({"rows":rows,"yaml":yaml}))
}
pub(crate) async fn replace(dir: &Path, before: &str, after: &str) -> Result<()> {
    SourceTransaction::begin(dir.to_owned())
        .await
        .map_err(|_| "storage")?
        .commit(&[ResourceChange {
            path: MANAGED.into(),
            before: Some(before.into()),
            after: after.into(),
        }])
        .map_err(|_| "conflict")
}
pub fn validate_geo(bytes: Vec<u8>, site: bool) -> Result<Vec<u8>> {
    use pathchord_policy::geodata::{GeoIpDatabase, GeoSiteDatabase};
    if bytes.is_empty() {
        return Err("geoInvalid");
    }
    if site {
        GeoSiteDatabase::decode(&bytes).map_err(|_| "geoInvalid")?;
    } else {
        GeoIpDatabase::decode(&bytes).map_err(|_| "geoInvalid")?;
    }
    Ok(bytes)
}

impl Host {
    pub(crate) fn edit_source(&self) -> Result<(String, String)> {
        if self.attached.is_some() {
            return Err("independent");
        }
        let before = read(&self.directory()?.join(MANAGED))?;
        let key = revision(&before);
        Ok((before, key))
    }
    pub fn check_geo_revision(&self, revision: &str) -> Result<()> {
        if self.edit_source()?.1 != revision {
            return Err("conflict");
        }
        Ok(())
    }
    pub fn import_geo(&self, path: &Path, site: bool, revision: &str) -> Result<Value> {
        use pathchord_policy::geodata::MAX_DATABASE_BYTES;
        self.check_geo_revision(revision)?;
        if !path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= MAX_DATABASE_BYTES as u64)
        {
            return Err("file");
        }
        let mut bytes = Vec::new();
        fs::File::open(path)
            .and_then(|f| {
                f.take(MAX_DATABASE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|_| "file")?;
        self.store_geo(&validate_geo(bytes, site)?, revision)
    }
    pub fn store_geo(&self, bytes: &[u8], revision: &str) -> Result<Value> {
        use std::io::Write;
        self.check_geo_revision(revision)?;
        let file = format!(
            "../geo-{:032x}.dat",
            crate::random_id().map_err(|_| "storage")?
        );
        let mut dest =
            fs::File::create_new(self.directory()?.join(&file)).map_err(|_| "storage")?;
        dest.write_all(bytes)
            .and_then(|_| dest.sync_all())
            .map_err(|_| "storage")?;
        Ok(json!(file))
    }
    pub(crate) fn editor_rows(before: &str) -> Result<Vec<Value>> {
        let mut rows = objects(before)?;
        for line in before
            .lines()
            .filter_map(|line| line.strip_prefix(DISABLED))
        {
            let mut row: Value = serde_json::from_str(line).map_err(|_| "invalid")?;
            if !matches!(row["kind"].as_str(), Some("ProxyRule" | "EgressRule")) {
                return Err("invalid");
            }
            row["desktopDisabled"] = json!(true);
            rows.push(row);
        }
        Ok(rows)
    }
    // Only expose public aliases to the desktop, never an entire graph to status readers.
    pub fn display_names(&self) -> Result<Value> {
        let source = self.edit_source()?.0;
        let mut names = serde_json::Map::new();
        if source.contains(DISPLAY_NAME) {
            for row in objects(&source)? {
                let meta = &row["metadata"];
                if let Some(name) = meta["annotations"][DISPLAY_NAME]
                    .as_str()
                    .filter(|v| pathchord_policy::valid_display_name(v))
                {
                    let kind = row["kind"].as_str().ok_or("invalid")?;
                    let id = pathchord_policy::ResourceIdentity {
                        namespace: meta["namespace"].as_str().unwrap_or("default"),
                        name: meta["name"].as_str().ok_or("invalid")?,
                    }
                    .into_id();
                    names.insert(format!("{kind}/{id}"), json!(name));
                }
            }
        }
        Ok(Value::Object(names))
    }

    pub fn open_profile(&self) -> Result<Value> {
        let (before, key) = self.edit_source()?;
        inspect_at(&before, Some(&self.directory()?))?;
        let rows = Self::editor_rows(&before)?;
        let mut view = render(project(rows.clone()))?;
        let mut files = serde_json::Map::new();
        for row in rows.iter().filter(|r| r["kind"] == "Subscription") {
            if let Some(path) = row["spec"]["cache"]["path"].as_str() {
                let modified = self
                    .root
                    .join("state/subscriptions")
                    .join(path)
                    .symlink_metadata()
                    .ok()
                    .filter(|m| m.is_file())
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64);
                files.insert(path.into(), json!(modified));
            }
        }
        view["cacheFiles"] = Value::Object(files);
        view["revision"] = json!(key);
        Ok(view)
    }
    pub fn parse_profile(&self, draft: Value) -> Result<Value> {
        if self.attached.is_some() {
            return Err("independent");
        }
        match draft {
            Value::Array(rows) => render(rows),
            Value::String(text) if text.len() <= MAX_CONFIGURATION_BYTES as usize => {
                match resource_objects(&text) {
                    Ok(rows) => render(
                        rows.into_iter()
                            .map(|v| serde_json::to_value(v).map_err(|_| "invalid"))
                            .collect::<Result<_>>()?,
                    ),
                    Err(ConfigError::Yaml(e)) => Ok(
                        json!({"error":"invalid","location":e.location().map(|l|[l.line(),l.column()])}),
                    ),
                    Err(_) => Err("invalid"),
                }
            }
            _ => Err("invalid"),
        }
    }
    pub(crate) fn candidate(
        &self,
        expected: &str,
        rows: Vec<Value>,
    ) -> Result<(String, String, Value)> {
        let (before, key) = self.edit_source()?;
        if expected != key {
            return Err("conflict");
        }
        let original = Self::editor_rows(&before)?;
        let mut rows = rows;
        let unchanged: std::collections::BTreeSet<_> = project(
            original
                .iter()
                .filter(|r| r["kind"] == "Subscription" && r["spec"]["cache"].is_null())
                .cloned()
                .collect(),
        )
        .iter()
        .map(Value::to_string)
        .collect();
        for row in &mut rows {
            if row["kind"] == "Subscription"
                && row["spec"]["cache"].is_null()
                && !unchanged.contains(&row.to_string())
            {
                default_caches(std::slice::from_mut(row))?;
            }
        }
        let after = restore(&original, rows)?;
        let summary = inspect_at(&after, Some(&self.directory()?))?;
        self.check_pins(&summary)?;
        Ok((before, after, summary))
    }
    pub fn check_profile(&self, expected: &str, draft: Value) -> Result<Value> {
        let mut view = self.parse_profile(draft)?;
        if view["error"].is_string() {
            return Ok(view);
        }
        let (_, _, summary) =
            self.candidate(expected, objects(view["yaml"].as_str().ok_or("invalid")?)?)?;
        view["peers"] = summary["peers"].clone();
        Ok(view)
    }
    pub async fn apply_profile(
        &mut self,
        expected: &str,
        yaml: String,
        running: bool,
    ) -> Result<()> {
        if running != self.owned.is_some() {
            return Err("conflict");
        }
        if yaml.len() > MAX_CONFIGURATION_BYTES as usize {
            return Err("invalid");
        }
        let (before, after, _) = self.candidate(expected, objects(&yaml)?)?;
        self.apply_source(before, after, running).await
    }

    pub(super) async fn apply_source(
        &mut self,
        before: String,
        after: String,
        running: bool,
    ) -> Result<()> {
        let dir = self.directory()?;
        let capture = self.owned.as_ref().and_then(|o| o.capture.clone());
        if running {
            self.stop().await?;
        }
        if let Err(e) = replace(&dir, &before, &after).await {
            if running && self.start_with_capture(capture.clone()).await.is_err() {
                return Err("recovery");
            }
            return Err(e);
        }
        let applied = if running {
            let active = capture.clone().filter(|_| {
                objects(&after).is_ok_and(|rows| {
                    rows.iter()
                        .any(|r| r["kind"] == "Listener" && r["spec"]["type"] == "tun")
                })
            });
            self.start_with_capture(active).await
        } else {
            validate(&dir)
        };
        if applied.is_err() {
            if self.owned.is_some() {
                let _ = self.stop().await;
            }
            replace(&dir, &after, &before)
                .await
                .map_err(|_| "recovery")?;
            if running {
                self.start_with_capture(capture.clone())
                    .await
                    .map_err(|_| "recovery")?;
            }
            return Err("restored");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn subscription_alias_survives_validation_and_rename_without_exposing_private_fields() {
        let mut rows = objects(include_str!(
            "../../../../examples/ingress-subscriptions.yaml"
        ))
        .unwrap();
        rows[0]["metadata"]["annotations"] = json!({"internal":"sensitive"});
        let mut draft = project(rows.clone());
        for name in ["示例机场", "工作线路 A"] {
            draft[0]["desktopDisplayName"] = json!(name);
            let yaml = render(draft).unwrap()["yaml"].as_str().unwrap().to_owned();
            let source = restore(&rows, objects(&yaml).unwrap()).unwrap();
            inspect(&source).unwrap();
            let saved = objects(&source).unwrap();
            assert_eq!(saved[0]["spec"], rows[0]["spec"]);
            assert_eq!(saved[0]["metadata"]["name"], "provider");
            assert_eq!(saved[0]["metadata"]["annotations"]["internal"], "sensitive");
            rows = saved;
            draft = project(rows.clone());
            assert_eq!(draft[0]["desktopDisplayName"], name);
            assert!(!json!(draft).to_string().contains("provider.example"));
            assert!(!json!(draft).to_string().contains("sensitive"));
        }
        draft[0]["desktopDisplayName"] = json!("中".repeat(86));
        assert_eq!(restore(&rows, draft), Err("displayName"));
    }

    #[test]
    fn aliases_round_trip_without_changing_references_or_credentials() {
        let source = include_str!("../../../../examples/ingress-egress.yaml").replace(
            "REPLACE_WITH_EGRESS_PUBLIC_KEY",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        );
        let original = objects(&source).unwrap();
        let mut draft = project(original.clone());
        for row in &mut draft {
            row["desktopDisplayName"] = json!(format!("上海 · {}", row["kind"].as_str().unwrap()));
        }
        let saved = restore(&original, draft.clone()).unwrap();
        inspect(&saved).unwrap();
        let rows = objects(&saved).unwrap();
        for (old, new) in original.iter().zip(&rows) {
            assert_eq!(old["metadata"]["name"], new["metadata"]["name"]);
            assert_eq!(old["spec"], new["spec"]);
        }
        let reopened = project(rows.clone());
        assert_eq!(reopened[0]["desktopDisplayName"], "上海 · Egress");
        assert_eq!(objects(&restore(&rows, reopened).unwrap()).unwrap(), rows);
    }

    #[test]
    fn projections_preserve_private_material_and_service() {
        let mut rows = objects(include_str!(
            "../../../../examples/ingress-subscriptions.yaml"
        ))
        .unwrap();
        rows.push(json!({"kind":"IngressService","spec":{"identity":"private.key"}}));
        rows.push(json!({"kind":"TransitProxy","metadata":{"name":"node","annotations":{"token":"sensitive"}},"spec":{"host":"first","options":{"headers":{"Authorization":"sensitive"}}}}));
        let mut draft = project(rows.clone());
        let view = render(draft.clone()).unwrap().to_string();
        for private in ["provider.example", "sensitive", "private.key"] {
            assert!(!view.contains(private));
        }
        let saved = objects(&restore(&rows, draft.clone()).unwrap()).unwrap();
        assert!(rows.iter().all(|r| saved.contains(r)));
        draft.last_mut().unwrap()["spec"]["host"] = json!("other");
        assert_eq!(restore(&rows, draft), Err("privateField"));
        assert_eq!(
            restore(&rows, vec![json!({"kind":"IngressService"})]),
            Err("external")
        );
    }
    #[test]
    fn platform_presets_require_managed_edit_and_geo_paths_stay_private() {
        let tun = include_str!("../../../../examples/ingress-tun.yaml");
        assert_eq!(inspect(tun), Err("external"));
        assert!(inspect_at(tun, Some(Path::new("."))).is_ok());
        let geo = format!(
            "{DEFAULT}\n---\napiVersion: pathchord.io/v1\nkind: GeoIpDatabase\nmetadata: {{name: addresses}}\nspec: {{path: /tmp/external.dat}}\n"
        );
        assert_eq!(inspect_at(&geo, Some(Path::new("."))), Err("external"));
        #[cfg(target_os = "linux")]
        {
            let tproxy = include_str!("../../../../examples/ingress-tproxy.yaml")
                .replace("0.0.0.0", "127.0.0.1");
            assert!(inspect_at(&tproxy, Some(Path::new("."))).is_ok());
            assert_eq!(inspect(&tproxy), Err("external"));
        }
    }
    #[tokio::test]
    async fn checks_revision_syntax_and_graph_before_writing() {
        let root =
            std::env::temp_dir().join(format!("pc-edit-{:032x}", crate::random_id().unwrap()));
        let mut host = Host::open(root.clone()).unwrap();
        let dir = host.directory().unwrap();
        private_dir(&dir).unwrap();
        fs::write(dir.join(MANAGED), DEFAULT).unwrap();
        let view = host.open_profile().unwrap();
        let key = view["revision"].as_str().unwrap();
        assert!(host.parse_profile(json!("kind: [\n")).unwrap()["location"].is_array());
        assert_eq!(
            host.check_profile("old", view["rows"].clone()),
            Err("conflict")
        );
        assert_eq!(
            host.apply_profile(key, DEFAULT.replace("127.0.0.1", "0.0.0.0"), false)
                .await,
            Err("external")
        );
        // V2Fly GeoIP set "test" with 192.0.2.0/24.
        let file = root.join("fixture.dat");
        fs::write(
            &file,
            [
                10, 16, 10, 4, 116, 101, 115, 116, 18, 8, 10, 4, 192, 0, 2, 0, 16, 24,
            ],
        )
        .unwrap();
        assert_eq!(host.import_geo(&file, false, "stale"), Err("conflict"));
        assert_eq!(
            host.store_geo(&fs::read(&file).unwrap(), "stale"),
            Err("conflict")
        );
        for site in [true, false] {
            assert_eq!(validate_geo(vec![], site), Err("geoInvalid"));
            assert_eq!(
                validate_geo(b"<html>error</html>".to_vec(), site),
                Err("geoInvalid")
            );
        }
        let path = host.import_geo(&file, false, key).unwrap();
        let mut draft = view["rows"].clone();
        let rows = draft.as_array_mut().unwrap();
        rows.push(json!({"apiVersion":"pathchord.io/v1","kind":"GeoIpDatabase","metadata":{"name":"ips"},"spec":{"path":path}}));
        rows.push(json!({"apiVersion":"pathchord.io/v1","kind":"ProxyRule","metadata":{"name":"match"},"spec":{"order":10,"match":{"targetGeoIps":["test"]},"select":"any"}}));
        assert!(host.check_profile(key, draft).is_ok());
        assert_eq!(read(&dir.join(MANAGED)).unwrap(), DEFAULT);
        host.attached = Some(dir);
        assert_eq!(host.open_profile(), Err("independent"));
        fs::remove_dir_all(root).unwrap();
    }
}
