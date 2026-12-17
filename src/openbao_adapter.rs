use reqwest::{Certificate, Client as HttpClient, Method, Response, Url, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Host;
use uuid::Uuid;

pub const PROTOCOL: &str = "credinject.backend/1";
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_SECRET_FILE: usize = 64 * 1024;
const MAX_ITEMS: usize = 1000;
const MAX_DIRECTORIES: usize = 10_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

const UUID_V5_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6a, 0xf2, 0x2b, 0x81, 0x8f, 0x6e, 0x5a, 0xa2, 0x9c, 0x0f, 0x51, 0x41, 0x29, 0x73, 0x41, 0x08,
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterError {
    code: &'static str,
}

impl AdapterError {
    fn new(code: &'static str) -> Self {
        Self { code }
    }

    pub fn code(self) -> &'static str {
        self.code
    }

    pub fn message(self) -> &'static str {
        match self.code {
            "LOCKED" => "OpenBao is sealed or locked",
            "ACCESS_DENIED" => "OpenBao denied the operation",
            "NOT_FOUND" => "Credential not found",
            "CONFLICT" => "Credential revision conflict",
            "TIMEOUT" => "OpenBao request timed out",
            "INVALID_DATA" => "Invalid OpenBao adapter configuration or data",
            _ => "OpenBao is unavailable",
        }
    }

    pub fn invalid_config() -> Self {
        Self::new("INVALID_DATA")
    }

    pub fn invalid_data() -> Self {
        Self::new("INVALID_DATA")
    }

    pub fn unavailable() -> Self {
        Self::new("UNAVAILABLE")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    address: String,
    mount: String,
    prefix: String,
    #[serde(default)]
    backend_id: Option<String>,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default)]
    token_file: Option<PathBuf>,
    #[serde(default)]
    role_id: Option<String>,
    #[serde(default)]
    secret_id_file: Option<PathBuf>,
}

#[derive(Clone)]
enum AuthMethod {
    TokenFile(PathBuf),
    AppRole {
        role_id: String,
        secret_id_file: PathBuf,
    },
}

struct Config {
    address: Url,
    mount: String,
    prefix: Vec<String>,
    backend_id: String,
    auth: AuthMethod,
}

#[derive(Clone)]
struct Item {
    id: Uuid,
    path: Vec<String>,
    name: String,
    description: String,
    revision: u64,
    custom_metadata: BTreeMap<String, String>,
}

pub struct Adapter {
    config: Config,
    http: HttpClient,
    token: Option<String>,
}

impl Adapter {
    pub fn load(path: PathBuf) -> Result<Self, AdapterError> {
        let bytes = read_private_file(&path, MAX_CONFIG)?;
        let raw: RawConfig =
            serde_json::from_slice(&bytes).map_err(|_| AdapterError::invalid_config())?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));

        let address = validate_address(&raw.address)?;
        validate_segment(&raw.mount)?;
        let prefix = normalize_prefix(&raw.prefix)?;
        let backend_id = raw.backend_id.unwrap_or_else(|| "openbao".to_owned());
        if backend_id.is_empty()
            || backend_id.len() > 128
            || !backend_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(AdapterError::invalid_config());
        }

        let token_file = raw.token_file.map(|value| resolve_path(base, value));
        let secret_id_file = raw.secret_id_file.map(|value| resolve_path(base, value));
        let auth = match (token_file, raw.role_id, secret_id_file) {
            (Some(path), None, None) => AuthMethod::TokenFile(path),
            (None, Some(role_id), Some(secret_id_file))
                if !role_id.trim().is_empty() && role_id.len() <= MAX_SECRET_FILE =>
            {
                AuthMethod::AppRole {
                    role_id,
                    secret_id_file,
                }
            }
            _ => return Err(AdapterError::invalid_config()),
        };

        let mut builder = HttpClient::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none());
        if let Some(ca_file) = raw.ca_file.map(|value| resolve_path(base, value)) {
            let metadata =
                fs::symlink_metadata(&ca_file).map_err(|_| AdapterError::invalid_config())?;
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > MAX_CONFIG as u64
            {
                return Err(AdapterError::invalid_config());
            }
            let pem = fs::read(ca_file).map_err(|_| AdapterError::invalid_config())?;
            if pem.len() > MAX_CONFIG {
                return Err(AdapterError::invalid_config());
            }
            let certificates =
                Certificate::from_pem_bundle(&pem).map_err(|_| AdapterError::invalid_config())?;
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let http = builder.build().map_err(|_| AdapterError::unavailable())?;
        let token = match &auth {
            AuthMethod::TokenFile(path) => Some(read_secret(path)?),
            AuthMethod::AppRole { .. } => None,
        };

        Ok(Self {
            config: Config {
                address,
                mount: raw.mount,
                prefix,
                backend_id,
                auth,
            },
            http,
            token,
        })
    }

    pub fn backend_id(&self) -> &str {
        &self.config.backend_id
    }

    pub async fn initialize(&mut self) -> Result<(), AdapterError> {
        self.ensure_token().await
    }

    pub async fn handle(&mut self, method: &str, params: Value) -> Result<Value, AdapterError> {
        match method {
            "backend.list" => self.list(&params).await,
            "backend.describe" => self.describe(&params).await,
            "backend.resolve" => self.resolve(&params).await,
            "backend.upsert" => self.upsert(&params).await,
            "backend.remove" => self.remove(&params).await,
            _ => Err(AdapterError::new("UNSUPPORTED")),
        }
    }

    async fn list(&mut self, params: &Value) -> Result<Value, AdapterError> {
        if params
            .get("limit")
            .and_then(Value::as_u64)
            .is_some_and(|limit| limit > MAX_ITEMS as u64)
        {
            return Err(AdapterError::invalid_data());
        }
        if params.get("cursor").is_some_and(|value| !value.is_null()) {
            return Err(AdapterError::invalid_data());
        }
        let items = self.enumerate().await?;
        if items.len() > MAX_ITEMS {
            return Err(AdapterError::invalid_data());
        }
        let values: Vec<Value> = items
            .into_iter()
            .map(|item| {
                json!({
                    "id":item.id,
                    "name":item.name,
                    "description":item.description,
                    "requires_approval":item.custom_metadata.contains_key("credinject_approval")
                })
            })
            .collect();
        Ok(json!({"items":values,"next_cursor":null}))
    }

    async fn describe(&mut self, params: &Value) -> Result<Value, AdapterError> {
        let id = parameter_uuid(params, "id")?;
        let item = self.find_item(id).await?;
        let record = self.read_record(&item).await?;
        let mut field_names: Vec<String> = record.fields.keys().cloned().collect();
        if !record.secret.is_empty() {
            field_names.push("secret".to_owned());
        }
        field_names.sort();
        field_names.dedup();
        let mut result = json!({
            "id":id,
            "name":record.name,
            "description":record.description,
            "field_names":field_names,
            "revision":record.revision.to_string(),
            "requires_approval":record.approval.is_some()
        });
        if let Some(policy) = record.http_policy {
            result["http_policy"] = policy;
        }
        Ok(result)
    }

    async fn resolve(&mut self, params: &Value) -> Result<Value, AdapterError> {
        let id = parameter_uuid(params, "id")?;
        let item = self.find_item(id).await?;
        let record = self.read_record(&item).await?;
        let mut result = json!({
            "id":id,
            "name":record.name,
            "description":record.description,
            "secret":record.secret,
            "fields":record.fields,
            "revision":record.revision.to_string()
        });
        if let Some(policy) = record.approval {
            result["approval"] = policy;
        }
        if let Some(policy) = record.http_policy {
            result["http_policy"] = policy;
        }
        Ok(result)
    }

    async fn upsert(&mut self, params: &Value) -> Result<Value, AdapterError> {
        let mode = params
            .get("mode")
            .and_then(Value::as_str)
            .ok_or_else(AdapterError::invalid_data)?;
        let id = parameter_uuid(params, "id")?;
        let record = params
            .get("record")
            .ok_or_else(AdapterError::invalid_data)?;
        if parameter_uuid(record, "id")? != id {
            return Err(AdapterError::invalid_data());
        }
        let name = required_string(record, "name")?.to_owned();
        let description = required_string(record, "description")?.to_owned();
        let mut data = BTreeMap::new();
        let secret = match record.get("secret") {
            None => "",
            Some(value) => value.as_str().ok_or_else(AdapterError::invalid_data)?,
        };
        let fields = match record.get("fields") {
            None => serde_json::Map::new(),
            Some(value) => value
                .as_object()
                .cloned()
                .ok_or_else(AdapterError::invalid_data)?,
        };
        if fields.contains_key("secret") {
            return Err(AdapterError::invalid_data());
        }
        if !secret.is_empty() {
            data.insert("secret".to_owned(), secret.to_owned());
        }
        for (key, value) in fields {
            if key.is_empty() {
                return Err(AdapterError::invalid_data());
            }
            let value = value.as_str().ok_or_else(AdapterError::invalid_data)?;
            if !value.is_empty() {
                data.insert(key.clone(), value.to_owned());
            }
        }
        let policy = record.get("http_policy").filter(|value| !value.is_null());
        let policy_string = match policy {
            Some(value) if policy_enabled(value)? => {
                Some(serde_json::to_string(value).map_err(|_| AdapterError::invalid_data())?)
            }
            _ => None,
        };

        let expected_revision = match mode {
            "create" if params.get("expected_revision").is_some_and(Value::is_null) => None,
            "update" => Some(parse_revision(params.get("expected_revision"))?),
            "create" => return Err(AdapterError::invalid_data()),
            _ => return Err(AdapterError::invalid_data()),
        };

        let (path, cas) = if let Some(expected) = expected_revision {
            let item = self.find_item(id).await?;
            if item.revision != expected {
                return Err(AdapterError::new("CONFLICT"));
            }
            (item.path, expected)
        } else {
            if self.find_item_optional(id).await?.is_some() {
                return Err(AdapterError::new("CONFLICT"));
            }
            let mut path = self.config.prefix.clone();
            path.push(id.to_string());
            (path, 0)
        };

        // Only the keys this adapter owns are sent, as a JSON merge patch
        // (null removes a key). `credinject_approval` and any other
        // owner-set key are never read, rewritten or dropped here, so an
        // owner edit made at any moment of this upsert cannot be lost.
        // KV v2 stores custom_metadata on the metadata endpoint. Keep the CAS
        // data write first; a later metadata failure leaves this new version
        // committed and is reported as a fixed UNAVAILABLE error.
        let mut metadata_patch: BTreeMap<String, Option<String>> = BTreeMap::new();
        metadata_patch.insert("credinject_id".to_owned(), Some(id.to_string()));
        metadata_patch.insert("name".to_owned(), Some(name));
        metadata_patch.insert("description".to_owned(), Some(description));
        metadata_patch.insert("http_policy".to_owned(), policy_string);
        let new_revision = self.write_data(&path, cas, &data).await?;
        self.patch_metadata(&path, &metadata_patch).await?;
        let mut field_names: Vec<String> = data.keys().cloned().collect();
        field_names.sort();
        Ok(json!({
            "id":id,
            "revision":new_revision.to_string(),
            "field_names":field_names
        }))
    }

    async fn remove(&mut self, params: &Value) -> Result<Value, AdapterError> {
        let id = parameter_uuid(params, "id")?;
        let expected_revision = parse_revision(params.get("expected_revision"))?;
        let item = self.find_item(id).await?;
        if item.revision != expected_revision {
            return Err(AdapterError::new("CONFLICT"));
        }

        // KV v2 has no compare-and-delete operation. An empty CAS write
        // atomically fences any newer UI edit; the exact empty version is
        // then soft-deleted. A later UI version is never deleted.
        let tombstone = self
            .write_data(&item.path, expected_revision, &BTreeMap::new())
            .await?;
        let mut segments = vec!["delete".to_owned()];
        segments.extend(item.path.iter().cloned());
        let _ = self
            .api(
                Method::POST,
                &segments,
                false,
                Some(json!({"versions":[tombstone]})),
                false,
            )
            .await?;

        if let Some(current) = self.read_metadata(&item.path).await?
            && current.revision != tombstone
        {
            return Err(AdapterError::new("CONFLICT"));
        }
        Ok(json!({"id":id,"removed":true}))
    }

    async fn find_item(&mut self, id: Uuid) -> Result<Item, AdapterError> {
        self.find_item_optional(id)
            .await?
            .ok_or_else(|| AdapterError::new("NOT_FOUND"))
    }

    async fn find_item_optional(&mut self, id: Uuid) -> Result<Option<Item>, AdapterError> {
        let mut found = None;
        for item in self.enumerate().await? {
            if item.id == id {
                if found.is_some() {
                    return Err(AdapterError::invalid_data());
                }
                found = Some(item);
            }
        }
        Ok(found)
    }

    async fn enumerate(&mut self) -> Result<Vec<Item>, AdapterError> {
        let mut queue = VecDeque::from([self.config.prefix.clone()]);
        let mut visited = BTreeSet::new();
        let mut items = Vec::new();
        while let Some(directory) = queue.pop_front() {
            if !visited.insert(directory.clone()) {
                continue;
            }
            if visited.len() > MAX_DIRECTORIES {
                return Err(AdapterError::invalid_data());
            }
            let mut segments = vec!["metadata".to_owned()];
            segments.extend(directory.iter().cloned());
            let reply = match self.api(Method::GET, &segments, true, None, false).await {
                Ok(reply) => reply,
                Err(error) if error.code == "NOT_FOUND" => continue,
                Err(error) => return Err(error),
            };
            let keys = reply
                .get("data")
                .and_then(|value| value.get("keys"))
                .and_then(Value::as_array)
                .ok_or_else(AdapterError::invalid_data)?;
            for key in keys {
                let key = key.as_str().ok_or_else(AdapterError::invalid_data)?;
                if key.is_empty() || key == "." || key == ".." {
                    return Err(AdapterError::invalid_data());
                }
                if let Some(folder) = key.strip_suffix('/') {
                    validate_segment(folder)?;
                    let mut child = directory.clone();
                    child.push(folder.to_owned());
                    queue.push_back(child);
                } else {
                    validate_segment(key)?;
                    let mut path = directory.clone();
                    path.push(key.to_owned());
                    if let Some(item) = self.read_metadata(&path).await? {
                        items.push(item);
                        if items.len() > MAX_ITEMS {
                            return Err(AdapterError::invalid_data());
                        }
                    }
                }
            }
        }
        items.sort_by(|left, right| left.path.cmp(&right.path));
        let mut seen_ids = BTreeSet::new();
        items.retain(|item| {
            if seen_ids.insert(item.id) {
                true
            } else {
                eprintln!("OpenBao adapter skipped duplicate credential identity");
                false
            }
        });
        Ok(items)
    }

    async fn read_metadata(&mut self, path: &[String]) -> Result<Option<Item>, AdapterError> {
        let mut segments = vec!["metadata".to_owned()];
        segments.extend(path.iter().cloned());
        let reply = match self.api(Method::GET, &segments, false, None, false).await {
            Ok(reply) => reply,
            Err(error) if error.code == "NOT_FOUND" => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = reply.get("data").ok_or_else(AdapterError::invalid_data)?;
        let revision = metadata
            .get("current_version")
            .and_then(Value::as_u64)
            .ok_or_else(AdapterError::invalid_data)?;
        if revision == 0 {
            return Ok(None);
        }
        let version_key = revision.to_string();
        let version = metadata
            .get("versions")
            .and_then(|versions| versions.get(&version_key));
        let deleted = version.is_some_and(|version| {
            version
                .get("destroyed")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || version
                    .get("deletion_time")
                    .and_then(Value::as_str)
                    .is_some_and(|time| !time.is_empty())
        });
        if deleted {
            return Ok(None);
        }

        let custom_metadata = custom_metadata(metadata.get("custom_metadata"))?;
        let fallback_name = path
            .last()
            .cloned()
            .ok_or_else(AdapterError::invalid_data)?;
        let id = metadata_id(&custom_metadata, &fallback_name, &self.config.mount, path)?;
        let name = custom_metadata
            .get("name")
            .filter(|value| !value.is_empty())
            .cloned()
            .unwrap_or(fallback_name);
        let description = custom_metadata
            .get("description")
            .cloned()
            .unwrap_or_default();
        Ok(Some(Item {
            id,
            path: path.to_vec(),
            name,
            description,
            revision,
            custom_metadata,
        }))
    }

    async fn read_record(&mut self, item: &Item) -> Result<ResolvedRecord, AdapterError> {
        let mut segments = vec!["data".to_owned()];
        segments.extend(item.path.iter().cloned());
        let reply = self.api(Method::GET, &segments, false, None, false).await?;
        let outer = reply.get("data").ok_or_else(AdapterError::invalid_data)?;
        let raw_data = outer
            .get("data")
            .and_then(Value::as_object)
            .ok_or_else(AdapterError::invalid_data)?;
        let metadata = outer
            .get("metadata")
            .ok_or_else(AdapterError::invalid_data)?;
        let revision = metadata
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(AdapterError::invalid_data)?;
        if metadata
            .get("deletion_time")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
            || metadata
                .get("destroyed")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return Err(AdapterError::new("NOT_FOUND"));
        }
        let custom = custom_metadata(metadata.get("custom_metadata"))?;
        if let Some(value) = custom.get("credinject_id")
            && canonical_uuid(value).is_some_and(|id| id != item.id)
        {
            return Err(AdapterError::new("NOT_FOUND"));
        }

        let fallback_name = item
            .path
            .last()
            .cloned()
            .ok_or_else(AdapterError::invalid_data)?;
        let name = custom
            .get("name")
            .filter(|value| !value.is_empty())
            .cloned()
            .unwrap_or(fallback_name);
        let description = custom.get("description").cloned().unwrap_or_default();
        let mut secret = String::new();
        let mut fields = BTreeMap::new();
        for (key, value) in raw_data {
            let value = value
                .as_str()
                .ok_or_else(AdapterError::invalid_data)?
                .to_owned();
            if key == "secret" {
                secret = value;
            } else {
                fields.insert(key.clone(), value);
            }
        }
        let http_policy = match custom.get("http_policy") {
            Some(value) => {
                Some(serde_json::from_str(value).map_err(|_| AdapterError::invalid_data())?)
            }
            None => None,
        };
        let approval = custom
            .get("credinject_approval")
            .map(|value| openbao_approval(value));
        Ok(ResolvedRecord {
            name,
            description,
            secret,
            fields,
            http_policy,
            approval,
            revision,
        })
    }

    async fn write_data(
        &mut self,
        path: &[String],
        cas: u64,
        data: &BTreeMap<String, String>,
    ) -> Result<u64, AdapterError> {
        let mut segments = vec!["data".to_owned()];
        segments.extend(path.iter().cloned());
        let reply = self
            .api(
                Method::POST,
                &segments,
                false,
                Some(json!({"options":{"cas":cas},"data":data})),
                true,
            )
            .await?;
        reply
            .get("data")
            .and_then(|value| value.get("version"))
            .and_then(Value::as_u64)
            .ok_or_else(AdapterError::invalid_data)
    }

    async fn patch_metadata(
        &mut self,
        path: &[String],
        patch: &BTreeMap<String, Option<String>>,
    ) -> Result<(), AdapterError> {
        let mut segments = vec!["metadata".to_owned()];
        segments.extend(path.iter().cloned());
        self.api(
            Method::PATCH,
            &segments,
            false,
            Some(json!({"custom_metadata":patch})),
            false,
        )
        .await
        .map_err(|_| AdapterError::unavailable())?;
        Ok(())
    }

    async fn api(
        &mut self,
        method: Method,
        endpoint: &[String],
        list: bool,
        body: Option<Value>,
        cas_write: bool,
    ) -> Result<Value, AdapterError> {
        self.ensure_token().await?;
        match self
            .send_once(&method, endpoint, list, body.as_ref(), true, cas_write)
            .await
        {
            Err(error) if error.code == "ACCESS_DENIED" => {
                self.refresh_token().await?;
                self.send_once(&method, endpoint, list, body.as_ref(), true, cas_write)
                    .await
            }
            result => result,
        }
    }

    async fn ensure_token(&mut self) -> Result<(), AdapterError> {
        if self.token.is_some() {
            return Ok(());
        }
        self.login_approle().await
    }

    async fn refresh_token(&mut self) -> Result<(), AdapterError> {
        match self.config.auth.clone() {
            AuthMethod::AppRole { .. } => self.login_approle().await,
            AuthMethod::TokenFile(path) => {
                let current = self
                    .token
                    .as_deref()
                    .ok_or_else(AdapterError::unavailable)?;
                let fresh = read_secret(&path)?;
                if fresh != current {
                    self.token = Some(fresh);
                    return Ok(());
                }
                let endpoint = vec![
                    "auth".to_owned(),
                    "token".to_owned(),
                    "renew-self".to_owned(),
                ];
                let reply = self
                    .send_once(
                        &Method::POST,
                        &endpoint,
                        false,
                        Some(&json!({})),
                        true,
                        false,
                    )
                    .await?;
                let token = reply
                    .get("auth")
                    .and_then(|auth| auth.get("client_token"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(AdapterError::invalid_data)?;
                self.token = Some(token.to_owned());
                Ok(())
            }
        }
    }

    async fn login_approle(&mut self) -> Result<(), AdapterError> {
        let (role_id, secret_id_file) = match &self.config.auth {
            AuthMethod::AppRole {
                role_id,
                secret_id_file,
            } => (role_id.clone(), secret_id_file.clone()),
            AuthMethod::TokenFile(_) => return Err(AdapterError::unavailable()),
        };
        let secret_id = read_secret(&secret_id_file)?;
        let endpoint = vec!["auth".to_owned(), "approle".to_owned(), "login".to_owned()];
        let body = json!({"role_id":role_id,"secret_id":secret_id});
        let reply = self
            .send_once(&Method::POST, &endpoint, false, Some(&body), false, false)
            .await?;
        let token = reply
            .get("auth")
            .and_then(|auth| auth.get("client_token"))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(AdapterError::invalid_data)?;
        self.token = Some(token.to_owned());
        Ok(())
    }

    async fn send_once(
        &self,
        method: &Method,
        endpoint: &[String],
        list: bool,
        body: Option<&Value>,
        authenticated: bool,
        cas_write: bool,
    ) -> Result<Value, AdapterError> {
        let url = self.make_url(endpoint, list)?;
        let mut request = self.http.request(method.clone(), url);
        if authenticated {
            let token = self
                .token
                .as_deref()
                .ok_or_else(AdapterError::unavailable)?;
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = if method == Method::PATCH {
                request
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/merge-patch+json",
                    )
                    .body(serde_json::to_vec(body).map_err(|_| AdapterError::invalid_data())?)
            } else {
                request.json(body)
            };
        }
        let mut response = request.send().await.map_err(map_reqwest_error)?;
        let status = response.status();
        let bytes = read_bounded(&mut response).await?;
        if !status.is_success() {
            return Err(map_http_error(status.as_u16(), &bytes, cas_write));
        }
        if bytes.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&bytes).map_err(|_| AdapterError::invalid_data())
    }

    fn make_url(&self, endpoint: &[String], list: bool) -> Result<Url, AdapterError> {
        let mut url = self.config.address.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| AdapterError::invalid_config())?;
            path.clear();
            path.push("v1");
            if endpoint.first().is_none_or(|segment| segment != "auth") {
                path.push(&self.config.mount);
            }
            for segment in endpoint {
                path.push(segment);
            }
        }
        if list {
            url.set_query(Some("list=true"));
        }
        Ok(url)
    }
}

struct ResolvedRecord {
    name: String,
    description: String,
    secret: String,
    fields: BTreeMap<String, String>,
    http_policy: Option<Value>,
    approval: Option<Value>,
    revision: u64,
}

fn openbao_approval(value: &str) -> Value {
    fn policy(mode: &str, minutes: Option<u32>, prompt: Option<&str>) -> Value {
        let mut value = match minutes {
            Some(minutes) => json!({"mode":mode,"minutes":minutes}),
            None => json!({"mode":mode}),
        };
        if prompt == Some("uac") {
            value["prompt"] = json!("uac");
        }
        value
    }
    fn parse_prompt(value: Option<&str>) -> Option<&'static str> {
        match value {
            None | Some("dialog") => None,
            Some("uac") => Some("uac"),
            Some(_) => Some("uac"),
        }
    }
    fn invalid_policy() -> Value {
        policy("every_use", None, Some("uac"))
    }

    let parts: Vec<_> = value.split(':').collect();
    match parts.as_slice() {
        ["every_use"] => policy("every_use", None, None),
        ["every_use", prompt] => policy("every_use", None, parse_prompt(Some(prompt))),
        ["window", minutes] => minutes
            .parse::<u32>()
            .ok()
            .filter(|minutes| (1..=1440).contains(minutes))
            .map(|minutes| policy("window", Some(minutes), None))
            .unwrap_or_else(invalid_policy),
        ["window", minutes, prompt] => minutes
            .parse::<u32>()
            .ok()
            .filter(|minutes| (1..=1440).contains(minutes))
            .map(|minutes| policy("window", Some(minutes), parse_prompt(Some(prompt))))
            .unwrap_or_else(invalid_policy),
        _ => invalid_policy(),
    }
}

fn parameter_uuid(params: &Value, name: &str) -> Result<Uuid, AdapterError> {
    params
        .get(name)
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(AdapterError::invalid_data)
}

fn required_string<'a>(value: &'a Value, name: &str) -> Result<&'a str, AdapterError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(AdapterError::invalid_data)
}

fn parse_revision(value: Option<&Value>) -> Result<u64, AdapterError> {
    let value = value
        .and_then(Value::as_str)
        .ok_or_else(AdapterError::invalid_data)?;
    let revision = value
        .parse::<u64>()
        .map_err(|_| AdapterError::invalid_data())?;
    if revision == 0 {
        return Err(AdapterError::invalid_data());
    }
    Ok(revision)
}

fn policy_enabled(value: &Value) -> Result<bool, AdapterError> {
    let object = value.as_object().ok_or_else(AdapterError::invalid_data)?;
    let https_only = object
        .get("https_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let origins = object
        .get("allowed_origins")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    Ok(https_only || origins != 0)
}

fn custom_metadata(value: Option<&Value>) -> Result<BTreeMap<String, String>, AdapterError> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let object = value.as_object().ok_or_else(AdapterError::invalid_data)?;
    let mut result = BTreeMap::new();
    for (key, value) in object {
        let value = value.as_str().ok_or_else(AdapterError::invalid_data)?;
        result.insert(key.clone(), value.to_owned());
    }
    Ok(result)
}

fn metadata_id(
    metadata: &BTreeMap<String, String>,
    last_segment: &str,
    mount: &str,
    path: &[String],
) -> Result<Uuid, AdapterError> {
    if let Some(value) = metadata.get("credinject_id")
        && let Some(id) = canonical_uuid(value)
    {
        return Ok(id);
    }
    if let Some(id) = canonical_uuid(last_segment) {
        return Ok(id);
    }
    Ok(uuid_v5_for_path(mount, path))
}

fn canonical_uuid(value: &str) -> Option<Uuid> {
    let id = Uuid::parse_str(value).ok()?;
    let canonical = id.hyphenated().to_string();
    (canonical.as_str() == value).then_some(id)
}

fn normalize_prefix(value: &str) -> Result<Vec<String>, AdapterError> {
    let value = value.trim_matches('/');
    if value.is_empty() {
        return Err(AdapterError::invalid_config());
    }
    let segments: Vec<String> = value.split('/').map(str::to_owned).collect();
    for segment in &segments {
        validate_segment(segment).map_err(|_| AdapterError::invalid_config())?;
    }
    Ok(segments)
}

fn validate_segment(value: &str) -> Result<(), AdapterError> {
    if value.is_empty() || value == "." || value == ".." || value.contains('/') {
        return Err(AdapterError::invalid_data());
    }
    Ok(())
}

fn validate_address(value: &str) -> Result<Url, AdapterError> {
    let address = Url::parse(value).map_err(|_| AdapterError::invalid_config())?;
    if !address.username().is_empty()
        || address.password().is_some()
        || address.query().is_some()
        || address.fragment().is_some()
        || !matches!(address.path(), "/" | "")
    {
        return Err(AdapterError::invalid_config());
    }
    match address.scheme() {
        "https" => {}
        "http" if is_loopback(address.host()) => {}
        _ => return Err(AdapterError::invalid_config()),
    }
    if address.host().is_none() {
        return Err(AdapterError::invalid_config());
    }
    Ok(address)
}

fn is_loopback(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

fn resolve_path(base: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn read_secret(path: &Path) -> Result<String, AdapterError> {
    let bytes = read_private_file(path, MAX_SECRET_FILE)?;
    let value = String::from_utf8(bytes).map_err(|_| AdapterError::invalid_config())?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err(AdapterError::invalid_config());
    }
    Ok(value)
}

fn read_private_file(path: &Path, limit: usize) -> Result<Vec<u8>, AdapterError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AdapterError::invalid_config())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(AdapterError::invalid_config());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(AdapterError::invalid_config());
        }
    }
    // Windows validates only that each file exists and is regular. ACL-based
    // checks are intentionally not implemented by this cross-platform adapter.
    let bytes = fs::read(path).map_err(|_| AdapterError::invalid_config())?;
    if bytes.len() > limit {
        return Err(AdapterError::invalid_config());
    }
    Ok(bytes)
}

async fn read_bounded(response: &mut Response) -> Result<Vec<u8>, AdapterError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE as u64)
    {
        return Err(AdapterError::invalid_data());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE {
            return Err(AdapterError::invalid_data());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn map_reqwest_error(error: reqwest::Error) -> AdapterError {
    if error.is_timeout() {
        AdapterError::new("TIMEOUT")
    } else {
        AdapterError::unavailable()
    }
}

fn map_http_error(status: u16, body: &[u8], cas_write: bool) -> AdapterError {
    match status {
        401 | 403 => AdapterError::new("ACCESS_DENIED"),
        404 => AdapterError::new("NOT_FOUND"),
        408 | 504 => AdapterError::new("TIMEOUT"),
        503 => AdapterError::new("LOCKED"),
        409 => AdapterError::new("CONFLICT"),
        400 if cas_write && is_cas_mismatch(body) => AdapterError::new("CONFLICT"),
        500..=599 => AdapterError::unavailable(),
        _ => AdapterError::invalid_data(),
    }
}

fn is_cas_mismatch(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(errors) = value.get("errors").and_then(Value::as_array) else {
        return false;
    };
    errors.iter().any(|error| {
        error.as_str().is_some_and(|message| {
            let message = message.to_ascii_lowercase();
            message.contains("check-and-set parameter did not match")
                || (message.contains("cas")
                    && (message.contains("mismatch") || message.contains("did not match")))
        })
    })
}

fn uuid_v5_for_path(mount: &str, path: &[String]) -> Uuid {
    let name = format!("{mount}/{}", path.join("/"));
    uuid_v5(UUID_V5_NAMESPACE, name.as_bytes())
}

fn uuid_v5(namespace: Uuid, name: &[u8]) -> Uuid {
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(namespace.as_bytes());
    input.extend_from_slice(name);
    let digest = sha1(&input);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

// SHA-1 is used only for the RFC 4122 UUIDv5 stable-name construction. It is
// not used for authentication, integrity, or any security decision.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut message = input.to_vec();
    let bit_length = (message.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());

    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in message.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (index, word) in words.iter().enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut digest = [0u8; 20];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

