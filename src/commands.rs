use crate::{Result, USER_AGENT, credentials, random_text};
use reqwest::{
    Method, StatusCode, Url,
    blocking::{Body, Client},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    panic::{self, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

pub const HELP: &str = "\nCommands (login required, except to receive a GRANT_URL):\n  request create [--expiry SECONDS] [--max-files N] [--max-bytes N] [--max-total-bytes N]\n  request get ID\n  send FILE...\n  package list | get ID | grant ID [TTL_SECONDS] | revoke ID\n  receive ID_OR_GRANT_URL [--output DIRECTORY]\n  audit PACKAGE_ID\n  webhook add HTTPS_URL --secret-file NEW_PRIVATE_FILE\n  webhook list | remove ID\n\nGrant TTL: 3600 seconds (1 hour) default and maximum, bounded by package retention.\nPackage get includes full caller-declared SHA-256 values; null means not provided.\nTransfers stream directly to/from storage; progress goes to stderr.\nReceive refuses unsafe filenames and existing files. See https://www.filerelay.ai/docs/cli for retries.\n";
const UNKNOWN_CHANGE: &str = "The change may already have been made. Check the dashboard, filerelay package list or filerelay webhook list before you run the command again.";
const DEFAULT_GRANT_TTL: u64 = 3600;
const PACKAGE_FIELDS: &[&str] = &[
    "id",
    "object",
    "state",
    "direction",
    "expires_at",
    "created_at",
];
const FILE_FIELDS: &[&str] = &[
    "id",
    "name",
    "byte_size",
    "state",
    "declared_checksum_sha256",
];
const WEBHOOK_FIELDS: &[&str] = &["id", "object", "event_filter", "disabled_at", "created_at"];
// Uploads of one send in flight at once, counting files and multipart parts
// alike. On a 3 MB/s uplink, 8 streams measured no faster than 4.
const UPLOAD_STREAMS: usize = 4;

struct Api<'a> {
    client: &'a Client,
    storage: Client,
    origin: &'a str,
    // Absent when receiving a grant link, which never uses the API key.
    token: Option<String>,
}
/// Why an API call failed.
enum CallError {
    /// The server refused the only attempt, so nothing changed.
    Rejected(String),
    /// Anything else. A mutation may have happened.
    Other(String),
}
impl From<String> for CallError {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}
impl From<CallError> for String {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Rejected(error) | CallError::Other(error) => error,
        }
    }
}
type CallResult = std::result::Result<Value, CallError>;
impl Api<'_> {
    fn call(&self, method: Method, path: &str, body: Value) -> CallResult {
        self.call_while(method, path, body, || Ok(()))
    }
    /// `call`, for a request made while other work runs: an error from `check`
    /// ends it in place of the retry prompt, or of the answer to it.
    fn call_while(
        &self,
        method: Method,
        path: &str,
        body: Value,
        mut check: impl FnMut() -> Result<()>,
    ) -> CallResult {
        let token = self
            .token
            .as_deref()
            .ok_or_else(|| "Not logged in for this server. Run filerelay login.".to_owned())?;
        let key = if method == Method::GET {
            None
        } else {
            Some(random_text()?)
        };
        let started = Instant::now();
        let mut uncertain = false;
        loop {
            let mut request = self
                .client
                .request(method.clone(), format!("{}{path}", self.origin))
                .bearer_auth(token)
                .header("Accept", "application/json")
                .header("X-FileRelay-Entry-Surface", "cli");
            if let Some(key) = &key {
                request = request.header("Idempotency-Key", key).json(&body);
            }
            let response = request.send();
            let failure = match response {
                Ok(response) if response.status().is_success() => match response.json() {
                    Ok(value) => return Ok(value),
                    Err(_) => "Invalid API response".to_owned(),
                },
                // On a retry, 409 can mean the first attempt is still running,
                // and rate limiting runs before replay: neither settles it.
                Ok(response)
                    if response.status().is_server_error()
                        || (uncertain
                            && matches!(
                                response.status(),
                                StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS
                            )) =>
                {
                    format!("API request failed (HTTP {})", response.status().as_u16())
                }
                Ok(response) if uncertain => {
                    return Err(CallError::Other(format!(
                        "API request rejected (HTTP {}) after an unknown outcome. {UNKNOWN_CHANGE}",
                        response.status().as_u16()
                    )));
                }
                Ok(response) => {
                    return Err(CallError::Rejected(format!(
                        "API request rejected (HTTP {}).",
                        response.status().as_u16()
                    )));
                }
                Err(_) => "API transport failed".to_owned(),
            };
            check()?;
            if key.is_some() {
                uncertain = true;
                eprintln!(
                    "{failure}; outcome may be unknown. Type retry to send the same request again without creating a duplicate, or press Enter to stop."
                );
            } else {
                eprintln!("{failure}. Type retry to try again, or press Enter to stop.");
            }
            let mut answer = String::new();
            io::stdin()
                .read_line(&mut answer)
                .map_err(|_| "Could not read retry choice".to_owned())?;
            check()?;
            // REST only promises replay within 24h. Never turn an expired key
            // into another mutation or generate a new key for an unknown result.
            if answer.trim() != "retry" || started.elapsed() >= Duration::from_secs(86400) {
                return Err(CallError::Other(if key.is_some() {
                    format!("Stopped. {UNKNOWN_CHANGE}")
                } else {
                    "Stopped.".to_owned()
                }));
            }
        }
    }
    fn output(&self, value: Value) -> Result<()> {
        let text = serde_json::to_string_pretty(&value).map_err(|_| "Invalid output")?;
        self.check_public(&text)?;
        println!("{text}");
        Ok(())
    }
    fn check_public(&self, text: &str) -> Result<()> {
        if self
            .token
            .as_deref()
            .is_some_and(|token| text.contains(token))
            || text.contains("whsec_")
        {
            return Err("Response unexpectedly included a secret".into());
        }
        Ok(())
    }
    fn link(&self, value: &Value, prefix: &str) -> Result<Url> {
        self.check_public(text(value, "url")?)?;
        let url = transfer_url(text(value, "url")?)?;
        if url.origin().ascii_serialization() != self.origin
            || !url.path().starts_with(prefix)
            || url.query().is_some()
        {
            return Err("Invalid FileRelay link response".into());
        }
        Ok(url)
    }
}

pub fn run(
    client: &Client,
    origin: &str,
    store: &credentials::Store,
    action: &str,
    args: &[String],
) -> Result<()> {
    let strings: Vec<&str> = args.iter().map(String::as_str).collect();
    let token = match (action, strings.as_slice()) {
        ("receive", [input, ..]) if !input.starts_with("PKG-") => None,
        _ => Some(store.load()?),
    };
    let api = Api {
        client,
        // Large transfers must not inherit the login/API 60-second total
        // timeout. Redirects remain disabled, and storage never gets a bearer.
        storage: Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(None)
            .build()
            .map_err(|_| "Could not initialize storage client")?,
        origin,
        token,
    };
    match (action, strings.as_slice()) {
        ("request", ["create", flags @ ..]) => {
            let mut body = json!({});
            if flags.len() % 2 != 0 {
                return Err("Request flags require values".into());
            }
            for pair in flags.chunks(2) {
                let field = match pair[0] {
                    "--expiry" => "expires_in",
                    "--max-files" => "max_files",
                    "--max-bytes" => "max_bytes_per_file",
                    "--max-total-bytes" => "max_total_bytes",
                    _ => return Err("Unknown request flag".into()),
                };
                if body.get(field).is_some() {
                    return Err("Duplicate request flag".into());
                }
                body[field] = json!(positive(pair[1])?);
            }
            let value = api.call(Method::POST, "/v1/requests", body)?;
            let url = api.link(&value, "/u/")?;
            let mut safe = select(
                &value,
                &[
                    "id",
                    "state",
                    "expires_at",
                    "max_files",
                    "max_bytes_per_file",
                    "max_total_bytes",
                ],
            );
            safe["url"] = json!(url.as_str());
            api.output(safe)
        }
        ("request", ["get", id]) => {
            let value = api.call(
                Method::GET,
                &format!("/v1/requests/{}", numeric_id(id)?),
                Value::Null,
            )?;
            let mut safe = select(
                &value,
                &[
                    "id",
                    "object",
                    "state",
                    "expires_at",
                    "max_files",
                    "max_bytes_per_file",
                    "max_total_bytes",
                ],
            );
            safe["files"] = selected_array(&value, "files", FILE_FIELDS)?;
            api.output(safe)
        }
        ("package", ["list"]) => {
            let value = api.call(Method::GET, "/v1/packages", Value::Null)?;
            api.output(json!({"packages": selected_array(&value, "packages", PACKAGE_FIELDS)?}))
        }
        ("package", ["get", id]) => {
            let value = api.call(Method::GET, &package_path(id)?, Value::Null)?;
            let mut safe = select(&value, PACKAGE_FIELDS);
            safe["files"] = selected_array(&value, "files", FILE_FIELDS)?;
            api.output(safe)
        }
        ("package", ["grant", id, ttl @ ..]) if ttl.len() <= 1 => {
            let ttl = grant_ttl(ttl.first().copied())?;
            let value = api.call(
                Method::POST,
                &format!("{}/downloads", package_path(id)?),
                json!({"ttl": ttl}),
            )?;
            let grant = &value["grant"];
            let url = api.link(grant, "/d/")?;
            let expiry = text(grant, "expires_at")?;
            api.check_public(expiry)?;
            println!("{url}");
            println!(
                "Anyone with this link can download the files. It works until {expiry}. Send it only to the recipient."
            );
            Ok(())
        }
        ("package", ["revoke", id]) => {
            let value = api.call(
                Method::POST,
                &format!("{}/revoke", package_path(id)?),
                json!({}),
            )?;
            api.output(select(&value["package"], PACKAGE_FIELDS))
        }
        ("audit", [id]) => {
            package_path(id)?;
            let value = api.call(
                Method::GET,
                &format!("/v1/audit_events?package_id={id}"),
                Value::Null,
            )?;
            let events: Vec<Value> = array(&value, "audit_events")?
                .iter()
                .map(|event| {
                    let mut safe = select(
                        event,
                        &[
                            "id",
                            "event_type",
                            "occurred_at",
                            "package_id",
                            "request_id",
                        ],
                    );
                    safe["actor"] = if event["actor"]["type"] == "user" {
                        let name = event["actor"]["name"]
                            .as_str()
                            .filter(|name| !name.trim().is_empty())
                            .unwrap_or("User");
                        json!({"type": "user", "name": name})
                    } else {
                        select(&event["actor"], &["type", "id"])
                    };
                    safe
                })
                .collect();
            api.output(json!({"audit_events":events}))
        }
        ("webhook", ["add", url, "--secret-file", path]) => {
            let path = Path::new(path);
            let mut destination = credentials::create_secret_file(path)?;
            let value = match api.call(Method::POST, "/v1/webhook_endpoints", json!({"url":url})) {
                Ok(value) => value,
                Err(error) => {
                    // Keep the reserved file unless no endpoint can exist.
                    if matches!(error, CallError::Rejected(_)) {
                        drop(destination);
                        let _ = fs::remove_file(path);
                    }
                    return Err(error.into());
                }
            };
            let endpoint = &value["webhook_endpoint"];
            let secret = text(endpoint, "secret")?;
            destination
                .write_all(secret.as_bytes())
                .and_then(|_| destination.sync_all())
                .map_err(|_| "Could not save webhook secret; remove endpoint and register again")?;
            api.output(select(endpoint, WEBHOOK_FIELDS))
        }
        ("webhook", ["list"]) => {
            let value = api.call(Method::GET, "/v1/webhook_endpoints", Value::Null)?;
            api.output(json!({"webhook_endpoints": selected_array(&value, "webhook_endpoints", WEBHOOK_FIELDS)?}))
        }
        ("webhook", ["remove", id]) => {
            let value = api.call(
                Method::DELETE,
                &format!("/v1/webhook_endpoints/{}", numeric_id(id)?),
                json!({}),
            )?;
            api.output(select(&value, &["id", "object", "deleted"]))
        }
        ("send", files) if !files.is_empty() => send(&api, files),
        ("receive", [id]) => receive(&api, id, Path::new(".")),
        ("receive", [id, "--output", directory]) => receive(&api, id, Path::new(directory)),
        _ => Err("Invalid command arguments. Use --help.".into()),
    }
}
fn select(value: &Value, fields: &[&str]) -> Value {
    let mut result = json!({});
    for field in fields {
        if let Some(value) = value.get(*field) {
            result[*field] = value.clone();
        }
    }
    result
}
fn selected_array(value: &Value, field: &str, fields: &[&str]) -> Result<Value> {
    Ok(Value::Array(
        array(value, field)?
            .iter()
            .map(|v| select(v, fields))
            .collect(),
    ))
}
fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| "Invalid server response".into())
}
fn array<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    value[field]
        .as_array()
        .ok_or_else(|| "Invalid server response".into())
}
fn positive(input: &str) -> Result<u64> {
    input
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| "Expected a positive integer".into())
}
fn numeric_id(input: &str) -> Result<u64> {
    positive(input)
}
fn package_path(id: &str) -> Result<String> {
    let number = id
        .strip_prefix("PKG-")
        .ok_or("Expected a package ID like PKG-0001")?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid package ID".into());
    }
    Ok(format!("/v1/packages/{id}"))
}
fn grant_ttl(input: Option<&str>) -> Result<u64> {
    let ttl = input
        .map(positive)
        .transpose()?
        .unwrap_or(DEFAULT_GRANT_TTL);
    if ttl > 3600 {
        return Err("A link from the CLI can last at most 3600 seconds (1 hour)".into());
    }
    Ok(ttl)
}
fn transfer_url(input: &str) -> Result<Url> {
    let url = Url::parse(input).map_err(|_| "Invalid transfer URL")?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https"
            || (url.scheme() == "http"
                && url.host_str() == Some("127.0.0.1")
                && url.port().is_some()))
    {
        return Err("Transfer URL must use HTTPS (loopback HTTP only for tests)".into());
    }
    Ok(url)
}
fn storage_url(api: &Api<'_>, input: &str) -> Result<Url> {
    let url = transfer_url(input)?;
    if url.origin().ascii_serialization() == api.origin {
        return Err("Storage URL cannot point to the app server".into());
    }
    Ok(url)
}

struct Progress<R> {
    reader: R,
    read: u64,
    total: u64,
    percent: u64,
}
impl<R: Read> Read for Progress<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(buffer)?;
        self.read += count as u64;
        let percent = self.read.saturating_mul(100) / self.total.max(1);
        if percent != self.percent {
            self.percent = percent;
            eprint!("\rTransfer {percent}% ({}/{})", self.read, self.total);
        }
        Ok(count)
    }
}
/// Bytes sent by every upload of one send, reported as one progress line.
struct Sent {
    total: u64,
    line: Mutex<Line>,
}
#[derive(Default)]
struct Line {
    bytes: u64,
    percent: u64,
    closed: bool,
}
impl Sent {
    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Counts bytes of any upload. Uploads report at once, so the count and
    /// its line are one step: the line never shows less than the one before.
    fn add(&self, count: u64) {
        let mut line = self.line();
        line.bytes += count;
        let percent = line.bytes * 100 / self.total;
        if percent > line.percent && !line.closed {
            line.percent = percent;
            eprint!("\rTransfer {percent}% ({}/{})", line.bytes, self.total);
        }
    }
    /// Ends the progress line. Uploads abandoned by a failed send print
    /// nothing after it.
    fn close(&self) {
        self.line().closed = true;
        eprintln!();
    }
}
/// The bytes of one upload: a whole file or one multipart part.
struct FileRange {
    file: Arc<Mutex<File>>,
    offset: u64,
    left: u64,
    sent: Arc<Sent>,
}
impl Read for FileRange {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = buffer.len().min(self.left.try_into().unwrap_or(usize::MAX));
        let count = {
            // Parts in flight share the file opened before the package was
            // created, and so its cursor: position it for every read.
            let mut file = self
                .file
                .lock()
                .map_err(|_| io::Error::other("local file lock"))?;
            file.seek(SeekFrom::Start(self.offset))?;
            file.read(&mut buffer[..limit])?
        } as u64;
        self.offset += count;
        self.left -= count;
        self.sent.add(count);
        Ok(count as usize)
    }
}
/// The storage headers of a single PUT: Content-Type and Content-Length.
type PutHeaders = Option<(String, String)>;
/// A finished upload: its (completion, part) position when it is a multipart
/// part, and its ETag or failure.
type Finished = (Option<(usize, usize)>, Result<Option<String>>);
/// The uploads of one send, each on its own thread.
struct Uploads {
    storage: Client,
    sent: Arc<Sent>,
    done: mpsc::Sender<Finished>,
    finished: mpsc::Receiver<Finished>,
    active: usize,
    // Parts are listed in part-number order up front; ETags arrive in any order.
    completions: Vec<Value>,
}
impl Uploads {
    /// Waits for one upload to finish and records it.
    fn settle(&mut self) -> Result<()> {
        let finished = self
            .finished
            .recv()
            .map_err(|_| "Upload stopped; package remains pending")?;
        self.record(finished)
    }
    /// Records one finished upload. A failed upload fails the send.
    fn record(&mut self, (part, etag): Finished) -> Result<()> {
        self.active -= 1;
        let etag = etag?;
        if let Some((completion, index)) = part {
            let etag = etag.ok_or("Storage omitted multipart ETag; package remains pending")?;
            self.completions[completion]["parts"][index]["etag"] = json!(etag);
        }
        Ok(())
    }
    /// Returns once a stream is free for the next upload, after recording
    /// every upload that has finished, so a failed one is seen before anything
    /// more is requested or started.
    fn wait(&mut self) -> Result<()> {
        if self.active == UPLOAD_STREAMS {
            self.settle()?;
        }
        while let Ok(finished) = self.finished.try_recv() {
            self.record(finished)?;
        }
        Ok(())
    }
    fn start(
        &mut self,
        part: Option<(usize, usize)>,
        url: Url,
        file: &Arc<Mutex<File>>,
        offset: u64,
        size: u64,
        headers: PutHeaders,
    ) {
        let range = FileRange {
            file: file.clone(),
            offset,
            left: size,
            sent: self.sent.clone(),
        };
        let storage = self.storage.clone();
        let done = self.done.clone();
        self.active += 1;
        thread::spawn(move || {
            // An upload that panics, as printing progress to a closed stderr
            // does, still reports: the send must not wait for it forever.
            let etag = panic::catch_unwind(AssertUnwindSafe(|| put(&storage, url, range, headers)))
                .unwrap_or_else(|_| Err("Upload stopped; package remains pending".into()));
            let _ = done.send((part, etag));
        });
    }
}
fn put(
    storage: &Client,
    url: Url,
    range: FileRange,
    headers: PutHeaders,
) -> Result<Option<String>> {
    let size = range.left;
    let mut request = storage.put(url).body(Body::sized(range, size));
    if let Some((content_type, content_length)) = headers {
        // Only the required storage headers, never app authorization headers.
        request = request
            .header("Content-Type", content_type)
            .header("Content-Length", content_length);
    }
    let response = request.send().map_err(
        |_| "Storage upload failed; package remains pending. No bytes were sent through FileRelay.",
    )?;
    if !response.status().is_success() {
        return Err(format!(
            "Storage upload rejected (HTTP {}); package remains pending",
            response.status().as_u16()
        ));
    }
    Ok(response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned))
}
fn part_lifetime(url: &str) -> Result<Duration> {
    let url = Url::parse(url).map_err(|_| "Invalid part URL")?;
    url.query_pairs()
        .find(|(name, _)| name == "X-Amz-Expires")
        .and_then(|(_, seconds)| seconds.parse().ok())
        .map(Duration::from_secs)
        .ok_or_else(|| "Part URL omitted its signed lifetime; package remains pending".into())
}
fn refresh_parts(
    api: &Api<'_>,
    slot_id: &Value,
    upload_id: &str,
    urls: &mut [String],
    first: usize,
    uploads: &mut Uploads,
) -> Result<()> {
    let slot_id = slot_id.as_u64().ok_or("Invalid server response")?;
    let numbers: Vec<usize> = (first + 1..=urls.len()).collect();
    // A part that failed is the reason to report, not this request.
    let refreshed = api.call_while(
        Method::POST,
        &format!("/v1/file_slots/{slot_id}/multipart_part_urls"),
        json!({"part_numbers":numbers}),
        || uploads.wait(),
    )?;
    let fresh = array(&refreshed, "part_urls")?;
    if text(&refreshed, "upload_id")? != upload_id
        || fresh.len() != numbers.len()
        || fresh
            .iter()
            .zip(&numbers)
            .any(|(part, number)| part["part_number"].as_u64() != Some(*number as u64))
    {
        return Err("Multipart session changed; package remains pending".into());
    }
    for (url, part) in urls[first..].iter_mut().zip(fresh) {
        *url = text(part, "url")?.to_owned();
    }
    Ok(())
}
fn send(api: &Api<'_>, paths: &[&str]) -> Result<()> {
    // Validate and open every file before creating a remote package.
    let mut local = Vec::new();
    let mut metadata = Vec::new();
    let mut names = HashSet::new();
    for path in paths {
        let path = Path::new(path);
        let file = File::open(path).map_err(|_| "Could not open local file")?;
        let info = file
            .metadata()
            .map_err(|_| "Could not read file metadata")?;
        if !info.is_file() || info.len() == 0 || info.len() > 25_000_000_000 {
            return Err("Each file must be larger than 0 bytes and at most 25 GB".into());
        }
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or("Invalid local filename")?;
        if !names.insert(name.to_lowercase()) {
            return Err(
                "Two files have the same name (upper and lower case count as the same); no package was created".into(),
            );
        }
        metadata.push(
            json!({"name":name,"byte_size":info.len(),"content_type":"application/octet-stream"}),
        );
        local.push((Arc::new(Mutex::new(file)), info.len()));
    }
    // Part URL authority is measured from before the request that minted it.
    let minted = Instant::now();
    let created = api.call(Method::POST, "/v1/packages", json!({"files":metadata}))?;
    let id = text(&created["package"], "id")?;
    let path = package_path(id)?;
    eprintln!(
        "Package {id} created. If the upload stops, check it with filerelay package get {id} before you send again."
    );
    let slots = array(&created, "slots")?;
    if slots.len() != local.len() {
        return Err("Invalid slot count; package remains pending".into());
    }
    let (done, finished) = mpsc::channel();
    let mut uploads = Uploads {
        storage: api.storage.clone(),
        sent: Arc::new(Sent {
            total: local.iter().map(|(_, size)| size).sum(),
            line: Mutex::default(),
        }),
        done,
        finished,
        active: 0,
        completions: Vec::new(),
    };
    let uploaded = upload(api, &mut uploads, &local, slots, minted);
    uploads.sent.close();
    uploaded?;
    let submitted = api.call(
        Method::POST,
        &format!("{path}/submit"),
        json!({"completions":uploads.completions}),
    )?;
    api.output(select(&submitted["package"], PACKAGE_FIELDS))
}
fn upload(
    api: &Api<'_>,
    uploads: &mut Uploads,
    local: &[(Arc<Mutex<File>>, u64)],
    slots: &[Value],
    minted: Instant,
) -> Result<()> {
    // Only multipart URLs can be renewed, so single uploads go first.
    let (multipart, single): (Vec<_>, Vec<_>) = local
        .iter()
        .zip(slots)
        .partition(|(_, slot)| slot["upload"]["kind"] == "multipart");
    for ((file, size), slot) in single.into_iter().chain(multipart) {
        let upload = &slot["upload"];
        match text(upload, "kind")? {
            "single" => {
                let url = storage_url(api, text(upload, "url")?)?;
                let headers = &upload["headers"];
                let headers = (
                    text(headers, "Content-Type")?.to_owned(),
                    text(headers, "Content-Length")?.to_owned(),
                );
                uploads.wait()?;
                if part_lifetime(url.as_str()).is_ok_and(|lifetime| minted.elapsed() >= lifetime) {
                    return Err("An upload link expired before its file could start; package remains pending. Finish it in the dashboard, or revoke it and send fewer files at a time.".into());
                }
                uploads.start(None, url, file, 0, *size, Some(headers));
            }
            "multipart" => {
                let part_size = upload["part_size"]
                    .as_u64()
                    .filter(|v| *v > 0)
                    .ok_or("Invalid multipart part size")?;
                let upload_id = text(upload, "upload_id")?;
                // Current v1 mint response is an ordered array of URL strings.
                let mut urls = array(upload, "part_urls")?
                    .iter()
                    .map(|url| url.as_str().map(str::to_owned).ok_or("Invalid part URL"))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if urls.len() as u64 != size.div_ceil(part_size) {
                    return Err("Invalid multipart part count".into());
                }
                let completion = uploads.completions.len();
                let parts: Vec<Value> = (1..=urls.len())
                    .map(|number| json!({"part_number":number,"etag":null}))
                    .collect();
                uploads
                    .completions
                    .push(json!({"slot_id":slot["id"],"upload_id":upload_id,"parts":parts}));
                let mut issued = minted;
                for index in 0..urls.len() {
                    uploads.wait()?;
                    // A part waiting for a free stream can start long after
                    // minting. Renew the remaining parts at half their signed
                    // lifetime, keeping the same session and every accepted
                    // ETag. A retried refresh replays its original URLs, so
                    // one more mint with a new key covers a replay that is
                    // already old.
                    for _ in 0..2 {
                        if issued.elapsed() < part_lifetime(&urls[index])? / 2 {
                            break;
                        }
                        issued = Instant::now();
                        refresh_parts(api, &slot["id"], upload_id, &mut urls, index, uploads)?;
                        // A part can fail while its session's URLs are minted.
                        uploads.wait()?;
                    }
                    let offset = index as u64 * part_size;
                    uploads.start(
                        Some((completion, index)),
                        storage_url(api, &urls[index])?,
                        file,
                        offset,
                        part_size.min(size - offset),
                        None,
                    );
                }
            }
            _ => return Err("Unknown upload kind; package remains pending".into()),
        }
    }
    while uploads.active > 0 {
        uploads.settle()?;
    }
    Ok(())
}
/// Characters that can make a name display as a different one: bidirectional
/// controls and zero-width characters, which `char::is_control` does not cover.
/// Joiners are ordinary spelling in Persian, Sinhala and emoji sequences, where
/// they follow a non-ASCII character; anywhere else they only hide.
fn misleading(name: &str) -> bool {
    let mut previous = 'a';
    name.chars().any(|c| {
        let misleading = match c {
            '\u{200C}' | '\u{200D}' => previous.is_ascii(),
            '\u{061C}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}' => true,
            _ => false,
        };
        previous = c;
        misleading
    })
}
/// Why a received name must not be created on disk, if it must not.
fn unsafe_filename(name: &str) -> Option<&'static str> {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if name.is_empty() {
        Some("the name is empty")
    } else if misleading(name) {
        Some("it contains a hidden or direction-changing character")
    } else if name
        .chars()
        .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
    {
        Some("it contains a character that is not allowed")
    } else if name.ends_with(['.', ' ']) {
        Some("it ends with a dot or a space")
    } else if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
    {
        Some("the name is reserved")
    } else {
        None
    }
}
struct DownloadFile {
    name: String,
    size: u64,
    url: Url,
}
fn download_files(api: &Api<'_>, value: &Value) -> Result<Vec<DownloadFile>> {
    let mut names = HashSet::new();
    array(value, "files")?
        .iter()
        .map(|file| {
            let name = text(file, "name")?;
            api.check_public(name)?;
            let refusal = unsafe_filename(name).or_else(|| {
                (!names.insert(name.to_lowercase())).then_some(
                    "another file in the package has the same name (upper and lower case count as the same)",
                )
            });
            if let Some(reason) = refusal {
                // Escaped, so that a hidden character shows and none acts.
                return Err(format!("Refused file name {name:?}: {reason}"));
            }
            Ok(DownloadFile {
                name: name.to_owned(),
                size: file["byte_size"].as_u64().ok_or("Invalid download size")?,
                url: storage_url(api, text(file, "url")?)?,
            })
        })
        .collect()
}
fn receive_grant(api: &Api<'_>, input: &str) -> Result<Url> {
    if input.starts_with("PKG-") {
        let value = api.call(
            Method::POST,
            &format!("{}/downloads", package_path(input)?),
            json!({"ttl": DEFAULT_GRANT_TTL}),
        )?;
        api.link(&value["grant"], "/d/")
    } else {
        api.link(&json!({"url":input}), "/d/")
    }
}
fn resolve_download(api: &Api<'_>, grant_url: Url) -> Result<Value> {
    // No bearer auth on grant resolution or storage transfers.
    let response = api
        .client
        .get(grant_url)
        .header("Accept", "application/json")
        .send()
        .map_err(|_| "Could not resolve download grant")?;
    if !response.status().is_success() {
        return Err(format!(
            "Grant rejected (HTTP {})",
            response.status().as_u16()
        ));
    }
    response.json().map_err(|_| "Invalid grant response".into())
}
fn create_new(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}
/// Moves a finished download to its real name, never over an existing file.
fn place(partial: &Path, target: &Path) -> Result<()> {
    // A rename can overwrite. Claiming the name first cannot, and the rename
    // then replaces only that empty claim.
    create_new(target).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => {
            "A file with this name appeared during the download; nothing was overwritten"
        }
        _ => "Could not save download",
    })?;
    fs::rename(partial, target).map_err(|_| {
        let _ = fs::remove_file(target);
        "Could not save download".into()
    })
}
fn receive(api: &Api<'_>, input: &str, directory: &Path) -> Result<()> {
    if !directory.is_dir() {
        return Err("Output directory must exist".into());
    }
    let value = resolve_download(api, receive_grant(api, input)?)?;
    let files = download_files(api, &value)?;
    let package = text(&value["package"], "id")?;
    if input.starts_with("PKG-") && package != input {
        return Err("Grant resolved a different package".into());
    }
    let mut targets: Vec<PathBuf> = Vec::new();
    for file in &files {
        let target = directory.join(&file.name);
        match target.symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Ok(_) => return Err("A file with this name already exists in the output directory; nothing was overwritten".into()),
            // Such as a name too long for this disk: found before the transfer.
            Err(_) => return Err(format!("Cannot create {:?} in the output directory", file.name)),
        }
        targets.push(target);
    }
    for (index, (file, target)) in files.iter().zip(targets).enumerate() {
        let result = (|| {
            let url = if index == 0 {
                file.url.clone()
            } else {
                // Earlier transfers may outlive signed URLs. Mint a fresh
                // grant for IDs; pasted links keep their deadline.
                let refreshed = resolve_download(api, receive_grant(api, input)?)?;
                let current = download_files(api, &refreshed)?;
                // Signing queries change, but randomized object paths identify
                // the bytes. Never silently mix renamed/replaced file versions.
                if text(&refreshed["package"], "id")? != package
                    || current.len() != files.len()
                    || current.iter().zip(&files).any(|(new, old)| {
                        new.name != old.name
                            || new.size != old.size
                            || new.url.origin() != old.url.origin()
                            || new.url.path() != old.url.path()
                    })
                {
                    return Err(
                        "Package contents changed; start a new receive into a new directory".into(),
                    );
                }
                current[index].url.clone()
            };
            // Interrupted transfers must not leave a partial file under the
            // real name, where it looks complete and blocks the next receive.
            let partial = directory.join(format!(".filerelay-{}.part", random_text()?));
            let mut output = create_new(&partial).map_err(|_| "Could not create download file")?;
            let transfer = (|| {
                let response = api
                    .storage
                    .get(url)
                    .send()
                    .map_err(|_| "Storage download failed")?;
                if !response.status().is_success() {
                    return Err(format!(
                        "Storage download rejected (HTTP {})",
                        response.status().as_u16()
                    ));
                }
                let mut progress = Progress {
                    reader: response.take(file.size.saturating_add(1)),
                    read: 0,
                    total: file.size,
                    percent: 0,
                };
                let copied =
                    io::copy(&mut progress, &mut output).map_err(|_| "Storage download failed")?;
                eprintln!();
                if copied != file.size {
                    return Err("Storage download size mismatch".into());
                }
                output.sync_all().map_err(|_| "Could not save download")?;
                Ok(())
            })();
            drop(output);
            let placed = transfer.and_then(|()| place(&partial, &target));
            if placed.is_err() {
                let _ = fs::remove_file(&partial);
            }
            placed
        })();
        if let Err(error) = result {
            let remaining = files[index..]
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "{error}. Completed downloads kept: {index}. Not fetched: {remaining}"
            ));
        }
    }
    println!("Downloaded {} file(s).", files.len());
    Ok(())
}
