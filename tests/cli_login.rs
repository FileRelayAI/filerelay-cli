use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const SECRET: &str = "fr_acceptanceSecretNeverPrintThis";
const CODE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Self {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        let root = std::env::temp_dir().join(format!(
            "filerelay-cli-test-{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ));
        fs::create_dir(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }
    fn credentials(&self) -> PathBuf {
        self.0.join("credentials")
    }
    fn command(&self, server: &str) -> Command {
        #[cfg(not(windows))]
        let mut command = Command::new(env!("CARGO_BIN_EXE_filerelay"));
        #[cfg(windows)]
        let mut command = self.windows_command();
        command
            .args(["--server", server])
            .env_remove("FILERELAY_SERVER")
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .env("FILERELAY_CREDENTIAL_DIR", self.credentials());
        // Only the external OS browser launcher is replaced. The CLI still
        // launches its normal platform mechanism with the real authorization URL.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = self.0.join(if cfg!(target_os = "macos") {
                "open"
            } else {
                "xdg-open"
            });
            fs::write(
                &executable,
                "#!/bin/sh\nprintf '%s' \"$1\" > \"$FILERELAY_TEST_BROWSER_URL\"\n",
            )
            .unwrap();
            fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
            command
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        self.0.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .env("FILERELAY_TEST_BROWSER_URL", self.0.join("browser-url"));
        }
        command
    }
    #[cfg(windows)]
    fn windows_command(&self) -> Command {
        use std::sync::OnceLock;
        static LAUNCHER: OnceLock<Vec<u8>> = OnceLock::new();
        let launcher = LAUNCHER.get_or_init(|| {
            let sandbox = Sandbox::new();
            let source = sandbox.0.join("browser-launcher.rs");
            let executable = sandbox.0.join("rundll32.exe");
            fs::write(&source, r#"fn main() {
                let mut args = std::env::args().skip(1);
                assert_eq!(args.next().as_deref(), Some("url.dll,FileProtocolHandler"));
                std::fs::write(std::env::var_os("FILERELAY_TEST_BROWSER_URL").unwrap(), args.next().unwrap()).unwrap();
            }"#).unwrap();
            let compiled = Command::new("rustc")
                .arg(&source).arg("-o").arg(&executable).output().unwrap();
            assert!(compiled.status.success(), "{}", diagnostic(&compiled));
            fs::read(executable).unwrap()
        });
        let executable = self.0.join("filerelay.exe");
        if !executable.exists() {
            fs::copy(env!("CARGO_BIN_EXE_filerelay"), &executable).unwrap();
            // Rust searches the application directory before System32 and the
            // inherited PATH. Copy the unchanged CLI beside the external fake.
            fs::write(self.0.join("rundll32.exe"), launcher).unwrap();
        }
        let mut command = Command::new(executable);
        command.env("FILERELAY_TEST_BROWSER_URL", self.0.join("browser-url"));
        command
    }
    fn run(&self, server: &str, action: &str) -> Output {
        self.command(server).arg(action).output().unwrap()
    }
    fn files(&self) -> Vec<PathBuf> {
        fs::read_dir(self.credentials())
            .map(|entries| entries.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Login {
    child: Child,
    stdout: BufReader<ChildStdout>,
    prefix: String,
    authorization: Url,
}
impl Login {
    fn start(sandbox: &Sandbox, server: &Server, paste: bool) -> Self {
        Self::start_command(sandbox.command(&server.origin), server, paste)
    }
    fn start_command(mut command: Command, server: &Server, paste: bool) -> Self {
        command
            .arg("login")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if paste {
            command.arg("--no-browser");
        }
        let mut child = command.spawn().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut prefix = String::new();
        let authorization = loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).unwrap() == 0 {
                child.stdin.take();
                let mut result = child.wait_with_output().unwrap();
                result.stdout = prefix.into_bytes();
                panic!("login stopped before URL: {}", diagnostic(&result));
            }
            prefix.push_str(&line);
            if let Some(url) = line.strip_prefix("Open: ") {
                break Url::parse(url.trim()).unwrap();
            }
        };
        let query = pairs(authorization.query().unwrap());
        assert_eq!(authorization.path(), "/cli/authorize");
        assert_eq!(query["client_id"], "filerelay-cli");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        // CliAuthorizationService requires this server-compatible device label.
        let device = &query["device_name"];
        assert!((1..=253).contains(&device.len()));
        assert!(
            device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        );
        assert!(device.as_bytes()[0].is_ascii_alphanumeric());
        assert!(device.as_bytes()[device.len() - 1].is_ascii_alphanumeric());
        assert_eq!(URL_SAFE_NO_PAD.decode(&query["state"]).unwrap().len(), 32);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(&query["code_challenge"])
                .unwrap()
                .len(),
            32
        );
        let digest = Sha256::digest(query["state"].as_bytes());
        let hash: String = digest[..4].iter().map(|b| format!("{b:02X}")).collect();
        assert!(prefix.contains(&format!("Match code: {}-{}", &hash[..4], &hash[4..])));
        assert!(prefix.contains("Approve FileRelay CLI only if this match code agrees"));
        *server.authorization.lock().unwrap() = Some(query);
        Self {
            child,
            stdout,
            prefix,
            authorization,
        }
    }
    fn paste(&mut self) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{CODE}").unwrap();
    }
    fn finish(mut self, success: bool) -> String {
        self.child.stdin.take();
        self.stdout.read_to_string(&mut self.prefix).unwrap();
        let mut result = self.child.wait_with_output().unwrap();
        result.stdout = self.prefix.into_bytes();
        output(result, success)
    }
}

fn pairs(query: &str) -> HashMap<String, String> {
    let url = Url::parse(&format!("http://127.0.0.1/?{query}")).unwrap();
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[derive(Clone)]
struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}
struct Server {
    origin: String,
    authorization: Arc<Mutex<Option<HashMap<String, String>>>>,
    requests: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new(token_status: u16, identity_mode: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let authorization: Arc<Mutex<Option<HashMap<String, String>>>> = Arc::new(Mutex::new(None));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let authorization = authorization.clone();
            let requests = requests.clone();
            let stop = stop.clone();
            let identity_mode = identity_mode.to_owned();
            let origin = origin.clone();
            thread::spawn(move || {
                let mut command_attempts = 0;
                let mut first_exchange: Option<(String, String)> = None;
                while !stop.load(Ordering::SeqCst) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(socket) => socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(e) => panic!("accept: {e}"),
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(60)))
                        .unwrap();
                    let request = read_request(&socket);
                    let (status, body) = match request.path.as_str() {
                        "/cli/token" => {
                            assert!(
                                request.headers["content-type"]
                                    .starts_with("application/x-www-form-urlencoded")
                            );
                            assert!(!request.headers.contains_key("authorization"));
                            assert!(request.headers.contains_key("idempotency-key"));
                            let form = pairs(&request.body);
                            let guard = authorization.lock().unwrap();
                            let expected = guard.as_ref().unwrap();
                            assert_eq!(form["client_id"], "filerelay-cli");
                            assert_eq!(form["grant_type"], "authorization_code");
                            assert_eq!(form["code"], CODE);
                            assert_eq!(form["state"], expected["state"]);
                            assert_eq!(form["redirect_uri"], expected["redirect_uri"]);
                            let verifier = &form["code_verifier"];
                            assert!((43..=128).contains(&verifier.len()));
                            assert!(
                                verifier
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
                            );
                            assert_eq!(
                                URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                                expected["code_challenge"]
                            );
                            let token = json!({"access_token":SECRET,"token_type":"Bearer","error":"invalid_grant"}).to_string();
                            let exchange = (
                                request.headers["idempotency-key"].clone(),
                                request.body.clone(),
                            );
                            // Uncertain modes follow the server contract: the
                            // first attempt mints, an identical key and form
                            // replays it, and anything else meets a used code.
                            match (identity_mode.as_str(), &first_exchange) {
                                (
                                    "transport" | "truncated" | "unavailable" | "pending"
                                    | "rate_limited" | "lapsed",
                                    None,
                                ) => {
                                    first_exchange = Some(exchange);
                                    match identity_mode.as_str() {
                                        "transport" | "lapsed" => {
                                            requests.lock().unwrap().push(request);
                                            continue;
                                        }
                                        "truncated" => {
                                            requests.lock().unwrap().push(request);
                                            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{", token.len()).unwrap();
                                            continue;
                                        }
                                        "unavailable" => (503, String::new()),
                                        "pending" => (409, String::new()),
                                        _ => (429, String::new()),
                                    }
                                }
                                // Lapsed access blocks the replay before it runs.
                                ("lapsed", Some(_)) => {
                                    (403, json!({"error":"billing_required"}).to_string())
                                }
                                (_, Some(first)) if *first == exchange => (200, token),
                                (_, Some(_)) => (400, json!({"error":"invalid_grant"}).to_string()),
                                _ => (token_status, token),
                            }
                        }
                        "/mcp" => {
                            assert_eq!(
                                request.headers["authorization"],
                                format!("Bearer {SECRET}")
                            );
                            assert_eq!(
                                serde_json::from_str::<Value>(&request.body).unwrap(),
                                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who_am_i","arguments":{}}})
                            );
                            let mut identity = json!({"workspace":{"id":81,"name":"CLI Acceptance","slug":"cli-acceptance"},"api_key":{"name":"CLI on test-host","prefix":"fr_accept","expires_at":null},"secret_extra":SECRET});
                            if identity_mode == "secret" {
                                identity["workspace"]["name"] = json!(SECRET);
                            }
                            let body = if identity_mode == "error" {
                                json!({"jsonrpc":"2.0","id":1,"error":{"message":SECRET}})
                            } else {
                                json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":identity.to_string()}]}})
                            };
                            (
                                if identity_mode == "redirect" {
                                    302
                                } else {
                                    200
                                },
                                body.to_string(),
                            )
                        }
                        "/v1/requests" => {
                            command_attempts += 1;
                            assert_eq!(request.method, "POST");
                            assert_eq!(
                                request.headers["authorization"],
                                format!("Bearer {SECRET}")
                            );
                            assert!(request.headers.contains_key("idempotency-key"));
                            let status = if command_attempts == 1 { 503 } else { 201 };
                            (status, json!({"id":81,"state":"pending","url":format!("{origin}/u/private-upload-token"),"public_token":"private-upload-token","secret_extra":SECRET}).to_string())
                        }
                        "/v1/webhook_endpoints" => {
                            assert_eq!(
                                request.headers["authorization"],
                                format!("Bearer {SECRET}")
                            );
                            let endpoint = if request.method == "POST" {
                                assert!(request.headers.contains_key("idempotency-key"));
                                let body: Value = serde_json::from_str(&request.body).unwrap();
                                json!({"id":81,"object":"webhook_endpoint","url":body["url"],"secret":"whsec_savedOnlyToPrivateFile"})
                            } else {
                                assert_eq!(request.method, "GET");
                                json!({"id":82,"object":"webhook_endpoint","url":"https://existing-user:existing-password@hooks.example.test/cli?token=existing-query-secret"})
                            };
                            (
                                200,
                                if request.method == "POST" {
                                    json!({"webhook_endpoint":endpoint})
                                } else {
                                    json!({"webhook_endpoints":[endpoint]})
                                }
                                .to_string(),
                            )
                        }
                        "/v1/audit_events?package_id=PKG-0001" => {
                            assert_eq!(request.method, "GET");
                            assert_eq!(
                                request.headers["authorization"],
                                format!("Bearer {SECRET}")
                            );
                            (200, json!({"audit_events":[
                                {"id":1,"event_type":"package.created","actor":{"type":"user","id":"internal-user-1","user_id":"internal-user-1","actor_id":"internal-user-1"},"user_id":"internal-user-1","metadata":{"user_id":"internal-user-1"}},
                                {"id":2,"event_type":"package.created","actor":{"type":"user","name":"<b>Ada</b> Lovelace","id":"internal-user-2"}},
                                {"id":3,"event_type":"package.created","actor":{"type":"user","name":"  ","id":"internal-user-3"}},
                                {"id":4,"event_type":"request.created","actor":{"type":"api_key","id":"81","user_id":"internal-user-1"}}
                            ]}).to_string())
                        }
                        "/v1/packages" => {
                            assert_eq!(request.method, "GET");
                            (if identity_mode == "redirect" {302} else {200}, json!({"packages":[{"id":"PKG-0001","state":if identity_mode == "secret" {SECRET} else {"available"},"unexpected_secret":SECRET}]}).to_string())
                        }
                        "/d/fixture" => {
                            assert_eq!(request.method, "GET");
                            assert!(!request.headers.contains_key("authorization"));
                            assert!(!request.headers.contains_key("idempotency-key"));
                            let names = match identity_mode.as_str() {
                                "traversal" => vec!["../escape.txt"],
                                "windows" => vec!["CON.txt"],
                                "duplicate" => vec!["other.txt", "OTHER.txt"],
                                mode => vec![mode.strip_prefix("name:").unwrap_or("file.txt")],
                            };
                            let files: Vec<_> = names.iter().map(|name| json!({"name":name,"byte_size":10,"url":"https://storage.example.test/file?private-storage-secret"})).collect();
                            (
                                200,
                                json!({"package":{"id":"PKG-0001"},"files":files}).to_string(),
                            )
                        }
                        _ => panic!("Unexpected request {}", request.path),
                    };
                    requests.lock().unwrap().push(request);
                    // Redirects point to another path on this disposable server:
                    // any follow-up request is observable and fails the test.
                    write!(socket,"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nLocation: /leak\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
                }
            })
        };
        Self {
            origin,
            authorization,
            requests,
            stop,
            worker: Some(worker),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let result = self.worker.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}
fn read_request(socket: &TcpStream) -> Request {
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let method = line.split_whitespace().next().unwrap().to_owned();
    let path = line.split_whitespace().nth(1).unwrap().to_owned();
    let mut headers = HashMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').unwrap();
        headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
    }
    let mut body = vec![
        0;
        headers
            .get("content-length")
            .map(|v| v.parse().unwrap())
            .unwrap_or(0)
    ];
    reader.read_exact(&mut body).unwrap();
    Request {
        method,
        path,
        headers,
        body: String::from_utf8(body).unwrap(),
    }
}
fn callback(login: &Login, state: Option<&str>, code: bool, extra: Option<(&str, &str)>) -> u16 {
    let query = pairs(login.authorization.query().unwrap());
    let mut url = Url::parse(&query["redirect_uri"]).unwrap();
    {
        let mut params = url.query_pairs_mut();
        if let Some(state) = state {
            params.append_pair("state", state);
        }
        if code {
            params.append_pair("code", CODE);
        } else {
            params.append_pair("error", "access_denied");
        }
        if let Some((key, value)) = extra {
            params.append_pair(key, value);
        }
    }
    let response = Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap()
        .get(url)
        .send()
        .unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["connection"], "close");
    assert_eq!(
        response.text().unwrap(),
        if status == 200 {
            "Return to the terminal to finish login."
        } else {
            "Invalid login callback."
        }
    );
    status
}
fn diagnostic(output: &Output) -> String {
    format!(
        "exit code: {:?} ({})\nstdout: {}\nstderr: {}",
        output.status.code(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .replace(SECRET, "[REDACTED]")
}

fn output(output: Output, success: bool) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let diagnostic = diagnostic(&output);
    assert!(
        !text.contains(SECRET),
        "secret in child output: {diagnostic}"
    );
    assert_eq!(output.status.success(), success, "{diagnostic}");
    text
}

#[test]
fn loopback_login_rejects_unsolicited_callbacks_then_persists_identity_and_logout() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let login = Login::start(&sandbox, &server, false);
    let query = pairs(login.authorization.query().unwrap());
    let redirect = Url::parse(&query["redirect_uri"]).unwrap();
    assert_eq!(redirect.host_str(), Some("127.0.0.1"));
    assert!(redirect.port().unwrap() > 0);
    assert_eq!(redirect.path(), "/callback");
    assert_eq!(callback(&login, Some("wrong-state"), true, None), 400);
    assert_eq!(callback(&login, None, true, None), 400);
    assert_eq!(
        callback(
            &login,
            Some(&query["state"]),
            true,
            Some(("state", &query["state"]))
        ),
        400
    );
    assert!(server.requests.lock().unwrap().is_empty());
    assert!(sandbox.files().is_empty());
    assert_eq!(callback(&login, Some(&query["state"]), true, None), 200);
    let text = login.finish(true);
    assert!(text.contains("Logged in."));
    assert_eq!(
        fs::read_to_string(sandbox.0.join("browser-url")).unwrap(),
        login_url(&server)
    );
    assert_eq!(sandbox.files().len(), 1);
    assert_eq!(fs::read_to_string(&sandbox.files()[0]).unwrap(), SECRET);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(sandbox.credentials())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&sandbox.files()[0])
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let identity = output(sandbox.run(&server.origin, "whoami"), true);
    let identity: Value = serde_json::from_str(&identity).unwrap();
    assert_eq!(
        identity,
        json!({"workspace":{"id":81,"name":"CLI Acceptance","slug":"cli-acceptance"},"api_key":{"name":"CLI on test-host","prefix":"fr_accept","expires_at":null}})
    );
    let other = Server::new(200, "normal");
    assert!(output(sandbox.run(&other.origin, "whoami"), false).contains("Not logged in"));
    assert!(other.requests.lock().unwrap().is_empty());
    assert!(output(sandbox.run(&server.origin, "logout"), true).contains("Logged out locally"));
    assert!(sandbox.files().is_empty());
    assert!(output(sandbox.run(&server.origin, "whoami"), false).contains("Not logged in"));
    assert_eq!(server.requests.lock().unwrap().len(), 2);
}
#[test]
fn audit_omits_legacy_user_ids_and_preserves_names_and_non_user_ids() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, true);
    login.paste();
    login.finish(true);
    let audit = output(
        sandbox
            .command(&server.origin)
            .args(["audit", "PKG-0001"])
            .output()
            .unwrap(),
        true,
    );
    assert!(!audit.contains("internal-user"));
    let value: Value = serde_json::from_str(&audit).unwrap();
    assert_eq!(
        value,
        json!({"audit_events":[
            {"id":1,"event_type":"package.created","actor":{"type":"user","name":"User"}},
            {"id":2,"event_type":"package.created","actor":{"type":"user","name":"<b>Ada</b> Lovelace"}},
            {"id":3,"event_type":"package.created","actor":{"type":"user","name":"User"}},
            {"id":4,"event_type":"request.created","actor":{"type":"api_key","id":"81"}}
        ]})
    );
}

fn login_url(server: &Server) -> String {
    let guard = server.authorization.lock().unwrap();
    let query = guard.as_ref().unwrap();
    let mut url = Url::parse(&format!("{}/cli/authorize", server.origin)).unwrap();
    for name in [
        "client_id",
        "response_type",
        "device_name",
        "redirect_uri",
        "state",
        "code_challenge",
        "code_challenge_method",
    ] {
        url.query_pairs_mut().append_pair(name, &query[name]);
    }
    url.to_string()
}

#[test]
fn paste_login_uses_same_state_and_pkce_then_persisted_whoami() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, true);
    assert_eq!(
        pairs(login.authorization.query().unwrap())["redirect_uri"],
        "urn:ietf:wg:oauth:2.0:oob"
    );
    login.paste();
    let text = login.finish(true);
    assert!(text.contains("Paste approval code:"));
    assert!(!sandbox.0.join("browser-url").exists());
    assert!(output(sandbox.run(&server.origin, "whoami"), true).contains("CLI Acceptance"));
}

#[test]
fn login_without_home_reaches_paste_and_callback_before_needing_file_storage() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    for paste in [true, false] {
        let mut command = sandbox.command(&server.origin);
        command.env_remove("FILERELAY_CREDENTIAL_DIR");
        let mut login = Login::start_command(command, &server, paste);
        if paste {
            writeln!(login.child.stdin.as_mut().unwrap(), "not-an-approval-code").unwrap();
        } else {
            let query = pairs(login.authorization.query().unwrap());
            assert_eq!(callback(&login, Some(&query["state"]), false, None), 200);
        }
        let text = login.finish(false);
        assert!(
            text.contains(if paste {
                "Invalid approval code"
            } else {
                "Authorization denied"
            }),
            "{text}"
        );
        if paste {
            assert!(text.contains("Paste approval code:"));
        }
        assert!(!text.contains("Home directory unavailable"), "{text}");
    }
    assert!(server.requests.lock().unwrap().is_empty());
    assert!(sandbox.files().is_empty());

    let text = output(
        sandbox
            .command(&server.origin)
            .env("FILERELAY_CREDENTIAL_DIR", "relative-credentials")
            .args(["login", "--no-browser"])
            .output()
            .unwrap(),
        false,
    );
    assert!(text.contains("Credential directory must be absolute"));
    assert!(!text.contains("Open:"));
}

#[test]
fn native_credential_routes_without_home_reach_the_os_store() {
    let sandbox = Sandbox::new();
    // Never read or delete a personal credential: this origin is unique to this
    // disposable test, and no credential is saved in the native store.
    let identifier: String = Sha256::digest(sandbox.0.to_string_lossy().as_bytes())[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let origin = format!("https://{identifier}.invalid");
    let text = output(
        sandbox
            .command(&origin)
            .env_remove("FILERELAY_CREDENTIAL_DIR")
            .arg("whoami")
            .output()
            .unwrap(),
        false,
    );
    assert!(
        text.contains("Not logged in or OS credential store unavailable")
            || text.contains("Error: OS credential store unavailable"),
        "{text}"
    );
    let result = sandbox
        .command(&origin)
        .env_remove("FILERELAY_CREDENTIAL_DIR")
        .arg("logout")
        .output()
        .unwrap();
    let success = result.status.success();
    let text = output(result, success);
    if success {
        assert!(text.contains("Logged out locally"), "{text}");
    } else {
        assert!(
            text.contains("could not confirm logout. Revoke the key in Settings.")
                || text.contains("Could not remove OS credential. Revoke the key in Settings."),
            "{text}"
        );
    }
    assert!(!text.contains("Home directory unavailable"), "{text}");
    assert!(sandbox.files().is_empty());
}

#[test]
fn token_rejection_and_redirect_never_store_or_print_secrets_or_retry() {
    for status in [400, 403, 429, 302, 307] {
        let sandbox = Sandbox::new();
        let server = Server::new(status, "normal");
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        let text = login.finish(false);
        assert!(text.contains(&format!("HTTP {status}")));
        assert!(sandbox.files().is_empty());
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

#[test]
fn matching_state_denial_finishes_without_exchange_or_credential() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let login = Login::start(&sandbox, &server, false);
    let query = pairs(login.authorization.query().unwrap());
    assert_eq!(callback(&login, Some(&query["state"]), false, None), 200);
    let text = login.finish(false);
    assert!(text.contains("Authorization denied"));
    assert!(sandbox.files().is_empty());
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn identity_redirect_errors_and_secret_in_safe_fields_are_not_printed() {
    for mode in ["redirect", "error", "secret"] {
        let sandbox = Sandbox::new();
        let server = Server::new(200, mode);
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        login.finish(true);
        output(sandbox.run(&server.origin, "whoami"), false);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
}

#[test]
fn unsafe_server_origins_and_malformed_paste_fail_without_credentials() {
    let sandbox = Sandbox::new();
    for origin in [
        "http://example.com",
        "http://localhost:1234",
        "https://user:password@example.com",
        "https://example.com/path",
        "https://example.com/?query=1",
        "https://example.com/#fragment",
    ] {
        output(
            sandbox.command(origin).arg("login").output().unwrap(),
            false,
        );
    }
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, true);
    writeln!(login.child.stdin.as_mut().unwrap(), "not-an-approval-code").unwrap();
    login.finish(false);
    assert!(sandbox.files().is_empty());
    assert!(server.requests.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn fallback_refuses_exposed_permissions_and_symlink_storage() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, true);
    login.paste();
    login.finish(true);
    let path = sandbox.files()[0].clone();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    output(sandbox.run(&server.origin, "whoami"), false);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(sandbox.credentials(), fs::Permissions::from_mode(0o755)).unwrap();
    output(sandbox.run(&server.origin, "whoami"), false);
    fs::set_permissions(sandbox.credentials(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(&path).unwrap();
    let target = sandbox.0.join("outside");
    fs::write(&target, SECRET).unwrap();
    symlink(&target, &path).unwrap();
    output(sandbox.run(&server.origin, "whoami"), false);
    assert_eq!(fs::read_to_string(target).unwrap(), SECRET);
    assert_eq!(server.requests.lock().unwrap().len(), 1);

    let redirected = Sandbox::new();
    let real_directory = redirected.0.join("redirect-target");
    fs::create_dir(&real_directory).unwrap();
    fs::set_permissions(&real_directory, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&real_directory, redirected.credentials()).unwrap();
    let mut login = Login::start(&redirected, &server, true);
    login.paste();
    let text = login.finish(false);
    assert!(text.contains("cannot use symlinks"));
    assert!(text.contains("Login created the API key"), "{text}");
    assert!(text.contains("saving it locally failed"), "{text}");
    assert!(!text.contains("Token exchange"), "{text}");
    assert_eq!(fs::read_dir(real_directory).unwrap().count(), 0);
}

#[test]
fn uncertain_exchange_retry_replays_original_key_and_eof_stops_without_another_exchange() {
    for (mode, retry) in [
        ("transport", true),
        ("truncated", true),
        ("unavailable", true),
        ("pending", true),
        ("rate_limited", true),
        ("transport", false),
    ] {
        let sandbox = Sandbox::new();
        let server = Server::new(200, mode);
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        if retry {
            writeln!(login.child.stdin.as_mut().unwrap(), "retry").unwrap();
        }
        let text = login.finish(retry);
        assert!(
            text.contains("may already have created a key"),
            "{mode}: {text}"
        );
        let requests = server.requests.lock().unwrap();
        let exchanges: Vec<_> = requests.iter().filter(|r| r.path == "/cli/token").collect();
        assert_eq!(exchanges.len(), if retry { 2 } else { 1 }, "{mode}");
        if retry {
            assert_eq!(exchanges[0].body, exchanges[1].body, "{mode}");
            assert_eq!(
                exchanges[0].headers["idempotency-key"], exchanges[1].headers["idempotency-key"],
                "{mode}"
            );
            assert!(text.contains("Logged in."), "{mode}: {text}");
            assert_eq!(fs::read_to_string(&sandbox.files()[0]).unwrap(), SECRET);
        } else {
            assert!(
                text.contains("Stopped with an unknown exchange outcome"),
                "{text}"
            );
            assert!(text.contains("revoke it"), "{text}");
            assert!(sandbox.files().is_empty());
        }
    }
}

#[test]
fn rejected_retry_after_uncertain_exchange_keeps_revocation_guidance() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "lapsed");
    let mut login = Login::start(&sandbox, &server, true);
    login.paste();
    writeln!(login.child.stdin.as_mut().unwrap(), "retry").unwrap();
    let text = login.finish(false);
    assert!(
        text.contains("HTTP 403) after an unknown outcome"),
        "{text}"
    );
    assert!(text.contains("revoke it"), "{text}");
    assert!(sandbox.files().is_empty());
    assert_eq!(server.requests.lock().unwrap().len(), 2);
}

#[test]
fn rest_retry_reuses_exact_mutation_and_eof_stops_without_replacement() {
    for retry in [true, false] {
        let sandbox = Sandbox::new();
        let server = Server::new(200, "normal");
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        login.finish(true);
        let mut child = sandbox
            .command(&server.origin)
            .args(["request", "create", "--max-files", "2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if retry {
            writeln!(child.stdin.as_mut().unwrap(), "retry").unwrap();
        }
        child.stdin.take();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.success(), retry);
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!stdout.contains(SECRET));
        assert!(!stderr.contains(SECRET));
        assert!(!stdout.contains("public_token"));
        assert!(!stdout.contains("secret_extra"));
        let requests = server.requests.lock().unwrap();
        let mutations: Vec<_> = requests
            .iter()
            .filter(|r| r.path == "/v1/requests")
            .collect();
        assert_eq!(mutations.len(), if retry { 2 } else { 1 });
        assert_eq!(
            serde_json::from_str::<Value>(&mutations[0].body).unwrap(),
            json!({"max_files":2})
        );
        if retry {
            assert_eq!(mutations[0].body, mutations[1].body);
            assert_eq!(
                mutations[0].headers["idempotency-key"],
                mutations[1].headers["idempotency-key"]
            );
            let created: Value = serde_json::from_str(&stdout).unwrap();
            let url = created["url"].as_str().unwrap();
            assert!(url.ends_with("/u/private-upload-token"));
        } else {
            assert!(stdout.is_empty());
            assert!(stderr.contains("The change may already have been made."));
        }
    }
}

#[test]
fn rest_redirects_and_secret_fields_are_not_followed_or_printed() {
    for mode in ["redirect", "secret", "normal"] {
        let sandbox = Sandbox::new();
        let server = Server::new(200, mode);
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        login.finish(true);
        let result = sandbox
            .command(&server.origin)
            .args(["package", "list"])
            .output()
            .unwrap();
        let text = output(result, mode == "normal");
        if mode == "normal" {
            assert!(text.contains("PKG-0001"));
        }
        assert!(!text.contains("unexpected_secret"));
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
}

#[test]
fn webhook_add_and_existing_list_do_not_print_url_credentials() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, true);
    login.paste();
    login.finish(true);
    let secret_file = sandbox.credentials().join("webhook-secret");
    let url = "https://new-user:new-password@hooks.example.test/cli?token=new-query-secret";
    let added = output(
        sandbox
            .command(&server.origin)
            .args([
                "webhook",
                "add",
                url,
                "--secret-file",
                secret_file.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        true,
    );
    let listed = output(
        sandbox
            .command(&server.origin)
            .args(["webhook", "list"])
            .output()
            .unwrap(),
        true,
    );
    assert!(added.contains("81"));
    assert!(listed.contains("82"));
    for text in [&added, &listed] {
        for secret in [
            "new-user",
            "new-password",
            "new-query-secret",
            "existing-user",
            "existing-password",
            "existing-query-secret",
            "whsec_",
        ] {
            assert!(!text.contains(secret), "Webhook output leaked {secret}");
        }
        assert!(!text.contains("hooks.example.test"));
    }
    assert_eq!(
        fs::read_to_string(secret_file).unwrap(),
        "whsec_savedOnlyToPrivateFile"
    );
    let requests = server.requests.lock().unwrap();
    let added_request = requests
        .iter()
        .find(|r| r.method == "POST" && r.path == "/v1/webhook_endpoints")
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&added_request.body).unwrap()["url"],
        url
    );
}

#[test]
fn receive_rejects_path_traversal_reserved_names_and_existing_files_without_transfers() {
    const HIDDEN: &str = "it contains a hidden or direction-changing character";
    for (mode, name, reason) in [
        (
            "traversal",
            "../escape.txt",
            "it contains a character that is not allowed",
        ),
        ("windows", "CON.txt", "the name is reserved"),
        (
            "duplicate",
            "OTHER.txt",
            "another file in the package has the same name",
        ),
        ("existing", "", "already exists"),
        // Shown as another name than the one on disk: bidirectional controls,
        // then zero-width characters.
        (
            "name:invoice\u{202e}gpj.exe",
            r"invoice\u{202e}gpj.exe",
            HIDDEN,
        ),
        ("name:a\u{202d}b.txt", r"a\u{202d}b.txt", HIDDEN),
        ("name:a\u{2066}b.txt", r"a\u{2066}b.txt", HIDDEN),
        ("name:a\u{200f}b.txt", r"a\u{200f}b.txt", HIDDEN),
        ("name:a\u{61c}b.txt", r"a\u{61c}b.txt", HIDDEN),
        ("name:report\u{200b}.pdf", r"report\u{200b}.pdf", HIDDEN),
        ("name:report\u{2060}.pdf", r"report\u{2060}.pdf", HIDDEN),
        ("name:report\u{feff}.pdf", r"report\u{feff}.pdf", HIDDEN),
        // Joiners where no script or emoji uses them.
        ("name:inv\u{200c}oice.pdf", r"inv\u{200c}oice.pdf", HIDDEN),
        ("name:invoice\u{200d}.pdf", r"invoice\u{200d}.pdf", HIDDEN),
        ("name:\u{200d}invoice.pdf", r"\u{200d}invoice.pdf", HIDDEN),
    ] {
        let sandbox = Sandbox::new();
        let server = Server::new(200, mode);
        let mut login = Login::start(&sandbox, &server, true);
        login.paste();
        login.finish(true);
        fs::write(sandbox.0.join("file.txt"), "keep existing bytes").unwrap();
        let result = sandbox
            .command(&server.origin)
            .args([
                "receive",
                &format!("{}/d/fixture", server.origin),
                "--output",
                sandbox.0.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let text = output(result, false);
        let expected = if mode == "existing" {
            reason.to_owned()
        } else {
            format!("Refused file name \"{name}\": {reason}")
        };
        assert!(text.contains(&expected), "{mode:?}: {text}");
        assert!(!text.contains("private-storage-secret"));
        assert_eq!(
            fs::read_to_string(sandbox.0.join("file.txt")).unwrap(),
            "keep existing bytes"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
}

// These fixtures exercise the real CLI against a local HTTP server. Server-side
// authorization and storage URL signing and expiry are outside their scope.
impl Server {
    fn fixture(mut handler: impl FnMut(&Request, &str) -> (u16, Vec<u8>) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let requests = requests.clone();
            let stop = stop.clone();
            let origin = origin.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(socket) => socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(e) => panic!("accept: {e}"),
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(60)))
                        .unwrap();
                    let request = read_request(&socket);
                    let (status, body) = if request.path == "/cli/token" {
                        (
                            200,
                            json!({"access_token":SECRET,"token_type":"Bearer"})
                                .to_string()
                                .into_bytes(),
                        )
                    } else {
                        handler(&request, &origin)
                    };
                    let etag = request.path.clone();
                    requests.lock().unwrap().push(request);
                    write!(socket, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nETag: \"etag-{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    socket.write_all(&body).unwrap();
                }
            })
        };
        Self {
            origin,
            requests,
            stop,
            worker: Some(worker),
            authorization: Arc::new(Mutex::new(None)),
        }
    }
}

#[derive(Default)]
struct Seen {
    open: usize,
    peak: usize,
    paths: Vec<String>,
}
/// Uploads a concurrent storage stub is answering: how many are open now, the
/// most that were open together, and every path that has arrived.
#[derive(Default)]
struct Flights {
    seen: Mutex<Seen>,
    changed: Condvar,
}
impl Flights {
    /// Keeps the calling upload open until `ready`. Gives up after five
    /// seconds, so a CLI that never overlaps uploads fails instead of hanging.
    fn hold(&self, ready: impl Fn(&Seen) -> bool) {
        let seen = self.seen.lock().unwrap();
        drop(
            self.changed
                .wait_timeout_while(seen, Duration::from_secs(5), |seen| !ready(seen))
                .unwrap(),
        );
    }
    fn peak(&self) -> usize {
        self.seen.lock().unwrap().peak
    }
}

impl Server {
    /// Storage that answers each connection on its own thread, so uploads can
    /// overlap. `Server::fixture` answers one request at a time.
    fn storage(
        flights: Arc<Flights>,
        handler: impl Fn(&Request, &Flights) -> u16 + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);
        let worker = {
            let requests = requests.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                let mut connections = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(socket) => socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(e) => panic!("accept: {e}"),
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(60)))
                        .unwrap();
                    let requests = requests.clone();
                    let flights = flights.clone();
                    let handler = handler.clone();
                    connections.push(thread::spawn(move || {
                        let request = read_request(&socket);
                        {
                            let mut seen = flights.seen.lock().unwrap();
                            seen.open += 1;
                            seen.peak = seen.peak.max(seen.open);
                            seen.paths.push(request.path.clone());
                        }
                        flights.changed.notify_all();
                        let status = handler(&request, &flights);
                        // Closed before the answer, so the count never
                        // exceeds what the CLI still has in flight.
                        flights.seen.lock().unwrap().open -= 1;
                        let response = format!(
                            "HTTP/1.1 {status} Test\r\nETag: \"etag-{}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            request.path
                        );
                        requests.lock().unwrap().push(request);
                        // A failed send exits while its other uploads are open.
                        let _ = socket.write_all(response.as_bytes());
                    }));
                }
                for connection in connections {
                    connection.join().unwrap();
                }
            })
        };
        Self {
            origin,
            requests,
            stop,
            worker: Some(worker),
            authorization: Arc::new(Mutex::new(None)),
        }
    }
}

/// App that mints the given slots for one package and accepts its submit.
fn package_app(slots: Value) -> Server {
    Server::fixture(move |request, _| {
        assert_eq!(request.method, "POST");
        let body = match request.path.as_str() {
            "/v1/packages" => json!({"package":{"id":"PKG-0001"},"slots":slots}),
            "/v1/packages/PKG-0001/submit" => {
                json!({"package":{"id":"PKG-0001","state":"available"}})
            }
            path => panic!("unexpected {path}"),
        };
        (201, body.to_string().into_bytes())
    })
}

/// A slot uploaded with one PUT of `length` bytes to `origin`.
fn single(origin: &str, name: &str, length: usize) -> Value {
    json!({"kind":"single","url":format!("{origin}/{name}"),"headers":{
        "Content-Type":"application/octet-stream","Content-Length":length.to_string()}})
}

/// Every upload storage received, as (path, body), in path order.
fn puts(storage: &Server) -> Vec<(String, String)> {
    let mut puts: Vec<_> = storage
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| (r.path.clone(), r.body.clone()))
        .collect();
    puts.sort();
    puts
}

fn fixture_login(sandbox: &Sandbox, server: &Server) {
    let mut login = Login::start(sandbox, server, true);
    login.paste();
    login.finish(true);
}

fn receive_fixture(mode: &str, package_id: bool) {
    let sandbox = Sandbox::new();
    let first_completed = Arc::new(AtomicBool::new(false));
    let completed = first_completed.clone();
    let mode_for_storage = mode.to_owned();
    let storage = Server::fixture(move |request, _| {
        assert_eq!(request.method, "GET");
        assert!(!request.headers.contains_key("authorization"));
        assert!(!request.headers.contains_key("idempotency-key"));
        if request.path.starts_with("/one?") {
            completed.store(true, Ordering::SeqCst);
            return (200, b"first".to_vec());
        }
        assert!(completed.load(Ordering::SeqCst));
        if request.path.contains("original-storage-secret") {
            return (403, b"expired original capability".to_vec());
        }
        if mode_for_storage == "partial" {
            return (200, b"x".to_vec());
        }
        if mode_for_storage == "denied" {
            return (403, b"storage-secret must never be printed".to_vec());
        }
        (
            200,
            if request.path.starts_with("/two?") {
                b"second".to_vec()
            } else {
                b"third".to_vec()
            },
        )
    });
    let storage_origin = storage.origin.clone();
    let mut grants = 0;
    let mut resolves = 0;
    let mode_for_app = mode.to_owned();
    let app = Server::fixture(move |request, origin| {
        if request.path == "/v1/packages/PKG-0001/downloads" {
            assert_eq!(request.method, "POST");
            assert_eq!(request.headers["authorization"], format!("Bearer {SECRET}"));
            assert!(request.headers.contains_key("idempotency-key"));
            assert_eq!(
                serde_json::from_str::<Value>(&request.body).unwrap(),
                json!({"ttl":3600})
            );
            grants += 1;
            return (
                201,
                json!({"grant":{"url":format!("{origin}/d/grant-secret-{grants}")}})
                    .to_string()
                    .into_bytes(),
            );
        }
        assert!(request.path.starts_with("/d/"));
        assert_eq!(request.method, "GET");
        assert!(!request.headers.contains_key("authorization"));
        assert!(!request.headers.contains_key("idempotency-key"));
        resolves += 1;
        if first_completed.load(Ordering::SeqCst) && mode_for_app == "expired" {
            return (404, b"expired grant-secret".to_vec());
        }
        let signature = if resolves == 1 {
            "original-storage-secret"
        } else {
            "fresh-storage-secret"
        };
        let mut value = json!({"package":{"id":"PKG-0001"},"files":[
            {"name":"one.txt","byte_size":5,"url":format!("{storage_origin}/one?signature={signature}")},
            {"name":"two.txt","byte_size":6,"url":format!("{storage_origin}/two?signature={signature}")},
            {"name":"three.txt","byte_size":5,"url":format!("{storage_origin}/three?signature={signature}")}
        ]});
        if resolves > 1 {
            match mode_for_app.as_str() {
                "name" => value["files"][1]["name"] = json!("renamed.txt"),
                "size" => value["files"][1]["byte_size"] = json!(7),
                "object" => {
                    value["files"][1]["url"] = json!(format!(
                        "{storage_origin}/replacement?signature={signature}"
                    ))
                }
                "origin" => {
                    value["files"][1]["url"] =
                        json!("https://other-storage.example.test/two?secret")
                }
                "package" => value["package"]["id"] = json!("PKG-0002"),
                "order" => value["files"].as_array_mut().unwrap().swap(1, 2),
                _ => (),
            }
        }
        (200, value.to_string().into_bytes())
    });
    fixture_login(&sandbox, &app);
    let downloads = sandbox.0.join("downloads");
    fs::create_dir(&downloads).unwrap();
    let input = if package_id {
        "PKG-0001".to_owned()
    } else {
        format!("{}/d/pasted-grant-secret", app.origin)
    };
    let text = output(
        sandbox
            .command(&app.origin)
            .args(["receive", &input, "--output", downloads.to_str().unwrap()])
            .output()
            .unwrap(),
        mode == "normal",
    );
    for secret in ["grant-secret", "storage-secret", &storage.origin] {
        assert!(!text.contains(secret), "leaked capability: {text}");
    }
    assert_eq!(fs::read(downloads.join("one.txt")).unwrap(), b"first");
    let requests = app.requests.lock().unwrap();
    let mutations: Vec<_> = requests
        .iter()
        .filter(|r| r.path.ends_with("/downloads"))
        .collect();
    let resolutions: Vec<_> = requests
        .iter()
        .filter(|r| r.path.starts_with("/d/"))
        .collect();
    if mode == "normal" {
        assert_eq!(fs::read(downloads.join("two.txt")).unwrap(), b"second");
        assert_eq!(fs::read(downloads.join("three.txt")).unwrap(), b"third");
        assert!(text.contains("Downloaded 3 file(s)"));
        assert_eq!(resolutions.len(), 3);
        assert_eq!(mutations.len(), if package_id { 3 } else { 0 });
        if package_id {
            assert_eq!(
                mutations
                    .iter()
                    .map(|r| &r.headers["idempotency-key"])
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                3
            );
            assert_eq!(
                resolutions
                    .iter()
                    .map(|r| &r.path)
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                3
            );
        }
        assert_eq!(storage.requests.lock().unwrap().len(), 3);
    } else {
        assert!(text.contains("Not fetched: two.txt, three.txt"), "{text}");
        assert!(text.contains("Completed downloads kept: 1"), "{text}");
        assert_eq!(fs::read_dir(&downloads).unwrap().count(), 1);
        assert_eq!(resolutions.len(), 2);
        assert_eq!(mutations.len(), if package_id { 2 } else { 0 });
        assert!(
            text.contains(match mode {
                "expired" => "HTTP 404",
                "partial" => "size mismatch",
                "denied" => "HTTP 403",
                _ => "Package contents changed",
            }),
            "{text}"
        );
        assert_eq!(
            storage.requests.lock().unwrap().len(),
            if matches!(mode, "partial" | "denied") {
                2
            } else {
                1
            }
        );
    }
}

#[test]
fn receive_package_refreshes_one_hour_grants_after_earlier_downloads_expire_urls() {
    receive_fixture("normal", true);
}
#[test]
fn receive_existing_link_resolves_per_file_without_renewing_grant() {
    receive_fixture("normal", false);
}
#[test]
fn receive_expired_pasted_link_lists_unfetched_files_and_keeps_completed_downloads() {
    receive_fixture("expired", false);
}
#[test]
fn receive_partial_failure_cleans_partial_and_lists_all_remaining_files() {
    receive_fixture("partial", true);
    receive_fixture("denied", true);
}
#[test]
fn receive_refreshed_manifest_rejects_changed_file_identity_name_size_package_and_order() {
    for mode in ["name", "size", "object", "origin", "package", "order"] {
        receive_fixture(mode, true);
    }
}
#[test]
fn receive_keeps_names_that_are_spelled_with_joiners() {
    let names = [
        "گزارش\u{200c}ها.pdf",        // Persian "reports"
        "ශ්\u{200d}රී.pdf",             // Sinhala "Sri"
        "👨\u{200d}👩\u{200d}👧.jpg", // family emoji
    ];
    let sandbox = Sandbox::new();
    let storage = Server::fixture(|_, _| (200, b"bytes".to_vec()));
    let storage_origin = storage.origin.clone();
    let app = Server::fixture(move |_, _| {
        let files: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(index, name)| json!({"name":name,"byte_size":5,"url":format!("{storage_origin}/{index}")}))
            .collect();
        (
            200,
            json!({"package":{"id":"PKG-0001"},"files":files})
                .to_string()
                .into_bytes(),
        )
    });
    fixture_login(&sandbox, &app);
    let downloads = sandbox.0.join("downloads");
    fs::create_dir(&downloads).unwrap();
    let text = output(
        sandbox
            .command(&app.origin)
            .args([
                "receive",
                &format!("{}/d/fixture", app.origin),
                "--output",
                downloads.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
        true,
    );
    assert!(text.contains("Downloaded 3 file(s)"), "{text}");
    for name in names {
        assert_eq!(fs::read(downloads.join(name)).unwrap(), b"bytes");
    }
}
#[test]
fn send_duplicate_basenames_including_case_variants_do_not_mutate_remote_state() {
    let sandbox = Sandbox::new();
    let server = Server::fixture(|_, _| (400, b"must not mutate".to_vec()));
    fixture_login(&sandbox, &server);
    let left = sandbox.0.join("left");
    let right = sandbox.0.join("right");
    fs::create_dir(&left).unwrap();
    fs::create_dir(&right).unwrap();
    let first = left.join("file.txt");
    fs::write(&first, b"first").unwrap();
    for name in ["file.txt", "FILE.txt"] {
        let second = right.join(name);
        fs::write(&second, b"second").unwrap();
        let text = output(
            sandbox
                .command(&server.origin)
                .arg("send")
                .arg(&first)
                .arg(&second)
                .output()
                .unwrap(),
            false,
        );
        assert!(text.contains("Two files have the same name"), "{text}");
        assert_eq!(
            server.requests.lock().unwrap().len(),
            1,
            "duplicate send must not make any HTTP request after login"
        );
        fs::remove_file(second).unwrap();
    }
}

#[test]
fn send_remints_remaining_parts_when_a_slow_refresh_returns_aged_urls() {
    let sandbox = Sandbox::new();
    let storage = Server::storage(Arc::default(), |request, _| {
        assert_eq!(request.method, "PUT");
        assert!(!request.headers.contains_key("authorization"));
        if request.path.ends_with("signature=created") {
            // Parts 1 to 4 start together and fill every stream. Outlive half
            // of the 2-second signed lifetime before part 5 can start.
            thread::sleep(Duration::from_millis(1100));
        }
        200
    });
    let storage_origin = storage.origin.clone();
    let urls = move |numbers: &[u64], signature: &str| -> Vec<String> {
        numbers
            .iter()
            .map(|n| format!("{storage_origin}/part-{n}?X-Amz-Expires=2&signature={signature}"))
            .collect()
    };
    let mut refreshes = 0;
    let app = Server::fixture(move |request, _| {
        assert_eq!(request.method, "POST");
        let body = match request.path.as_str() {
            "/v1/packages" => json!({"package":{"id":"PKG-0001"},"slots":[{"id":7,"upload":{
                "kind":"multipart","upload_id":"session-1","part_size":1,
                "part_urls":urls(&[1, 2, 3, 4, 5], "created")}}]}),
            "/v1/file_slots/7/multipart_part_urls" => {
                refreshes += 1;
                if refreshes == 1 {
                    // A slow (or replayed) refresh already spent half its lifetime.
                    thread::sleep(Duration::from_millis(1100));
                }
                let parts: Vec<Value> = urls(&[5], &format!("refresh-{refreshes}"))
                    .into_iter()
                    .map(|url| json!({"part_number":5,"url":url}))
                    .collect();
                json!({"upload_id":"session-1","part_urls":parts})
            }
            "/v1/packages/PKG-0001/submit" => {
                json!({"package":{"id":"PKG-0001","state":"available"}})
            }
            path => panic!("unexpected {path}"),
        };
        (201, body.to_string().into_bytes())
    });
    fixture_login(&sandbox, &app);
    let file = sandbox.0.join("large.bin");
    fs::write(&file, b"abcde").unwrap();
    let text = output(
        sandbox
            .command(&app.origin)
            .arg("send")
            .arg(&file)
            .output()
            .unwrap(),
        true,
    );
    assert!(!text.contains("signature="), "leaked capability: {text}");
    let expected: Vec<_> = [
        (1, "created", "a"),
        (2, "created", "b"),
        (3, "created", "c"),
        (4, "created", "d"),
        (5, "refresh-2", "e"),
    ]
    .map(|(number, signature, body)| {
        (
            format!("/part-{number}?X-Amz-Expires=2&signature={signature}"),
            body.to_owned(),
        )
    })
    .into();
    assert_eq!(puts(&storage), expected);
    let requests = app.requests.lock().unwrap();
    let refreshes: Vec<_> = requests
        .iter()
        .filter(|r| r.path.ends_with("/multipart_part_urls"))
        .collect();
    assert_eq!(refreshes.len(), 2);
    assert_ne!(
        refreshes[0].headers["idempotency-key"],
        refreshes[1].headers["idempotency-key"]
    );
    for refresh in &refreshes {
        assert_eq!(
            serde_json::from_str::<Value>(&refresh.body).unwrap(),
            json!({"part_numbers":[5]})
        );
    }
    let submit = requests.last().unwrap();
    assert_eq!(submit.path, "/v1/packages/PKG-0001/submit");
    assert_eq!(
        serde_json::from_str::<Value>(&submit.body).unwrap(),
        json!({"completions":[{"slot_id":7,"upload_id":"session-1","parts":expected
            .iter()
            .zip(1..)
            .map(|((path, _), number)| json!({"part_number":number,"etag":format!("\"etag-{path}\"")}))
            .collect::<Vec<_>>()}]})
    );
}

#[test]
fn send_keeps_four_parts_of_one_file_in_flight_and_completes_them_in_part_order() {
    let sandbox = Sandbox::new();
    let flights = Arc::new(Flights::default());
    let storage = Server::storage(flights.clone(), |request, flights| {
        assert_eq!(request.method, "PUT");
        assert!(!request.headers.contains_key("authorization"));
        flights.hold(|seen| seen.peak >= 4);
        if request.path.starts_with("/part-1?") {
            // Part 1 finishes after part 5 has started, so parts finish in a
            // different order than their part numbers.
            flights.hold(|seen| seen.paths.iter().any(|path| path.starts_with("/part-5?")));
        }
        200
    });
    let part_urls: Vec<String> = (1..=5)
        .map(|n| format!("{}/part-{n}?X-Amz-Expires=900", storage.origin))
        .collect();
    let app = package_app(json!([{"id":7,"upload":{
        "kind":"multipart","upload_id":"session-1","part_size":20000,"part_urls":part_urls}}]));
    fixture_login(&sandbox, &app);
    let file = sandbox.0.join("large.bin");
    // Four full parts and a half one. The CLI reads 8 KiB at a time, so each
    // part takes several reads of the file its part shares, and no eight
    // bytes of the file repeat: bytes read for another part would show.
    let content: String = (0..11_250).map(|line| format!("{line:07}\n")).collect();
    fs::write(&file, &content).unwrap();
    output(
        sandbox
            .command(&app.origin)
            .arg("send")
            .arg(&file)
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(flights.peak(), 4, "parts in flight at the same time");
    let expected: Vec<_> = content
        .as_bytes()
        .chunks(20_000)
        .zip(1..)
        .map(|(body, number)| {
            (
                format!("/part-{number}?X-Amz-Expires=900"),
                String::from_utf8(body.to_vec()).unwrap(),
            )
        })
        .collect();
    assert!(
        puts(&storage) == expected,
        "each part carries its own bytes"
    );
    let requests = app.requests.lock().unwrap();
    let submit = requests.last().unwrap();
    assert_eq!(submit.path, "/v1/packages/PKG-0001/submit");
    assert_eq!(
        serde_json::from_str::<Value>(&submit.body).unwrap(),
        json!({"completions":[{"slot_id":7,"upload_id":"session-1","parts":expected
            .iter()
            .zip(1..)
            .map(|((path, _), number)| json!({"part_number":number,"etag":format!("\"etag-{path}\"")}))
            .collect::<Vec<_>>()}]})
    );
}

#[test]
fn send_keeps_four_files_in_flight_at_the_same_time() {
    let sandbox = Sandbox::new();
    let flights = Arc::new(Flights::default());
    let storage = Server::storage(flights.clone(), |request, flights| {
        assert_eq!(request.method, "PUT");
        assert!(!request.headers.contains_key("authorization"));
        // A fifth file in flight would raise the peak to five.
        flights.hold(|seen| seen.peak >= 4);
        200
    });
    let names = ["one", "two", "three", "four", "five"];
    let app = package_app(
        names
            .iter()
            .zip(7..)
            .map(|(name, id)| json!({"id":id,"upload":single(&storage.origin, name, name.len())}))
            .collect(),
    );
    fixture_login(&sandbox, &app);
    let files: Vec<PathBuf> = names
        .iter()
        .map(|name| {
            let path = sandbox.0.join(format!("{name}.txt"));
            fs::write(&path, name).unwrap();
            path
        })
        .collect();
    output(
        sandbox
            .command(&app.origin)
            .arg("send")
            .args(&files)
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(flights.peak(), 4, "files in flight at the same time");
    let mut expected: Vec<_> = names
        .iter()
        .map(|name| (format!("/{name}"), (*name).to_owned()))
        .collect();
    expected.sort();
    assert_eq!(puts(&storage), expected);
    let requests = app.requests.lock().unwrap();
    let submit = requests.last().unwrap();
    assert_eq!(submit.path, "/v1/packages/PKG-0001/submit");
    assert_eq!(
        serde_json::from_str::<Value>(&submit.body).unwrap(),
        json!({"completions":[]})
    );
}

#[test]
fn send_with_a_failed_part_exits_with_the_upload_error_and_never_completes() {
    let sandbox = Sandbox::new();
    let storage = Server::storage(Arc::default(), |request, flights| {
        // Both parts are in flight when part 2 is refused.
        flights.hold(|seen| seen.peak >= 2);
        if request.path.starts_with("/part-2?") {
            500
        } else {
            200
        }
    });
    let part_urls: Vec<String> = (1..=2)
        .map(|n| format!("{}/part-{n}?X-Amz-Expires=900", storage.origin))
        .collect();
    let app = package_app(json!([{"id":7,"upload":{
        "kind":"multipart","upload_id":"session-1","part_size":5,"part_urls":part_urls}}]));
    fixture_login(&sandbox, &app);
    let file = sandbox.0.join("large.bin");
    fs::write(&file, b"first2").unwrap();
    let sent = sandbox
        .command(&app.origin)
        .arg("send")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(sent.status.code(), Some(1), "{}", diagnostic(&sent));
    let text = output(sent, false);
    assert!(
        text.contains("Error: Storage upload rejected (HTTP 500); package remains pending"),
        "{text}"
    );
    let requests = app.requests.lock().unwrap();
    assert_eq!(
        requests.last().unwrap().path,
        "/v1/packages",
        "a failed part must not reach completion"
    );
}

#[test]
fn send_requests_nothing_more_once_a_part_has_failed() {
    let sandbox = Sandbox::new();
    let flights = Arc::new(Flights::default());
    let refreshing = Arc::new(AtomicBool::new(false));
    let storage = Server::storage(flights.clone(), {
        let refreshing = refreshing.clone();
        move |request, flights| {
            if request.path.starts_with("/part-1?") {
                // Outlive half of the 2-second signed lifetime, so part 5
                // needs fresh URLs when this part frees its stream.
                thread::sleep(Duration::from_millis(1100));
                return 200;
            }
            flights.hold(|_| refreshing.load(Ordering::SeqCst));
            if request.path.starts_with("/part-2?") {
                500
            } else {
                200
            }
        }
    });
    let part_urls: Vec<String> = (1..=5)
        .map(|n| format!("{}/part-{n}?X-Amz-Expires=2", storage.origin))
        .collect();
    let fresh = format!("{}/part-5?X-Amz-Expires=2", storage.origin);
    let app = Server::fixture(move |request, _| {
        let body = match request.path.as_str() {
            "/v1/packages" => json!({"package":{"id":"PKG-0001"},"slots":[{"id":7,"upload":{
                "kind":"multipart","upload_id":"session-1","part_size":1,
                "part_urls":part_urls}}]}),
            "/v1/file_slots/7/multipart_part_urls" => {
                {
                    let _seen = flights.seen.lock().unwrap();
                    refreshing.store(true, Ordering::SeqCst);
                }
                flights.changed.notify_all();
                // Part 2 is refused while these URLs are on their way, and
                // they arrive already due for another refresh.
                thread::sleep(Duration::from_millis(1100));
                json!({"upload_id":"session-1","part_urls":[{"part_number":5,"url":fresh}]})
            }
            path => panic!("unexpected {path}"),
        };
        (201, body.to_string().into_bytes())
    });
    fixture_login(&sandbox, &app);
    let file = sandbox.0.join("large.bin");
    fs::write(&file, b"abcde").unwrap();
    let sent = sandbox
        .command(&app.origin)
        .arg("send")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(sent.status.code(), Some(1), "{}", diagnostic(&sent));
    let text = output(sent, false);
    assert!(
        text.contains("Error: Storage upload rejected (HTTP 500); package remains pending"),
        "{text}"
    );
    let requests = app.requests.lock().unwrap();
    let paths: Vec<&str> = requests.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(
        paths[paths.len() - 2..],
        ["/v1/packages", "/v1/file_slots/7/multipart_part_urls"],
        "nothing is requested after a part has failed"
    );
}

#[test]
fn failed_part_is_reported_instead_of_a_failed_refresh_retry_prompt() {
    let sandbox = Sandbox::new();
    let flights = Arc::new(Flights::default());
    let refreshing = Arc::new(AtomicBool::new(false));
    let storage = Server::storage(flights.clone(), {
        let refreshing = refreshing.clone();
        move |request, flights| {
            if request.path.starts_with("/part-1?") {
                // Outlive half of the 2-second signed lifetime, so part 5
                // needs fresh URLs when this part frees its stream.
                thread::sleep(Duration::from_millis(1100));
                return 200;
            }
            flights.hold(|_| refreshing.load(Ordering::SeqCst));
            if request.path.starts_with("/part-2?") {
                500
            } else {
                200
            }
        }
    });
    let part_urls: Vec<String> = (1..=5)
        .map(|n| format!("{}/part-{n}?X-Amz-Expires=2", storage.origin))
        .collect();
    let app = Server::fixture(move |request, _| match request.path.as_str() {
        "/v1/packages" => {
            let body = json!({"package":{"id":"PKG-0001"},"slots":[{"id":7,"upload":{
                "kind":"multipart","upload_id":"session-1","part_size":1,
                "part_urls":part_urls}}]});
            (201, body.to_string().into_bytes())
        }
        "/v1/file_slots/7/multipart_part_urls" => {
            {
                let _seen = flights.seen.lock().unwrap();
                refreshing.store(true, Ordering::SeqCst);
            }
            flights.changed.notify_all();
            // Part 2 is refused while this request fails.
            thread::sleep(Duration::from_millis(1100));
            (500, Vec::new())
        }
        path => panic!("unexpected {path}"),
    });
    fixture_login(&sandbox, &app);
    let file = sandbox.0.join("large.bin");
    fs::write(&file, b"abcde").unwrap();
    // Standard input is closed, so a retry prompt ends the send at once.
    let sent = sandbox
        .command(&app.origin)
        .arg("send")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(sent.status.code(), Some(1), "{}", diagnostic(&sent));
    let text = output(sent, false);
    assert!(
        text.contains("Error: Storage upload rejected (HTTP 500); package remains pending"),
        "{text}"
    );
    assert!(!text.contains("Type retry"), "{text}");
}

#[cfg(unix)]
#[test]
fn send_ends_without_completing_when_stderr_closes_before_its_last_upload() {
    use std::{os::unix::process::CommandExt, time::Instant};
    let sandbox = Sandbox::new();
    let flights = Arc::new(Flights::default());
    let closed = Arc::new(AtomicBool::new(false));
    let storage = Server::storage(flights.clone(), {
        let closed = closed.clone();
        move |_, flights| {
            // The first four files stay in flight until stderr is closed.
            flights.hold(|_| closed.load(Ordering::SeqCst));
            200
        }
    });
    // The fifth file starts once stderr is closed, so reporting its progress
    // fails. Its storage never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_origin = format!("http://{}", silent.local_addr().unwrap());
    let names = ["one", "two", "three", "four", "five"];
    let app = package_app(
        names
            .iter()
            .zip(1..)
            .map(|(name, id)| {
                let origin = if id == 5 {
                    &silent_origin
                } else {
                    &storage.origin
                };
                json!({"id":id,"upload":single(origin, name, 1)})
            })
            .collect(),
    );
    fixture_login(&sandbox, &app);
    let files: Vec<PathBuf> = names
        .iter()
        .map(|name| {
            let path = sandbox.0.join(name);
            fs::write(&path, b"x").unwrap();
            path
        })
        .collect();
    // The shell owns the stderr pipe and its reader, which goes away when
    // told to. A pipe made here could stay open in the child of another test.
    let cli = sandbox.command(&app.origin);
    let go = sandbox.0.join("reader-go");
    let gone = sandbox.0.join("reader-gone");
    let exit = sandbox.0.join("exit");
    let mut send = Command::new("sh");
    send.arg("-c")
        .arg(
            r#"{ "$0" "$@" 2>&1 >/dev/null; echo $? > "$SEND_EXIT"; } |
                { until [ -e "$READER_GO" ]; do sleep 0.01; done; exec 0<&-; : > "$READER_GONE"; }"#,
        )
        .arg(cli.get_program())
        .args(cli.get_args())
        .arg("send")
        .args(&files)
        .env("READER_GO", &go)
        .env("READER_GONE", &gone)
        .env("SEND_EXIT", &exit)
        .stdin(Stdio::null())
        .process_group(0);
    for (name, value) in cli.get_envs() {
        match value {
            Some(value) => send.env(name, value),
            None => send.env_remove(name),
        };
    }
    let mut send = send.spawn().unwrap();
    flights.hold(|seen| seen.open == 4);
    assert_eq!(flights.peak(), 4, "files in flight before stderr closes");
    // As long as `Flights::hold` waits, so a send that waits forever fails here.
    let deadline = Instant::now() + Duration::from_secs(5);
    fs::write(go, "").unwrap();
    while !gone.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    {
        let _seen = flights.seen.lock().unwrap();
        closed.store(true, Ordering::SeqCst);
    }
    flights.changed.notify_all();
    while send.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            // The CLI is a grandchild: end the whole group.
            Command::new("kill")
                .args(["-KILL", "--", &format!("-{}", send.id())])
                .status()
                .unwrap();
            send.wait().unwrap();
            panic!("send kept waiting for an upload that had stopped");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(fs::read_to_string(exit).unwrap(), "0\n");
    assert_eq!(
        app.requests.lock().unwrap().last().unwrap().path,
        "/v1/packages",
        "a stopped upload must not reach completion"
    );
}

#[test]
fn send_progress_never_goes_back_and_ends_at_100_percent() {
    let sandbox = Sandbox::new();
    let storage = Server::storage(Arc::default(), |_, _| 200);
    let names = ["one", "two", "three", "four"];
    let app = package_app(
        names
            .iter()
            .zip(1..)
            .map(|(name, id)| json!({"id":id,"upload":single(&storage.origin, name, 102_400)}))
            .collect(),
    );
    fixture_login(&sandbox, &app);
    let files: Vec<PathBuf> = names
        .iter()
        .map(|name| {
            let path = sandbox.0.join(name);
            fs::write(&path, vec![b'x'; 102_400]).unwrap();
            path
        })
        .collect();
    // Four files report progress at once, and which report prints first is a
    // race. When each upload printed its own count, 25 of 200 such sends
    // printed a lower percentage after a higher one; 50 sends miss that about
    // once in 800 runs.
    for _ in 0..50 {
        let text = output(
            sandbox
                .command(&app.origin)
                .arg("send")
                .args(&files)
                .output()
                .unwrap(),
            true,
        );
        let percents: Vec<u64> = text
            .split("\rTransfer ")
            .skip(1)
            .map(|line| line.split('%').next().unwrap().parse().unwrap())
            .collect();
        assert!(percents.is_sorted(), "progress went back: {percents:?}");
        assert!(
            text.ends_with("\rTransfer 100% (409600/409600)\n"),
            "{text}"
        );
    }
}

#[test]
fn failed_send_prints_no_progress_after_its_error() {
    let sandbox = Sandbox::new();
    // Storage refuses the fourth file once it has read 64 KiB of each of the
    // other three, and goes on reading those, so they are streaming and
    // reporting progress when the send fails. Before the progress line closed
    // with the send, 99 of 100 such sends printed progress after its end.
    let flights = Arc::new(Flights::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn({
        let flights = flights.clone();
        move || {
            for socket in listener.incoming().take(4) {
                let flights = flights.clone();
                thread::spawn(move || {
                    let mut socket = socket.unwrap();
                    let mut reader = BufReader::new(socket.try_clone().unwrap());
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let path = line.split_whitespace().nth(1).unwrap().to_owned();
                    while line != "\r\n" {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                    }
                    if path == "/four" {
                        flights.hold(|seen| seen.paths.len() == 3);
                        socket
                            .write_all(b"HTTP/1.1 500 Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .unwrap();
                    } else {
                        reader.read_exact(&mut [0; 65_536]).unwrap();
                        flights.seen.lock().unwrap().paths.push(path);
                        flights.changed.notify_all();
                        // The send ends with this upload unfinished.
                        let _ = std::io::copy(&mut reader, &mut std::io::sink());
                    }
                });
            }
        }
    });
    let sizes = [
        ("one", 1_048_576),
        ("two", 1_048_576),
        ("three", 1_048_576),
        ("four", 1),
    ];
    let app = package_app(
        sizes
            .iter()
            .zip(1..)
            .map(|((name, size), id)| json!({"id":id,"upload":single(&origin, name, *size)}))
            .collect(),
    );
    fixture_login(&sandbox, &app);
    let files: Vec<PathBuf> = sizes
        .iter()
        .map(|(name, size)| {
            let path = sandbox.0.join(name);
            fs::write(&path, vec![b'x'; *size]).unwrap();
            path
        })
        .collect();
    // The storage above never answers three of these uploads, so a send that
    // waited for them would hang the test run: bound the wait on the process.
    let mut send = sandbox
        .command(&app.origin)
        .arg("send")
        .args(&files)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Read as it runs, so a full progress pipe cannot stall the send.
    let mut stderr = send.stderr.take().unwrap();
    let stderr = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while send.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            send.kill().unwrap();
            send.wait().unwrap();
            panic!("send kept waiting for uploads after one had failed");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut sent = send.wait_with_output().unwrap();
    sent.stderr = stderr.join().unwrap();
    assert_eq!(sent.status.code(), Some(1), "{}", diagnostic(&sent));
    let text = output(sent, false);
    assert_eq!(
        flights.seen.lock().unwrap().paths.len(),
        3,
        "uploads streaming when the send failed"
    );
    assert!(
        text.ends_with("\nError: Storage upload rejected (HTTP 500); package remains pending\n"),
        "{text:?}"
    );
}

#[test]
fn loopback_waits_for_complete_headers_and_rejects_body_framing_before_approval() {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let mut login = Login::start(&sandbox, &server, false);
    let query = pairs(login.authorization.query().unwrap());
    let redirect = Url::parse(&query["redirect_uri"]).unwrap();
    let address = format!("127.0.0.1:{}", redirect.port().unwrap());
    let mut socket = TcpStream::connect(&address).unwrap();
    socket
        .write_all(b"GET /callback?state=wrong&error=access_denied HTTP/1.1\r\n")
        .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let early = socket.read(&mut [0; 1]);
    if !early.as_ref().is_err_and(|e| {
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    }) {
        login.child.kill().unwrap();
        login.child.wait().unwrap();
        panic!("callback replied before HTTP headers were complete: {early:?}");
    }
    socket.write_all(b"Host: 127.0.0.1\r\n\r\n").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut reply = String::new();
    socket.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 400"));
    assert!(reply.ends_with("Invalid login callback."));
    for framing in ["Content-Length: 1\r\n", "Transfer-Encoding: chunked\r\n"] {
        let mut socket = TcpStream::connect(&address).unwrap();
        write!(
            socket,
            "GET /callback?state={}&code={CODE} HTTP/1.1\r\nHost: 127.0.0.1\r\n{framing}\r\n",
            query["state"]
        )
        .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        assert!(server.requests.lock().unwrap().is_empty());
    }
    assert_eq!(callback(&login, Some(&query["state"]), true, None), 200);
    login.finish(true);
}

#[cfg(windows)]
#[test]
fn windows_new_secret_storage_has_current_sid_owner_only_acl_and_unsafe_existing_storage_is_refused()
 {
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    fixture_login(&sandbox, &server);
    let secret_file = sandbox.credentials().join("webhook-secret");
    output(
        sandbox
            .command(&server.origin)
            .args([
                "webhook",
                "add",
                "https://hooks.example.test/cli",
                "--secret-file",
            ])
            .arg(&secret_file)
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(
        fs::read_to_string(&secret_file).unwrap(),
        "whsec_savedOnlyToPrivateFile"
    );
    let identity = output(sandbox.run(&server.origin, "whoami"), true);
    assert!(identity.contains("CLI Acceptance"));
    let script = r#"
$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
foreach ($path in @($env:TEST_DIRECTORY, $env:TEST_CREDENTIAL, $env:TEST_WEBHOOK)) {
    $item = if ([System.IO.Directory]::Exists($path)) { [System.IO.DirectoryInfo]::new($path) } else { [System.IO.FileInfo]::new($path) }
    $acl = $item.GetAccessControl()
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) { throw 'Wrong owner' }
    if (-not $acl.AreAccessRulesProtected) { throw 'Unprotected DACL' }
    $allows = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object AccessControlType -eq 'Allow')
    if ($allows.Count -eq 0) { throw 'No user access' }
    foreach ($rule in $allows) {
        if ($rule.IdentityReference.Value -ne $sid.Value) { throw 'Other user access' }
        if ($rule.IsInherited -or $rule.FileSystemRights -ne 'FullControl') { throw 'Wrong user access' }
    }
}
# Deliberately expose this disposable file, never a personal credential.
$credential = [System.IO.FileInfo]::new($env:TEST_CREDENTIAL)
$acl = $credential.GetAccessControl()
$everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($everyone, 'Read', 'Allow'))
$credential.SetAccessControl($acl)
"#;
    let credential = sandbox
        .files()
        .into_iter()
        .find(|path| path.extension().is_some_and(|e| e == "key"))
        .unwrap();
    let checked = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("TEST_DIRECTORY", sandbox.credentials())
        .env("TEST_CREDENTIAL", &credential)
        .env("TEST_WEBHOOK", &secret_file)
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let text = output(sandbox.run(&server.origin, "whoami"), false);
    assert!(
        text.contains(
            "accessible only to the current Windows user (Windows ACL verify: other-user-allow)"
        ),
        "{text}"
    );
    assert!(!text.contains(&sandbox.0.to_string_lossy().to_string()));
    assert!(!text.contains("FILERELAY_ACL_PATH"));
    assert!(!text.contains("System.Security"));
    assert!(!text.contains("S-1-"));
    assert_eq!(fs::read_to_string(&credential).unwrap(), SECRET);
    let verify = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; $acl = ([System.IO.FileInfo]::new($env:TEST_CREDENTIAL)).GetAccessControl(); if (-not ($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' -and $_.AccessControlType -eq 'Allow' })) { exit 1 }"])
        .env("TEST_CREDENTIAL", &credential).output().unwrap();
    assert!(
        verify.status.success(),
        "unsafe existing ACL must not be silently repaired"
    );
    output(sandbox.run(&server.origin, "logout"), true);
    assert!(!credential.exists());
    assert!(secret_file.exists());
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}

/// App whose API answers with each status in turn, then keeps the last one.
fn status_app(statuses: &'static [u16]) -> Server {
    let mut call = 0;
    Server::fixture(move |request, origin| {
        let status = statuses[call.min(statuses.len() - 1)];
        call += 1;
        let body = json!({"id":1,"url":format!("{origin}/u/x"),"packages":[]});
        assert!(request.headers["user-agent"].starts_with("filerelay-cli/"));
        (status, body.to_string().into_bytes())
    })
}

fn run_with_input(mut command: Command, input: &str, success: bool) -> String {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The CLI may exit before it reads its input.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    output(child.wait_with_output().unwrap(), success)
}

#[test]
fn version_prints_the_package_version() {
    let sandbox = Sandbox::new();
    let text = output(sandbox.run("https://unused.invalid", "--version"), true);
    assert_eq!(
        text.trim(),
        concat!("filerelay ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unsettled_mutation_retries_and_reads_never_claim_a_change() {
    for (statuses, args, input, success, expected) in [
        (
            &[503, 429, 409, 201][..],
            ["request", "create"],
            "retry\nretry\nretry\n",
            true,
            "/u/x",
        ),
        (
            &[503, 403],
            ["request", "create"],
            "retry\n",
            false,
            "HTTP 403) after an unknown outcome",
        ),
        // Refused outright: nothing happened, so there is nothing to retry.
        (
            &[409],
            ["request", "create"],
            "retry\n",
            false,
            "rejected (HTTP 409).",
        ),
        (&[503], ["package", "list"], "", false, "Error: Stopped.\n"),
    ] {
        let sandbox = Sandbox::new();
        let server = status_app(statuses);
        fixture_login(&sandbox, &server);
        let mut command = sandbox.command(&server.origin);
        command.args(args);
        let text = run_with_input(command, input, success);
        assert!(text.contains(expected), "{text}");
        if args[0] == "package" {
            assert!(
                !text.contains("outcome") && !text.contains("change"),
                "{text}"
            );
        }
        let requests = server.requests.lock().unwrap();
        let calls: Vec<_> = requests
            .iter()
            .filter(|r| r.path.starts_with("/v1/"))
            .collect();
        assert_eq!(calls.len(), statuses.len());
        assert!(calls.iter().all(|call| {
            call.headers.get("idempotency-key") == calls[0].headers.get("idempotency-key")
        }));
    }
}

#[test]
fn webhook_add_releases_its_secret_file_only_when_registration_was_refused() {
    for (statuses, input, kept) in [
        (&[422][..], "", false),
        (&[503], "", true),
        (&[503, 403], "retry\n", true),
    ] {
        let sandbox = Sandbox::new();
        let server = status_app(statuses);
        fixture_login(&sandbox, &server);
        let secret = sandbox.credentials().join("webhook-secret");
        let mut command = sandbox.command(&server.origin);
        command
            .args(["webhook", "add", "https://hooks.example.test/x"])
            .arg("--secret-file")
            .arg(&secret);
        run_with_input(command, input, false);
        assert_eq!(secret.exists(), kept, "{statuses:?}");
    }
}

fn download_app(storage: &str, size: usize) -> Server {
    let url = format!("{storage}/file?signature=x");
    Server::fixture(move |request, _| {
        assert!(!request.headers.contains_key("authorization"));
        let body = json!({"package":{"id":"PKG-0001"},
            "files":[{"name":"file.bin","byte_size":size,"url":url}]});
        (200, body.to_string().into_bytes())
    })
}

#[test]
fn receive_link_needs_no_login_and_an_interrupted_download_can_run_again() {
    let sandbox = Sandbox::new();
    let downloads = sandbox.0.join("downloads");
    fs::create_dir(&downloads).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let app = download_app(&format!("http://{}", listener.local_addr().unwrap()), 6);
    let receive = || {
        let mut command = sandbox.command(&app.origin);
        command
            .args(["receive", &format!("{}/d/grant", app.origin), "--output"])
            .arg(&downloads)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command.spawn().unwrap()
    };
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n";

    let mut child = receive();
    let (mut socket, _) = listener.accept().unwrap();
    read_request(&socket);
    socket.write_all(head).unwrap();
    socket.write_all(b"abc").unwrap();
    // The first progress output shows that partial bytes have arrived.
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut [0; 9])
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!downloads.join("file.bin").exists());

    let child = receive();
    let (mut socket, _) = listener.accept().unwrap();
    read_request(&socket);
    socket.write_all(head).unwrap();
    socket.write_all(b"abcdef").unwrap();
    output(child.wait_with_output().unwrap(), true);
    assert_eq!(fs::read(downloads.join("file.bin")).unwrap(), b"abcdef");
    assert!(sandbox.files().is_empty());
}

#[test]
fn receive_never_replaces_a_file_that_appears_during_the_download() {
    let sandbox = Sandbox::new();
    let downloads = sandbox.0.join("downloads");
    fs::create_dir(&downloads).unwrap();
    let target = downloads.join("file.bin");
    let storage = {
        let target = target.clone();
        Server::fixture(move |_, _| {
            fs::write(&target, "mine").unwrap();
            (200, b"theirs".to_vec())
        })
    };
    let app = download_app(&storage.origin, 6);
    let text = output(
        sandbox
            .command(&app.origin)
            .args(["receive", &format!("{}/d/grant", app.origin), "--output"])
            .arg(&downloads)
            .output()
            .unwrap(),
        false,
    );
    assert!(text.contains("nothing was overwritten"), "{text}");
    assert_eq!(fs::read(&target).unwrap(), b"mine");
    assert_eq!(fs::read_dir(&downloads).unwrap().count(), 1);
}

#[test]
fn send_starts_single_uploads_before_parts_and_stops_on_an_expired_link() {
    for expired in [false, true] {
        let sandbox = Sandbox::new();
        let flights = Arc::new(Flights::default());
        let storage = Server::storage(flights.clone(), |_, flights| {
            flights.hold(|seen| seen.paths.len() >= 4);
            200
        });
        let lifetime = if expired { 0 } else { 900 };
        let parts: Vec<_> = (1..=5)
            .map(|n| format!("{}/part-{n}?X-Amz-Expires=900", storage.origin))
            .collect();
        let app = package_app(json!([
            {"id":1,"upload":{"kind":"multipart","upload_id":"u","part_size":1,"part_urls":parts}},
            {"id":2,"upload":single(&storage.origin, &format!("small?X-Amz-Expires={lifetime}"), 5)}
        ]));
        fixture_login(&sandbox, &app);
        let mut command = sandbox.command(&app.origin);
        command.arg("send");
        for name in ["large", "small"] {
            fs::write(sandbox.0.join(name), "12345").unwrap();
            command.arg(sandbox.0.join(name));
        }
        let text = output(command.output().unwrap(), !expired);
        let seen = flights.seen.lock().unwrap();
        if expired {
            assert!(text.contains("An upload link expired"), "{text}");
            assert!(seen.paths.is_empty());
        } else {
            assert!(
                seen.paths[..4]
                    .iter()
                    .any(|path| path.starts_with("/small")),
                "{:?}",
                seen.paths
            );
        }
    }
}

// Without a session bus there is no OS store, as on a headless server.
#[cfg(target_os = "linux")]
#[test]
fn headless_logout_succeeds_when_the_login_was_in_the_private_file() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let server = Server::new(200, "normal");
    let headless = || {
        let mut command = sandbox.command(&server.origin);
        command
            .env_remove("FILERELAY_CREDENTIAL_DIR")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .env("HOME", &sandbox.0);
        command
    };
    let mut login = Login::start_command(headless(), &server, true);
    login.paste();
    login.finish(true);
    let directory = sandbox.0.join(".filerelay/credentials");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    let text = output(headless().arg("logout").output().unwrap(), true);
    assert!(text.contains("Removed the local credential file"), "{text}");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

    // With no credential file, its directory's mode is not the problem.
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    let text = output(headless().arg("logout").output().unwrap(), false);
    assert!(text.contains("could not confirm logout"), "{text}");
}
