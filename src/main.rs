mod commands;
mod credentials;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{self, BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, String>;
const CLIENT_ID: &str = "filerelay-cli";
pub const USER_AGENT: &str = concat!("filerelay-cli/", env!("CARGO_PKG_VERSION"));
// Matches CliAuthorization::CONSENT_TTL.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);
const LOGIN_TIMEOUT_ERROR: &str = "Login timed out. Run filerelay login again.";
const HELP: &str = "FileRelay CLI\n\nUsage: filerelay [--server ORIGIN] login [--no-browser]\n       filerelay [--server ORIGIN] whoami\n       filerelay [--server ORIGIN] logout\n       filerelay --version\n\nServer defaults to https://www.filerelay.ai; FILERELAY_SERVER also sets it.\nHTTPS is required except http://127.0.0.1:<port> for local tests.\nLogin opens your browser; --no-browser prints the URL and accepts an approval code.\nCompare the terminal match code with the browser before approving.\nCredentials are isolated by origin and stored in the OS credential store.\nIf unavailable, a private file under your home directory is used with a warning.\nFILERELAY_CREDENTIAL_DIR selects private file storage explicitly (also for tests).\nLogout only removes the local credential. Revoke the key in Settings to disable it.\n";

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let mut server =
        env::var("FILERELAY_SERVER").unwrap_or_else(|_| "https://www.filerelay.ai".to_owned());
    let mut action = None;
    let mut paste = false;
    let mut command_args = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" => server = args.next().ok_or("--server requires an origin")?,
            "--no-browser" => paste = true,
            "--help" | "-h" => {
                print!("{HELP}{}", commands::HELP);
                return Ok(());
            }
            "--version" | "-V" if action.is_none() => {
                println!("filerelay {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ if action.is_none() && !arg.starts_with('-') => action = Some(arg),
            _ if action.is_some() => command_args.push(arg),
            _ => return Err("Invalid arguments. Use --help.".into()),
        }
    }
    let action = action.ok_or("Choose a command. Use --help.")?;
    if matches!(action.as_str(), "login" | "logout" | "whoami") && !command_args.is_empty() {
        return Err("Invalid arguments. Use --help.".into());
    }
    if paste && action != "login" {
        return Err("--no-browser is only valid for login".into());
    }
    let origin = service_origin(&server)?;
    let store = credentials::Store::new(&origin)?;
    // Never follow a redirect carrying a bearer or an authorization code.
    let client = Client::builder()
        .user_agent(USER_AGENT)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| "Could not initialize HTTPS client")?;
    match action.as_str() {
        "login" => login(&client, &origin, &store, paste),
        "whoami" => whoami(&client, &origin, &store),
        "logout" => {
            store.delete()?;
            println!("Logged out locally. Revoke the key in Settings to disable it.");
            Ok(())
        }
        _ => commands::run(&client, &origin, &store, &action, &command_args),
    }
}

fn service_origin(input: &str) -> Result<String> {
    let url = Url::parse(input).map_err(|_| "Invalid server origin")?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !(url.scheme() == "https"
            || (url.scheme() == "http"
                && url.host_str() == Some("127.0.0.1")
                && url.port().is_some()))
    {
        return Err("Server must be an HTTPS origin (or http://127.0.0.1:<port> for tests)".into());
    }
    Ok(url.origin().ascii_serialization())
}

fn random_text() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "Secure randomness unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn approval_code(code: &str) -> bool {
    code.len() == 43
        && URL_SAFE_NO_PAD
            .decode(code)
            .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == code)
}

fn device_name(hostname: Option<&str>) -> String {
    let label: String = hostname
        .unwrap_or("")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    // Sanitization is ASCII, so the server's byte cap is also a char boundary.
    let label =
        label[..label.len().min(253)].trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    if label.is_empty() {
        "device".into()
    } else {
        label.into()
    }
}

fn login(client: &Client, origin: &str, store: &credentials::Store, paste: bool) -> Result<()> {
    let state = random_text()?;
    let verifier = random_text()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let hostname = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok());
    let device = device_name(hostname.as_deref());
    let listener = if paste {
        None
    } else {
        Some(TcpListener::bind("127.0.0.1:0").map_err(|_| "Could not bind loopback callback")?)
    };
    let redirect = match &listener {
        Some(listener) => format!(
            "http://127.0.0.1:{}/callback",
            listener
                .local_addr()
                .map_err(|_| "Could not read callback port")?
                .port()
        ),
        None => "urn:ietf:wg:oauth:2.0:oob".into(),
    };
    let mut url = Url::parse(&format!("{origin}/cli/authorize")).map_err(|_| "Invalid origin")?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", CLIENT_ID),
        ("response_type", "code"),
        ("device_name", &device),
        ("redirect_uri", &redirect),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let hash: String = Sha256::digest(state.as_bytes())[..4]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    println!("Match code: {}-{}", &hash[..4], &hash[4..8]);
    println!("Approve FileRelay CLI only if this match code agrees in your browser.");
    println!("Open: {url}");
    io::stdout()
        .flush()
        .map_err(|_| "Could not write login instructions")?;
    let code = if let Some(listener) = listener {
        let deadline = Instant::now() + LOGIN_TIMEOUT;
        open_browser(url.as_str());
        callback(listener, &state, deadline)?
    } else {
        print!("Paste approval code: ");
        io::stdout().flush().map_err(|_| "Could not write prompt")?;
        let mut code = String::new();
        io::stdin()
            .lock()
            .take(128)
            .read_line(&mut code)
            .map_err(|_| "Could not read approval code")?;
        let code = code.trim().to_owned();
        if !approval_code(&code) {
            return Err(
                "Invalid approval code. Paste only the code from the approval page.".into(),
            );
        }
        code
    };
    // Every attempt sends the same key and form. The server replays the
    // original successful exchange for 24 hours instead of minting another key.
    let key = random_text()?;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT_ID),
        ("code", &code),
        ("code_verifier", &verifier),
        ("state", &state),
        ("redirect_uri", &redirect),
    ];
    let started = Instant::now();
    let unknown = format!(
        "If Settings lists a key named \"CLI on {device}\" that you did not save, revoke it, then run filerelay login again."
    );
    let mut uncertain = false;
    let body: Value = loop {
        let failure = match client
            .post(format!("{origin}/cli/token"))
            .header("Idempotency-Key", &key)
            .form(&form)
            .send()
        {
            Ok(response) if response.status() == reqwest::StatusCode::OK => match response.json() {
                Ok(body) => break body,
                Err(_) => "Token response could not be read".to_owned(),
            },
            // 409 means the original exchange with this key is still running.
            // Rate limiting runs before replay, so 429 does not settle it.
            Ok(response)
                if response.status().is_server_error()
                    || response.status() == reqwest::StatusCode::CONFLICT
                    || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS =>
            {
                format!(
                    "Token exchange failed (HTTP {})",
                    response.status().as_u16()
                )
            }
            // After an uncertain attempt, a rejection does not settle it.
            Ok(response) if uncertain => {
                return Err(format!(
                    "Token exchange rejected (HTTP {}) after an unknown outcome. {unknown}",
                    response.status().as_u16()
                ));
            }
            Ok(response) => {
                return Err(format!(
                    "Token exchange rejected (HTTP {}). Start login again; codes are single-use.",
                    response.status().as_u16()
                ));
            }
            Err(_) => "Token exchange transport failed".to_owned(),
        };
        uncertain = true;
        eprintln!(
            "{failure}; the server may already have created a key. Retry the identical exchange in this process? Type retry; anything else stops."
        );
        let mut answer = String::new();
        if io::stdin().read_line(&mut answer).is_err()
            || answer.trim() != "retry"
            || started.elapsed() >= Duration::from_secs(86400)
        {
            return Err(format!(
                "Stopped with an unknown exchange outcome. {unknown}"
            ));
        }
    };
    let token = body["access_token"]
        .as_str()
        .ok_or("Invalid token response")?;
    if body["token_type"] != "Bearer"
        || !token.starts_with("fr_")
        || token.len() <= 3
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("Invalid token response".into());
    }
    store.save(token).map_err(|error| {
        format!(
            "Login created the API key \"CLI on {device}\", but saving it locally failed: {error}. Revoke that key in Settings, fix credential storage, then run filerelay login again."
        )
    })?;
    println!("Logged in. Use filerelay whoami to check your workspace.");
    Ok(())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = Command::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut command = Command::new("xdg-open");
    if command
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_err()
    {
        eprintln!(
            "Could not open browser. Open the URL above manually, or use login --no-browser."
        );
    }
}

fn callback_timeout(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .map(|remaining| remaining.min(Duration::from_secs(60)))
        .ok_or_else(|| LOGIN_TIMEOUT_ERROR.into())
}

fn callback(listener: TcpListener, state: &str, deadline: Instant) -> Result<String> {
    listener
        .set_nonblocking(true)
        .map_err(|_| "Callback listener failed")?;
    loop {
        let remaining = callback_timeout(deadline)?;
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
                continue;
            }
            Err(_) => return Err("Callback listener failed".into()),
        };
        // Accepted sockets must use bounded blocking I/O on every platform.
        stream
            .set_nonblocking(false)
            .map_err(|_| "Callback listener failed")?;
        let outcome = callback_request(&mut stream, state, deadline);
        callback_timeout(deadline)?;
        match outcome {
            Ok(code) => {
                callback_reply(
                    &mut stream,
                    "200 OK",
                    "Return to the terminal to finish login.",
                    deadline,
                );
                callback_timeout(deadline)?;
                return code.ok_or("Authorization denied.".into());
            }
            Err(()) => {
                callback_reply(
                    &mut stream,
                    "400 Bad Request",
                    "Invalid login callback.",
                    deadline,
                );
            }
        }
    }
}

fn callback_request(
    stream: &mut TcpStream,
    state: &str,
    deadline: Instant,
) -> std::result::Result<Option<String>, ()> {
    // The two 43-character base64url values, even percent-encoded, plus HTTP
    // syntax and parameter names fit in 512 bytes. Longer callbacks are invalid.
    // Recompute the bound for every read: drip-fed bytes cannot renew the wait.
    let mut bytes = Vec::new();
    while bytes.len() < 512 {
        stream
            .set_read_timeout(Some(callback_timeout(deadline).map_err(|_| ())?))
            .map_err(|_| ())?;
        let mut byte = [0];
        if stream.read(&mut byte).map_err(|_| ())? == 0 {
            break;
        }
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    // Read headers before replying: dropping a socket with unread headers
    // resets the connection on Windows instead of delivering the HTTP reply.
    callback_headers(stream, deadline)?;
    let line = String::from_utf8(bytes).map_err(|_| ())?;
    if !line.ends_with("\r\n") {
        return Err(());
    }
    let mut parts = line.split_whitespace();
    if parts.next() != Some("GET") {
        return Err(());
    }
    let target = parts.next().ok_or(())?;
    if !target.starts_with("/callback?")
        || parts.next() != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(());
    }
    let url = Url::parse(&format!("http://127.0.0.1{target}")).map_err(|_| ())?;
    if url.fragment().is_some() || url.path() != "/callback" {
        return Err(());
    }
    let mut returned_state = None;
    let mut code = None;
    let mut error = None;
    for (key, value) in url.query_pairs() {
        let slot = match key.as_ref() {
            "state" => &mut returned_state,
            "code" => &mut code,
            "error" => &mut error,
            _ => return Err(()),
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(());
        }
    }
    if returned_state.as_deref() != Some(state) {
        return Err(());
    }
    match (code, error) {
        (Some(code), None) if approval_code(&code) => Ok(Some(code)),
        (None, Some(error)) if error == "access_denied" => Ok(None),
        _ => Err(()),
    }
}

fn callback_headers(stream: &mut TcpStream, deadline: Instant) -> std::result::Result<(), ()> {
    let mut invalid = false;
    let mut content_length_seen = false;
    loop {
        // Keep only enough header-name bytes to recognize body framing. Header
        // values are streamed without allocation, within the login deadline.
        const CONTENT_LENGTH: &[u8] = b"content-length";
        const TRANSFER_ENCODING: &[u8] = b"transfer-encoding";
        let mut name = Vec::new();
        let mut colon = false;
        let mut content_length = false;
        let mut value_seen = false;
        let mut empty = true;
        loop {
            stream
                .set_read_timeout(Some(callback_timeout(deadline).map_err(|_| ())?))
                .map_err(|_| ())?;
            let mut byte = [0];
            stream.read_exact(&mut byte).map_err(|_| ())?;
            let byte = byte[0];
            if byte == b'\r' {
                stream
                    .set_read_timeout(Some(callback_timeout(deadline).map_err(|_| ())?))
                    .map_err(|_| ())?;
                let mut newline = [0];
                stream.read_exact(&mut newline).map_err(|_| ())?;
                if newline[0] != b'\n' {
                    return Err(());
                }
                break;
            }
            empty = false;
            if byte.is_ascii_control() && byte != b'\t' {
                invalid = true;
            }
            if !colon {
                if byte == b':' {
                    colon = true;
                    content_length = name == CONTENT_LENGTH;
                    if name == TRANSFER_ENCODING || (content_length && content_length_seen) {
                        invalid = true;
                    }
                    content_length_seen |= content_length;
                    if name.is_empty() {
                        invalid = true;
                    }
                } else {
                    if byte.is_ascii_whitespace() {
                        invalid = true;
                    }
                    if name.len() <= TRANSFER_ENCODING.len() {
                        name.push(byte.to_ascii_lowercase());
                    }
                }
            } else if content_length && !byte.is_ascii_whitespace() {
                value_seen = true;
                if byte != b'0' {
                    invalid = true;
                }
            }
        }
        if empty {
            return if invalid { Err(()) } else { Ok(()) };
        }
        if !colon || (content_length && !value_seen) {
            invalid = true;
        }
    }
}

fn callback_reply(stream: &mut TcpStream, status: &str, text: &str, deadline: Instant) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
    let mut remaining = response.as_bytes();
    while !remaining.is_empty() {
        let Ok(timeout) = callback_timeout(deadline) else {
            return;
        };
        if stream.set_write_timeout(Some(timeout)).is_err() {
            return;
        }
        match stream.write(remaining) {
            Ok(0) | Err(_) => return,
            Ok(written) => remaining = &remaining[written..],
        }
    }
    let _ = stream.flush();
}

fn whoami(client: &Client, origin: &str, store: &credentials::Store) -> Result<()> {
    let token = store.load()?;
    let response = client.post(format!("{origin}/mcp"))
        .bearer_auth(&token)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"who_am_i","arguments":{}}}))
        .send().map_err(|_| "Identity request failed")?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "FileRelay could not confirm this login (HTTP {}). The key may be revoked. Run filerelay login again.",
            response.status().as_u16()
        ));
    }
    let wrapper: Value = response
        .json()
        .map_err(|_| "Invalid MCP identity response")?;
    if wrapper["jsonrpc"] != "2.0"
        || wrapper["id"] != 1
        || wrapper.get("error").is_some()
        || wrapper["result"]["isError"] == true
    {
        return Err("MCP identity request failed".into());
    }
    let contents = wrapper["result"]["content"]
        .as_array()
        .ok_or("Invalid MCP identity response")?;
    let text = contents
        .iter()
        .find(|item| item["type"] == "text")
        .and_then(|item| item["text"].as_str())
        .ok_or("Invalid MCP identity response")?;
    let identity: Value =
        serde_json::from_str(text).map_err(|_| "Invalid MCP identity response")?;
    let workspace = &identity["workspace"];
    let key = &identity["api_key"];
    if !workspace["id"].is_number()
        || !workspace["name"].is_string()
        || !workspace["slug"].is_string()
        || !key["name"].is_string()
        || !key["prefix"].is_string()
        || !(key["expires_at"].is_null() || key["expires_at"].is_string())
    {
        return Err("Invalid MCP identity response".into());
    }
    // Allowlist the public identity fields instead of echoing arbitrary server text.
    let safe = json!({"workspace":{"id":workspace["id"],"name":workspace["name"],"slug":workspace["slug"]},
        "api_key":{"name":key["name"],"prefix":key["prefix"],"expires_at":key["expires_at"]}});
    let output = serde_json::to_string_pretty(&safe).map_err(|_| "Invalid identity")?;
    if output.contains(&token) {
        return Err("Identity response unexpectedly included a secret".into());
    }
    println!("{output}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[test]
    fn hostname_is_a_best_effort_server_compatible_label() {
        for (hostname, expected) in [
            (Some("DESKTOP_01"), "DESKTOP-01"),
            (Some("café.local"), "caf-.local"),
            (Some("电脑"), "device"),
            (Some("--.host_01.-"), "host-01"),
            (Some("_.-"), "device"),
            (Some(""), "device"),
            (None, "device"),
            (Some("valid-host.example"), "valid-host.example"),
        ] {
            assert_eq!(device_name(hostname), expected, "{hostname:?}");
        }
        assert_eq!(device_name(Some(&"a".repeat(254))), "a".repeat(253));
        assert_eq!(
            device_name(Some(&format!("{}-z", "a".repeat(252)))),
            "a".repeat(252)
        );
    }

    fn timeout_with_traffic(traffic: &str) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Finish socket setup before starting the clock. A several-second
        // window leaves room for Windows I/O without weakening the deadline.
        let mut socket = if traffic == "idle" {
            None
        } else {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            if matches!(traffic, "stalled" | "drip") {
                socket.write_all(b"G").unwrap();
            }
            Some(socket)
        };
        let (ready_sender, ready_receiver) = mpsc::channel();
        let (sender, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            ready_sender.send(deadline).unwrap();
            let result = callback(listener, "state", deadline);
            sender.send((Instant::now(), result)).unwrap();
        });
        let deadline = ready_receiver.recv().unwrap();
        if traffic == "invalid" {
            // Wait for the middle of the original window, asserting the
            // callback is still waiting rather than sleeping before setup.
            assert!(matches!(
                receiver.recv_timeout(
                    (deadline - Duration::from_millis(2500))
                        .saturating_duration_since(Instant::now())
                ),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            let socket = socket.as_mut().unwrap();
            socket
                .write_all(b"GET /callback?state=wrong&error=access_denied HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut reply = String::new();
            socket.read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        } else if traffic == "drip" {
            loop {
                match receiver.recv_timeout(Duration::from_millis(30)) {
                    Ok((finished, result)) => {
                        assert_timeout(deadline, finished, result);
                        drop(socket);
                        worker.join().unwrap();
                        return;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if socket.as_mut().unwrap().write_all(b"E").is_err() {
                            break;
                        }
                    }
                    Err(error) => panic!("callback worker disconnected: {error}"),
                }
            }
        }
        let result = receiver.recv_timeout(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(2),
        );
        drop(socket);
        let (finished, result) = result.unwrap();
        assert_timeout(deadline, finished, result);
        worker.join().unwrap();
    }

    fn assert_timeout(deadline: Instant, finished: Instant, result: Result<String>) {
        assert!(finished >= deadline, "must not time out early");
        assert!(
            // Allow the same two-second scheduler budget as recv_timeout.
            // This is less than the 2.5 seconds remaining when invalid traffic
            // arrives, so restarting the five-second deadline still fails.
            finished <= deadline + Duration::from_secs(2),
            "traffic extended deadline"
        );
        assert_eq!(result, Err(LOGIN_TIMEOUT_ERROR.into()));
    }

    #[test]
    fn no_browser_approval_times_out() {
        timeout_with_traffic("idle");
    }

    #[test]
    fn invalid_callback_cannot_restart_login_deadline() {
        timeout_with_traffic("invalid");
    }

    #[test]
    fn stalled_callback_cannot_extend_login_deadline() {
        timeout_with_traffic("stalled");
    }

    #[test]
    fn callback_drip_feed_cannot_extend_login_deadline() {
        timeout_with_traffic("drip");
    }
}
