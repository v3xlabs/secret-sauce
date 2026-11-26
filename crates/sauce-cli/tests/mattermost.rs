//! The stand-in replies as Mattermost 11.10.1 does: status 200 and model.UserAccessToken fields.

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use age::{secrecy::ExposeSecret as _, x25519::Identity};
use rand::{RngCore as _, rngs::OsRng};
use sauce::format::Date;
use serde_json::json;

const ADMIN: &str = "a0dm1na0dm1na0dm1na0dm1na0";
const ADMIN_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOKEN: &str = "notes_mattermost_token";
const CREATE: &str = "POST /api/v4/users/bbbbbbbbbbbbbbbbbbbbbbbbbb/tokens";
const ROTATE: &str = "POST /api/v4/users/tokens/rotate";
const REVOKE: &str = "POST /api/v4/users/tokens/revoke";

struct Checkout {
    root: Folder,
    server: Arc<Mutex<Mattermost>>,
}

/// Outside any git checkout, since sauce roots its files at the top of one.
struct Folder(PathBuf);

#[derive(Default)]
struct Mattermost {
    tokens: BTreeMap<String, Token>,
    made: u32,
    requests: Vec<String>,
    lose: bool,
}

struct Token {
    value: String,
    expires_at: u64,
}

struct Reply {
    status: u16,
    body: serde_json::Value,
    lost: bool,
}

impl Checkout {
    fn new() -> Self {
        let root = Folder::new();
        let admin = Identity::generate();
        fs::write(
            root.join("admin.key"),
            admin.to_string().expose_secret().as_bytes(),
        )
        .expect("a writable checkout");
        let checkout = Self {
            server: Mattermost::start(&root.0),
            root,
        };
        checkout.manifest("manifests.json", &admin, 90);
        checkout.manifest("days.json", &admin, 60);

        let url =
            fs::read_to_string(checkout.root.join("url")).expect("the address of the stand-in");
        checkout.set("mattermost/url", &url);
        checkout.set("mattermost/admin-token", ADMIN);
        checkout.set(TOKEN, "h4ndh4ndh4ndh4ndh4ndh4ndh4");
        checkout
    }

    fn manifest(&self, file: &str, admin: &Identity, days: u16) {
        let machines = json!({
            "notes": {
                "adminRecipients": { "age": [admin.to_public().to_string()], "pgp": [] },
                "read": [],
                "recipient": Identity::generate().to_public().to_string(),
                "secrets": {
                    "mattermost/url": {
                        "file": "secrets/mattermost/url.sauce.yaml",
                        "note": "The address of the Mattermost server",
                    },
                    "mattermost/admin-token": {
                        "file": "secrets/mattermost/admin-token.sauce.yaml",
                        "issuer": { "type": "mattermost-token", "url": { "secret": "mattermost/url" }, "days": 365 },
                    },
                    TOKEN: {
                        "file": "secrets/notes_mattermost_token.sauce.yaml",
                        "issuer": {
                            "type": "mattermost-token",
                            "url": { "secret": "mattermost/url" },
                            "credential": { "secret": "mattermost/admin-token" },
                            "bot": "notes",
                            "days": days,
                        },
                    },
                },
            },
        });
        fs::write(self.root.join(file), machines.to_string()).expect("a writable checkout");
    }

    fn set(&self, name: &str, value: &str) {
        let output = self.run("manifests.json", &["set", name], Some(value));
        assert!(output.status.success(), "{}", stderr(&output));
    }

    fn command(&self, manifest: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sauce"));
        command
            .args(args)
            .args(["--manifest", manifest])
            .current_dir(&self.root.0)
            .env("SAUCE_IDENTITY", self.root.join("admin.key"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        command
    }

    fn run(&self, manifest: &str, args: &[&str], input: Option<&str>) -> Output {
        let mut command = self.command(manifest, args);
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the sauce binary of this build");
        if let Some(input) = input {
            child
                .stdin
                .take()
                .expect("a piped stdin")
                .write_all(input.as_bytes())
                .expect("sauce reads its stdin");
        }
        child.wait_with_output().expect("sauce runs to its end")
    }

    fn passes(&self, args: &[&str]) {
        let output = self.run("manifests.json", args, None);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
    }

    fn fails(&self, manifest: &str, args: &[&str]) -> String {
        let output = self.run(manifest, args, None);
        assert!(!output.status.success(), "{args:?} passed");
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            stderr(&output)
        )
    }

    /// Runs sauce on a terminal through `script`, answers each question once it shows, and stops at `until`.
    fn terminal(&self, args: &[&str], answers: &[&str], until: &str) -> String {
        let line = [env!("CARGO_BIN_EXE_sauce")]
            .iter()
            .chain(args)
            .chain(&["--manifest", "manifests.json"])
            .map(|word| format!("'{word}'"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut child = Command::new("script")
            .args(["-qec", &line, "/dev/null"])
            .current_dir(&self.root.0)
            .env("SAUCE_IDENTITY", self.root.join("admin.key"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("script of util-linux");
        let shown = Arc::new(Mutex::new(Vec::new()));
        let mut stdout = child.stdout.take().expect("a piped stdout");
        let reader = Arc::clone(&shown);
        thread::spawn(move || {
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = stdout.read(&mut chunk) {
                reader
                    .lock()
                    .expect("a reader")
                    .extend_from_slice(&chunk[..read]);
            }
        });
        let text = || String::from_utf8_lossy(&shown.lock().expect("a reader")).into_owned();
        let questions = |text: &str| text.matches("[Y/n]").count() + text.matches("[y/N]").count();
        let wait = |done: &dyn Fn(&str) -> bool| {
            let start = Instant::now();
            while !done(&text()) {
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "sauce stopped at:\n{}",
                    text()
                );
                thread::sleep(Duration::from_millis(20));
            }
        };
        let mut stdin = child.stdin.take().expect("a piped stdin");
        for (asked, answer) in answers.iter().enumerate() {
            wait(&|text| questions(text) > asked);
            writeln!(stdin, "{answer}").expect("script reads its stdin");
        }
        wait(&|text| text.contains(until));
        drop(child.kill());
        drop(child.wait());
        text()
    }

    fn fact(&self, fact: &str) -> String {
        let output = self.run("manifests.json", &["get", TOKEN], None);
        assert!(output.status.success(), "{}", stderr(&output));
        let prefix = format!("{fact}: ");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .unwrap_or_else(|| String::from("none"))
    }

    fn server(&self) -> MutexGuard<'_, Mattermost> {
        self.server.lock().expect("a stand-in that did not panic")
    }

    fn sent(&self, request: &str) -> usize {
        self.server()
            .requests
            .iter()
            .filter(|line| line.starts_with(request))
            .count()
    }

    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut folders = vec![self.root.join("secrets")];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(&folder).expect("a readable folder") {
                let path = entry.expect("a readable entry").path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let bytes = fs::read(&path).expect("a readable file");
                    files.insert(path, bytes);
                }
            }
        }
        files
    }
}

impl Folder {
    fn new() -> Self {
        loop {
            let path = env::temp_dir().join(format!("sauce-mattermost-{:016x}", OsRng.next_u64()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) => assert!(
                    error.kind() == io::ErrorKind::AlreadyExists,
                    "cannot make {}: {error}",
                    path.display()
                ),
            }
        }
    }

    fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.join(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

impl Mattermost {
    fn start(root: &Path) -> Arc<Mutex<Self>> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port on 127.0.0.1");
        let url = format!("http://{}", listener.local_addr().expect("a bound port"));
        fs::write(root.join("url"), url).expect("a writable checkout");
        let state = Arc::new(Mutex::new(Self::default()));
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("a connection from sauce");
                let (request, token, body) = read(&mut stream);
                let reply = {
                    let mut state = shared.lock().expect("a stand-in that did not panic");
                    state.requests.push(request.clone());
                    state.answer(&request, &token, &body)
                };
                reply.write(&mut stream);
            }
        });
        state
    }

    fn answer(&mut self, request: &str, token: &str, body: &serde_json::Value) -> Reply {
        let ok = |body| Reply {
            status: 200,
            body,
            lost: false,
        };
        let refused = |status| Reply {
            status,
            body: json!({ "id": "api.context.app_error" }),
            lost: false,
        };
        let lose = self.lose;
        let changed = |body| Reply {
            status: 200,
            body,
            lost: lose,
        };
        let token_id = body["token_id"].as_str().unwrap_or_default().to_owned();
        match request {
            "GET /api/v4/system/ping" => ok(json!({ "status": "OK" })),
            "GET /api/v4/users/me" if token == ADMIN => {
                ok(json!({ "id": ADMIN_ID, "username": "admin" }))
            }
            "GET /api/v4/users/me" if self.tokens.values().any(|known| known.value == token) => {
                ok(json!({ "id": BOT_ID, "username": "notes" }))
            }
            "GET /api/v4/users/username/notes" if token == ADMIN => {
                ok(json!({ "id": BOT_ID, "username": "notes", "is_bot": true }))
            }
            _ if token != ADMIN => refused(401),
            CREATE => {
                self.made += 1;
                let id = format!("t{:025}", self.made);
                let made = Token {
                    value: format!("s{:025}", self.made),
                    expires_at: body["expires_at"].as_u64().unwrap_or_default(),
                };
                let reply = changed(made.json(&id));
                self.tokens.insert(id, made);
                reply
            }
            ROTATE if self.tokens.contains_key(&token_id) => {
                self.made += 1;
                let value = format!("s{:025}", self.made);
                let rolled = self.tokens.get_mut(&token_id).expect("a known token");
                rolled.value = value;
                if let Some(expires_at) = body["expires_at"].as_u64() {
                    rolled.expires_at = expires_at;
                }
                changed(rolled.json(&token_id))
            }
            REVOKE if self.tokens.remove(&token_id).is_some() => changed(json!({ "status": "OK" })),
            _ => refused(400),
        }
    }
}

impl Token {
    fn json(&self, id: &str) -> serde_json::Value {
        json!({
            "id": id,
            "token": self.value,
            "user_id": BOT_ID,
            "description": TOKEN,
            "is_active": true,
            "expires_at": self.expires_at,
        })
    }
}

impl Reply {
    fn write(&self, stream: &mut TcpStream) {
        let body = self.body.to_string();
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            _ => "Unauthorized",
        };
        let sent = if self.lost {
            &body[..body.len() / 2]
        } else {
            &body
        };
        // A client may close the connection early, so a failed write is no failure.
        drop(write!(
            stream,
            "HTTP/1.1 {} {reason}\r\nx-version-id: 11.10.0.12345.0a1b2c.false\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{sent}",
            self.status,
            body.len(),
        ));
    }
}

fn read(stream: &mut TcpStream) -> (String, String, serde_json::Value) {
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("a request line");
        let line = line.trim_end().to_owned();
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    let request = lines[0]
        .rsplit_once(' ')
        .map_or("", |(start, _)| start)
        .to_owned();
    let header = |name: &str| {
        lines[1..].iter().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let token = header("authorization")
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned))
        .unwrap_or_default();
    let length = header("content-length").map_or(0, |value| value.parse().expect("a length"));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("the whole body");
    let body = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (request, token, body)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn in_days(days: u16) -> String {
    Date::today()
        .after(days)
        .expect("a date before the year 9999")
        .to_string()
}

#[test]
fn rotate_makes_a_token_rolls_it_in_place_and_makes_a_new_one_for_a_changed_declaration() {
    let checkout = Checkout::new();

    checkout.passes(&["rotate", TOKEN]);
    assert_eq!((checkout.sent(CREATE), checkout.sent(ROTATE)), (1, 0));
    assert_eq!(checkout.fact("version"), "2");
    assert_eq!(checkout.fact("expires"), in_days(90));
    checkout.passes(&["check", TOKEN, "--yes"]);

    let admin = checkout
        .root
        .join("secrets/mattermost/admin-token.sauce.yaml");
    let away = checkout.root.join("admin-token.sauce.yaml");
    fs::rename(&admin, &away).expect("a writable checkout");
    checkout.passes(&["check", TOKEN]);
    fs::rename(&away, &admin).expect("a writable checkout");

    checkout.passes(&["rotate", TOKEN]);
    assert_eq!((checkout.sent(CREATE), checkout.sent(ROTATE)), (1, 1));
    assert_eq!(checkout.fact("version"), "3");
    checkout.passes(&["check", TOKEN]);

    let output = checkout.run("days.json", &["rotate", TOKEN], None);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!((checkout.sent(CREATE), checkout.sent(ROTATE)), (2, 1));
    assert_eq!(checkout.fact("version"), "4");
    assert_eq!(checkout.fact("expires"), in_days(60));
}

#[test]
fn revoke_ends_the_token_and_the_next_rotation_makes_a_new_one() {
    let checkout = Checkout::new();
    let sent = checkout.server().requests.len();

    let refused = checkout.fails("manifests.json", &["revoke", TOKEN]);
    assert!(
        refused.contains("sauce does not know the token ID of notes_mattermost_token"),
        "{refused}"
    );
    assert_eq!(checkout.server().requests.len(), sent);

    checkout.passes(&["rotate", TOKEN]);
    checkout.passes(&["revoke", TOKEN]);
    assert_eq!(checkout.sent(REVOKE), 1);
    checkout.fails("manifests.json", &["check", TOKEN]);

    checkout.passes(&["rotate", TOKEN]);
    assert_eq!((checkout.sent(CREATE), checkout.sent(ROTATE)), (2, 0));
    checkout.passes(&["check", TOKEN]);
}

#[test]
fn a_change_that_cannot_be_written_never_reaches_the_server() {
    let checkout = Checkout::new();
    checkout.passes(&["rotate", TOKEN]);
    let before = checkout.files();
    let file = checkout
        .root
        .join("secrets/notes_mattermost_token.sauce.yaml");
    let long = format!("secrets/{}.sauce.yaml", "n".repeat(240));
    let mut machines: serde_json::Value = serde_json::from_slice(
        &fs::read(checkout.root.join("manifests.json")).expect("the manifests"),
    )
    .expect("manifests in JSON");
    machines["notes"]["secrets"][TOKEN]["file"] = long.clone().into();
    fs::write(checkout.root.join("long.json"), machines.to_string()).expect("a writable checkout");
    fs::rename(&file, checkout.root.join(&long)).expect("a writable checkout");
    let refused = checkout.fails("long.json", &["revoke", TOKEN]);
    assert!(
        refused.contains("cannot write the file of notes_mattermost_token with no token ID"),
        "{refused}"
    );
    fs::rename(checkout.root.join(&long), &file).expect("a writable checkout");
    assert_eq!(checkout.sent(REVOKE), 0);
    assert_eq!(checkout.files(), before);
    checkout.passes(&["check", TOKEN]);
}

#[test]
fn a_lost_reply_changes_no_file() {
    let checkout = Checkout::new();
    checkout.passes(&["rotate", TOKEN]);
    let before = checkout.files();

    checkout.server().lose = true;
    checkout.fails("manifests.json", &["revoke", TOKEN]);
    assert_eq!(checkout.sent(REVOKE), 1);
    assert_eq!(checkout.files(), before);

    let refused = checkout.fails("days.json", &["rotate", TOKEN]);
    assert_eq!(checkout.sent(CREATE), 2);
    assert!(
        refused
            .contains("may have made a new token for notes_mattermost_token that no file records"),
        "{refused}"
    );
    assert!(
        !refused.lines().any(|line| line == "Nothing changed."),
        "{refused}"
    );
    assert_eq!(checkout.files(), before);
}

#[test]
fn a_new_version_of_the_address_keeps_the_token_away_from_the_server() {
    let checkout = Checkout::new();
    checkout.passes(&["rotate", TOKEN]);
    checkout.passes(&["check", TOKEN]);
    let url = fs::read_to_string(checkout.root.join("url")).expect("the address of the stand-in");
    checkout.set("mattermost/url", &url);
    let sent = checkout.server().requests.len();

    let refused = checkout.fails("manifests.json", &["check", TOKEN, "--yes"]);
    assert!(
        refused.contains("mattermost/url changed from v1 to v2"),
        "{refused}"
    );
    assert_eq!(checkout.server().requests.len(), sent);
}

#[test]
fn an_edit_of_the_address_and_the_token_keeps_no_token_id_and_no_address() {
    let checkout = Checkout::new();
    checkout.passes(&["rotate", TOKEN]);
    checkout.passes(&["rotate", TOKEN]);
    assert_eq!((checkout.sent(CREATE), checkout.sent(ROTATE)), (1, 1));
    checkout.passes(&["check", TOKEN]);

    let url = fs::read_to_string(checkout.root.join("url")).expect("the address of the stand-in");
    let editor = checkout.root.join("editor");
    fs::write(
        &editor,
        format!(
            "sed -i 's|^mattermost/url: .*|mattermost/url: {url}/|; s|^notes_mattermost_token: .*|notes_mattermost_token: abcdefghijklmnopqrstuvwxyz|' \"$1\"\n"
        ),
    )
    .expect("a writable checkout");
    let edited = checkout
        .command("manifests.json", &["edit", "*mattermost*"])
        .env("EDITOR", format!("sh {}", editor.display()))
        .output()
        .expect("sauce runs to its end");
    assert!(edited.status.success(), "{}", stderr(&edited));
    let shown = String::from_utf8_lossy(&edited.stdout);
    assert!(
        shown
            .lines()
            .any(|line| line == "edited mattermost/url, version 2"),
        "{shown}"
    );
    assert!(
        shown
            .lines()
            .any(|line| line == "edited notes_mattermost_token, version 4"),
        "{shown}"
    );
    let sent = checkout.server().requests.len();

    let refused = checkout.fails("manifests.json", &["revoke", TOKEN]);
    assert!(
        refused.contains("sauce does not know the token ID of notes_mattermost_token"),
        "{refused}"
    );
    let refused = checkout.fails("manifests.json", &["check", TOKEN, "--yes"]);
    assert!(
        refused.contains("mattermost/url is at v2, and the token kept no address"),
        "{refused}"
    );
    assert_eq!(checkout.server().requests.len(), sent);
}

#[test]
fn a_create_asks_once_for_every_request_and_a_no_sends_none() {
    let checkout = Checkout::new();
    let sent = checkout.server().requests.len();

    let declined = checkout.terminal(&["set", TOKEN], &["n"], "Paste token for");
    assert!(
        declined.contains("? It sends 3 requests: version, owner lookup, create. [Y/n]"),
        "{declined}"
    );
    assert_eq!(declined.matches("[Y/n]").count(), 1, "{declined}");
    assert_eq!(checkout.server().requests.len(), sent);

    checkout.terminal(&["set", TOKEN], &["y"], "Saved");
    let requests = checkout.server().requests[sent..].to_vec();
    assert_eq!(
        requests,
        [
            "GET /api/v4/system/ping",
            "GET /api/v4/users/username/notes",
            CREATE
        ],
    );
}

#[test]
fn a_warned_credential_shows_in_the_question_and_a_no_sends_none() {
    let checkout = Checkout::new();
    checkout.set("mattermost/admin-token", "Not A Token");
    let sent = checkout.server().requests.len();

    let shown = checkout.terminal(&["set", TOKEN], &["n"], "Paste token for");
    let warning = shown
        .find("! the value of mattermost/admin-token is not a Mattermost token")
        .expect("the warning of the credential");
    let question = shown
        .find("It sends 3 requests")
        .expect("the question of the create");
    assert!(warning < question, "{shown}");
    assert_eq!(checkout.server().requests.len(), sent);
}
