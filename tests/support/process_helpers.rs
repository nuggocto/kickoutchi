// Included by each platform contract module so helpers retain their test
// names and use the platform's own cleanup, timeouts and process fixtures.
const HELPER_LISTENER_ENV: &str = "KICKOUTCHI_TEST_HELPER_LISTENER";
const HELPER_TREE_ENV: &str = "KICKOUTCHI_TEST_HELPER_TREE";
const HELPER_PORT_ENV: &str = "KICKOUTCHI_TEST_HELPER_PORT";
const HELPER_READY_ENV: &str = "KICKOUTCHI_TEST_HELPER_READY";

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Thaw first so cleanup can terminate a helper left stopped by a failed
        // test.
        #[cfg(unix)]
        continue_pid(self.child.id());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_file(path: &Path) {
    wait_for_file_within(path, HELPER_READY_WAIT);
}

fn wait_for_file_within(path: &Path, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        if path.exists() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "helper process never created ready file {}",
            path.display(),
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for_child_exit(guard: &mut ChildGuard) {
    let deadline = Instant::now() + CHILD_EXIT_WAIT;
    loop {
        if guard
            .child
            .try_wait()
            .expect("child exit status must be readable")
            .is_some()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "helper process did not exit after termination",
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn spawn_tree_process(mode: &str) -> (ChildGuard, u16, u32, PathBuf) {
    let ready_file = temp_file_path("tree-ready");
    let child = Command::new(std::env::current_exe().expect("test binary path must resolve"))
        .env(HELPER_TREE_ENV, mode)
        .env(HELPER_READY_ENV, &ready_file)
        .args([
            "--exact",
            &format!("{}::helper_process_tree", std::env::consts::OS),
            "--ignored",
            "--nocapture",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("tree helper process must start");
    let guard = ChildGuard { child };
    wait_for_file(&ready_file);
    let ready = fs::read_to_string(&ready_file).expect("tree ready file must be readable");
    let mut parts = ready.split_whitespace();
    let port = parts
        .next()
        .expect("ready file must contain port")
        .parse::<u16>()
        .expect("tree helper port must be a u16");
    let child_pid = parts
        .next()
        .expect("ready file must contain child pid")
        .parse::<u32>()
        .expect("tree helper child pid must be a u32");
    (guard, port, child_pid, ready_file)
}

#[cfg(not(target_os = "linux"))]
fn spawn_listener_process() -> (ChildGuard, u16, PathBuf) {
    let ready_file = temp_file_path("listener-ready");
    let child = Command::new(std::env::current_exe().expect("test binary path must resolve"))
        .env(HELPER_LISTENER_ENV, "1")
        .env(HELPER_PORT_ENV, "0")
        .env(HELPER_READY_ENV, &ready_file)
        .args([
            "--exact",
            &format!("{}::helper_tcp_listener_process", std::env::consts::OS),
            "--ignored",
            "--nocapture",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("listener helper process must start");
    let guard = ChildGuard { child };
    wait_for_file(&ready_file);
    let port = fs::read_to_string(&ready_file)
        .expect("helper ready file must contain the bound port")
        .parse::<u16>()
        .expect("helper bound port must be a u16");
    (guard, port, ready_file)
}

#[cfg(not(target_os = "linux"))]
#[test]
#[ignore = "subprocess fixture; invoked explicitly by contract tests"]
fn helper_tcp_listener_process() {
    if std::env::var_os(HELPER_LISTENER_ENV).is_none() {
        return;
    }

    let port = std::env::var(HELPER_PORT_ENV)
        .expect("helper port must be set")
        .parse::<u16>()
        .expect("helper port must be a u16");
    let ready_file =
        PathBuf::from(std::env::var_os(HELPER_READY_ENV).expect("helper ready path must be set"));
    let listener = TcpListener::bind(("127.0.0.1", port))
        .expect("helper listener must bind the requested port");
    let bound_port = listener
        .local_addr()
        .expect("helper listener must have a local address")
        .port();
    let ready_tmp = ready_file.with_extension("tmp");
    fs::write(&ready_tmp, bound_port.to_string()).expect("helper ready file must be written");
    fs::rename(&ready_tmp, &ready_file).expect("helper ready file must be published");

    park_bounded()
}
