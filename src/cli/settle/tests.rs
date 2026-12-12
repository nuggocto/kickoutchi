use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::scoped_report_lines;
use super::{
    PortsStatus, SETTLE_ATTEMPTS_MAX, SettleProbe, SettleReport, settle, settle_window_text,
    single_report_lines,
};
use crate::cli::test_support::{entry, entry_with_pid};
use crate::collector::CollectorError;
use crate::model::{Platform, PortEntry, PortEntryView, Protocol};
use crate::observation::{
    EvidenceGap, EvidenceGapCode, EvidenceImpact, NetworkSnapshot, ProcessIdentity,
    ProcessStartMarker, SnapshotCompleteness, snapshot_from_test_rows,
};
use crate::process::{ExitObservation, KillMode, KillTarget};

fn identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        start_marker: ProcessStartMarker::linux(55).expect("nonzero marker"),
    }
}

fn target_on(ports: &[u16]) -> KillTarget {
    // A kill target is built from at least one port row; a portless scoped
    // root is modelled by clearing the confirmed ports afterwards.
    let rows = ports
        .iter()
        .copied()
        .chain(ports.is_empty().then_some(3000))
        .map(entry)
        .collect::<Vec<_>>();
    let mut target = KillTarget::from_entries(18_422, rows.iter().map(PortEntryView::from), None);
    if ports.is_empty() {
        target.ports.clear();
    }
    target
}

/// Run `settle` with scripted reads and count polls and sleeps.
struct Script {
    port_polls: usize,
    exit_polls: usize,
    sleeps: usize,
}

impl Script {
    fn run(
        identities: &[ProcessIdentity],
        target: &KillTarget,
        mut ports: impl FnMut(usize) -> Result<Vec<PortEntry>, CollectorError>,
        exit: impl FnMut(usize, ProcessIdentity) -> ExitObservation,
    ) -> (SettleReport, Self) {
        Self::run_snapshots(
            identities,
            target,
            move |poll| ports(poll).map(snapshot_from_test_rows),
            exit,
        )
    }

    fn run_snapshots(
        identities: &[ProcessIdentity],
        target: &KillTarget,
        mut snapshots: impl FnMut(usize) -> Result<NetworkSnapshot, CollectorError>,
        mut exit: impl FnMut(usize, ProcessIdentity) -> ExitObservation,
    ) -> (SettleReport, Self) {
        let mut script = Self {
            port_polls: 0,
            exit_polls: 0,
            sleeps: 0,
        };
        let report = settle(
            identities,
            &target.ports,
            &mut SettleProbe {
                collect_snapshot: &mut || {
                    script.port_polls += 1;
                    snapshots(script.port_polls)
                },
                observe_exit: &mut |identity| {
                    script.exit_polls += 1;
                    exit(script.exit_polls, identity)
                },
                sleep: &mut |delay| {
                    assert_eq!(delay, Duration::from_millis(100));
                    script.sleeps += 1;
                },
            },
        );
        (report, script)
    }
}

#[test]
fn ports_clear_on_a_later_poll() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run(
        &[],
        &target,
        |poll| {
            Ok(if poll < 3 {
                vec![entry(3000)]
            } else {
                Vec::new()
            })
        },
        |_, _| panic!("no identities were given"),
    );

    assert_eq!(report.ports, PortsStatus::Cleared);
    assert_eq!(script.port_polls, 3);
    assert_eq!(script.sleeps, 2);
}

#[test]
fn ports_still_visible_after_the_bounded_window() {
    let target = target_on(&[3000, 3001]);
    let (report, script) = Script::run(
        &[],
        &target,
        // Port 3000 closes immediately; 3001 never does.
        |_| Ok(vec![entry(3001)]),
        |_, _| panic!("no identities were given"),
    );

    assert_eq!(report.ports, PortsStatus::StillVisible);
    assert_eq!(
        report
            .visible_ports
            .iter()
            .map(|port| port.local_port)
            .collect::<Vec<_>>(),
        [3001]
    );
    assert_eq!(script.port_polls, SETTLE_ATTEMPTS_MAX);
    // No sleep follows the final poll.
    assert_eq!(script.sleeps, SETTLE_ATTEMPTS_MAX - 1);
}

#[test]
fn a_port_refresh_error_is_reported_and_not_polled_again() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run(
        &[],
        &target,
        |poll| {
            if poll == 1 {
                Ok(vec![entry(3000)])
            } else {
                Err(CollectorError::WorkerExited)
            }
        },
        |_, _| panic!("no identities were given"),
    );

    assert!(matches!(report.ports, PortsStatus::RefreshFailed(_)));
    assert_eq!(script.port_polls, 2);
    assert_eq!(script.sleeps, 1);
}

#[test]
fn closed_ports_do_not_end_the_wait_for_a_running_process() {
    // The reported incident: the listener closed, the process kept running.
    let target = target_on(&[3000]);
    let (report, script) = Script::run(
        &[identity(18_422)],
        &target,
        |_| Ok(Vec::new()),
        |_, _| ExitObservation::Running,
    );

    assert_eq!(report.ports, PortsStatus::Cleared);
    assert_eq!(report.exited, [] as [u32; 0]);
    assert_eq!(report.running, vec![18_422]);
    assert_eq!(script.exit_polls, SETTLE_ATTEMPTS_MAX);
    // Ports cleared on the first poll, then took one final confirmation at the
    // end of the exit-polling window instead of polling on every intermediate tick.
    assert_eq!(script.port_polls, 2);
}

#[test]
fn raced_snapshot_preserves_visible_ports_without_inferring_other_exits() {
    let target = target_on(&[3000, 3001]);
    let (report, script) = Script::run_snapshots(
        &[],
        &target,
        |_| {
            let mut snapshot = snapshot_from_test_rows(vec![entry(3000)]);
            snapshot.completeness = SnapshotCompleteness::Raced;
            Ok(snapshot)
        },
        |_, _| unreachable!(),
    );
    assert_eq!(script.port_polls, SETTLE_ATTEMPTS_MAX);
    assert_eq!(report.ports, PortsStatus::PartiallyVerified);
    assert_eq!(report.visible_ports, target_on(&[3000]).ports);
}

#[test]
fn incomplete_snapshot_never_claims_ports_cleared() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run_snapshots(
        &[identity(18_422)],
        &target,
        |_| {
            let mut snapshot = snapshot_from_test_rows(Vec::new());
            snapshot.completeness = SnapshotCompleteness::Partial;
            snapshot.evidence_gaps.push(EvidenceGap::new(
                EvidenceImpact::SocketSet,
                EvidenceGapCode::OwnerPermissionDenied,
                None,
                Some(999),
                "permission denied",
            ));
            Ok(snapshot)
        },
        |_, _| ExitObservation::Exited,
    );

    assert_eq!(report.ports, PortsStatus::Unconfirmed);
    assert_eq!(script.port_polls, 1);
    assert_eq!(script.sleeps, 0);
    let lines = single_report_lines(&target, KillMode::Terminate, true, &report);
    assert!(
        lines[1].contains("post-kill snapshot was incomplete"),
        "{lines:?}"
    );
}

#[test]
fn raced_snapshot_retries_until_complete_snapshot_proves_cleared() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run_snapshots(
        &[identity(18_422)],
        &target,
        |poll| {
            let mut snapshot = snapshot_from_test_rows(Vec::new());
            if poll == 1 {
                snapshot.completeness = SnapshotCompleteness::Raced;
            }
            Ok(snapshot)
        },
        |_, _| ExitObservation::Exited,
    );

    assert_eq!(report.ports, PortsStatus::Cleared);
    assert_eq!(script.port_polls, 2);
    assert_eq!(script.sleeps, 1);
}

#[test]
fn supervisor_rebinding_during_exit_polling_reports_still_visible() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run(
        &[identity(18_422)],
        &target,
        |poll| {
            // Port is empty on poll 1, then a supervisor rebinds port 3000
            // before exit polling finishes.
            if poll == 1 {
                Ok(Vec::new())
            } else {
                Ok(vec![entry_with_pid(
                    3000,
                    Some(29_999),
                    Protocol::Tcp,
                    "new",
                )])
            }
        },
        |_, _| ExitObservation::Running,
    );

    assert_eq!(report.ports, PortsStatus::StillVisible);
    assert_eq!(report.running, vec![18_422]);
    assert!(
        report.survivors_with_visible_ports.is_empty(),
        "a replacement PID owning port 3000 must not mark PID 18422 as owning a visible port"
    );
    assert_eq!(script.port_polls, 2);
    let lines = single_report_lines(&target, KillMode::Terminate, true, &report);
    assert!(
        lines[0].contains("--tree --force"),
        "a survivor that no longer owns a visible port must not get the plain --pid retry: {lines:?}"
    );
}

#[test]
fn survivor_hint_uses_plain_retry_only_when_verified_identity_still_owns_a_port() {
    let target = target_on(&[3000]);
    let (owned_report, _) = Script::run(
        &[identity(18_422)],
        &target,
        |_| Ok(vec![entry(3000)]),
        |_, _| ExitObservation::Running,
    );
    assert_eq!(owned_report.survivors_with_visible_ports, vec![18_422]);
    let owned_lines = single_report_lines(&target, KillMode::Terminate, true, &owned_report);
    assert!(
        owned_lines[0].ends_with("; rerun `kick kill --pid 18422 --force` to send SIGKILL"),
        "{owned_lines:?}"
    );

    let (hijacked_report, _) = Script::run(
        &[identity(18_422)],
        &target,
        |_| {
            Ok(vec![entry_with_pid(
                3000,
                Some(99_999),
                Protocol::Tcp,
                "other",
            )])
        },
        |_, _| ExitObservation::Running,
    );
    assert_eq!(hijacked_report.ports, PortsStatus::StillVisible);
    assert_eq!(hijacked_report.survivors_with_visible_ports, [] as [u32; 0]);
    let hijacked_lines = single_report_lines(&target, KillMode::Terminate, true, &hijacked_report);
    assert!(
        hijacked_lines[0].contains("--tree --force"),
        "{hijacked_lines:?}"
    );
}

#[test]
fn an_exit_observed_later_ends_the_wait() {
    let target = target_on(&[3000]);
    let (report, script) = Script::run(
        &[identity(18_422)],
        &target,
        |_| Ok(Vec::new()),
        |poll, _| {
            if poll < 4 {
                ExitObservation::Running
            } else {
                ExitObservation::Exited
            }
        },
    );

    assert_eq!(report.exited, vec![18_422]);
    assert_eq!(report.running, [] as [u32; 0]);
    assert_eq!(report.unknown, []);
    assert_eq!(script.exit_polls, 4);
    assert_eq!(script.sleeps, 3);
}

#[test]
fn only_a_persistent_check_failure_is_unknown() {
    let target = target_on(&[]);
    let (report, _) = Script::run(
        &[identity(10), identity(20)],
        &target,
        |_| panic!("no ports were confirmed"),
        |_, identity| match identity.pid {
            // PID 10 fails once, then is seen running: running wins.
            10 => ExitObservation::Running,
            _ => ExitObservation::Unknown("EIO".to_owned()),
        },
    );

    assert_eq!(report.ports, PortsStatus::NotChecked);
    assert_eq!(report.running, vec![10]);
    assert_eq!(report.unknown, vec![(20, "EIO".to_owned())]);
}

fn report(exited: &[u32], running: &[u32], ports: PortsStatus) -> SettleReport {
    SettleReport {
        exited: exited.to_vec(),
        running: running.to_vec(),
        unknown: Vec::new(),
        ports,
        visible_ports: Vec::new(),
        survivors_with_visible_ports: Vec::new(),
    }
}

#[test]
fn single_report_states_exit_and_ports_separately() {
    let target = target_on(&[3000]);

    let lines = single_report_lines(
        &target,
        KillMode::Terminate,
        true,
        &report(&[18_422], &[], PortsStatus::Cleared),
    );
    assert_eq!(
        lines,
        [
            "PID 18422 (node) exited",
            "confirmed target ports are no longer visible",
        ]
    );
}

#[test]
fn single_report_warns_when_the_process_outlives_sigterm() {
    let target = target_on(&[3000]);

    let lines = single_report_lines(
        &target,
        KillMode::Terminate,
        true,
        &report(&[], &[18_422], PortsStatus::Cleared),
    );

    // Its ports closed, so a plain --pid retry would be refused: the hint
    // must name the scoped kill that can target a portless process.
    assert_eq!(
        lines[0],
        format!(
            "warning: PID 18422 (node) is still running {} after SIGTERM; it may still be shutting down; rerun `kick kill --pid 18422 --tree --force` to send SIGKILL (it also stops the process's children)",
            settle_window_text()
        )
    );
    assert_eq!(lines[1], "confirmed target ports are no longer visible");
}

#[test]
fn a_survivor_that_still_owns_its_port_gets_the_plain_retry() {
    let target = target_on(&[3000]);
    let mut settled = report(&[], &[18_422], PortsStatus::StillVisible);
    settled.survivors_with_visible_ports = vec![18_422];

    let lines = single_report_lines(&target, KillMode::Terminate, true, &settled);

    assert!(
        lines[0].ends_with("; rerun `kick kill --pid 18422 --force` to send SIGKILL"),
        "{lines:?}"
    );
}

#[test]
fn retry_hints_cover_several_survivors_and_unknown_ports() {
    use crate::model::Platform;

    for ports in [
        PortsStatus::NotChecked,
        PortsStatus::Unconfirmed,
        PortsStatus::RefreshFailed("boom".to_owned()),
    ] {
        let lines = single_report_lines(
            &target_on(&[3000]),
            KillMode::Terminate,
            true,
            &report(&[], &[18_422], ports),
        );
        assert!(lines[0].contains("--tree --force"), "{lines:?}");
    }

    assert_eq!(
        super::sigkill_retry_hint(Platform::Linux, KillMode::Terminate, &[7, 8], false),
        "; rerun `kick kill --pid PID --tree --force` for each to send SIGKILL (it also stops their children)"
    );
    assert_eq!(
        super::sigkill_retry_hint(Platform::Linux, KillMode::Terminate, &[], false),
        ""
    );
    assert_eq!(
        super::sigkill_retry_hint(Platform::Linux, KillMode::Force, &[7], true),
        ""
    );
    assert_eq!(
        super::sigkill_retry_hint(Platform::Windows, KillMode::Terminate, &[7], true),
        ""
    );
}

#[test]
fn single_report_never_suggests_force_after_force() {
    let target = target_on(&[3000]);

    let lines = single_report_lines(
        &target,
        KillMode::Force,
        true,
        &report(&[], &[18_422], PortsStatus::StillVisible),
    );

    assert!(lines[0].contains("after SIGKILL"), "{lines:?}");
    assert!(!lines[0].contains("--force"), "{lines:?}");
}

#[test]
fn single_report_without_a_start_identity_claims_nothing() {
    let target = target_on(&[3000]);

    let lines = single_report_lines(
        &target,
        KillMode::Terminate,
        false,
        &report(&[], &[], PortsStatus::Cleared),
    );

    assert!(lines[0].starts_with("warning: could not confirm that PID 18422"));
    assert!(!lines.iter().any(|line| line.ends_with("exited")));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn scoped_report_counts_exits_and_names_survivors() {
    let root = target_on(&[]);

    let all = scoped_report_lines(
        &root,
        KillMode::Terminate,
        3,
        &report(&[1, 2, 3], &[], PortsStatus::NotChecked),
    );
    assert_eq!(all, ["all 3 signalled process(es) exited"]);

    let some = scoped_report_lines(
        &root,
        KillMode::Terminate,
        3,
        &report(&[1], &[2, 3], PortsStatus::NotChecked),
    );
    assert_eq!(some[0], "1 of 3 signalled process(es) exited");
    assert!(
        some[1].starts_with("warning: PID(s) 2, 3 still running"),
        "{some:?}"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn scoped_report_flags_members_without_a_start_identity() {
    let root = target_on(&[]);

    let lines = scoped_report_lines(
        &root,
        KillMode::Terminate,
        2,
        &report(&[1], &[], PortsStatus::NotChecked),
    );

    assert_eq!(
        lines,
        [
            "1 of 2 signalled process(es) exited",
            "warning: could not confirm exit for 1 signalled process(es) without a start identity",
        ]
    );
}

#[test]
fn windows_reports_never_suggest_sigkill() {
    let mut target = target_on(&[3000]);
    target.platform = Platform::Windows;

    let lines = single_report_lines(
        &target,
        KillMode::Terminate,
        true,
        &report(&[], &[18_422], PortsStatus::Cleared),
    );

    assert!(!lines[0].contains("SIGKILL"), "{lines:?}");
}

#[test]
fn settle_window_text_matches_the_poll_budget() {
    assert_eq!(settle_window_text(), "2.0s");
}
