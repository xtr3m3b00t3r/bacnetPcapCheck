//! Demo recordings: the synthetic captures behind the site's videos, and the one command that
//! re-renders every tape with VHS (spec #30, ticket #37).
//!
//! The captures and the binary are built into `demo/` (gitignored); the tapes are committed
//! there and write the videos the landing page serves. The recordings themselves are media and
//! deliberately untested: the check is watching them.

use std::io;
use std::path::Path;
use std::process::Command;

use baccheck_core::report::IssueId;

/// One recording: its file stem, its on-page title, and the synthetic capture it runs.
pub struct Demo {
    pub slug: &'static str,
    pub title: &'static str,
    pub capture: fn() -> Vec<u8>,
}

/// The hero recording: the multi-finding capture, then the report scrolled from top to bottom.
pub fn hero() -> Demo {
    Demo {
        slug: "hero",
        title: "From capture to report",
        capture: baccheck_synth::sample_capture,
    }
}

/// The ten per-detector recordings, in `IssueId::ALL` order: one synthetic capture each, built
/// to fire only its own detector.
pub fn demos() -> impl Iterator<Item = Demo> {
    IssueId::ALL.into_iter().map(|issue| Demo {
        slug: issue.as_str(),
        title: issue.spec().display_name,
        capture: capture_for(issue),
    })
}

/// The hero first, then the ten detector recordings, in page and render order.
pub fn all() -> impl Iterator<Item = Demo> {
    std::iter::once(hero()).chain(demos())
}

fn capture_for(issue: IssueId) -> fn() -> Vec<u8> {
    match issue {
        IssueId::DuplicateDeviceId => baccheck_synth::duplicate_device_id_capture,
        IssueId::BroadcastStorm => baccheck_synth::broadcast_storm_capture,
        IssueId::UnresponsiveDevice => baccheck_synth::unresponsive_device_capture,
        IssueId::DuplicateBbmd => baccheck_synth::duplicate_bbmd_capture,
        IssueId::IncompleteBdt => baccheck_synth::incomplete_bdt_capture,
        IssueId::ForeignDeviceRegistrationFailure => {
            baccheck_synth::foreign_device_registration_capture
        }
        IssueId::SegmentationMisuse => baccheck_synth::segmentation_misuse_capture,
        IssueId::UnicastIAm => baccheck_synth::unicast_i_am_capture,
        IssueId::RoutingRejection => baccheck_synth::routing_rejection_capture,
        IssueId::ConfirmedServiceRetransmission => {
            baccheck_synth::confirmed_service_retransmission_capture
        }
    }
}

impl Demo {
    /// The capture file name, and the report stem the CLI derives from it.
    pub fn capture_name(&self) -> String {
        format!("{}.pcap", self.slug)
    }

    /// The video the landing page loads, relative to the site root.
    pub fn video_name(&self) -> String {
        format!("{}.mp4", self.slug)
    }

    /// The committed tape that renders this recording.
    pub fn tape_name(&self) -> String {
        format!("{}.tape", self.slug)
    }
}

/// Writes every demo capture into `demo/captures/`.
pub fn write_captures(root: &Path) -> io::Result<()> {
    let dir = root.join("demo/captures");
    std::fs::create_dir_all(&dir)?;
    for demo in all() {
        std::fs::write(dir.join(demo.capture_name()), (demo.capture)())?;
    }
    Ok(())
}

/// Re-renders every recording: writes the captures, builds the CLI, then runs each tape with
/// VHS. Media outputs are `docs/demo/*.mp4` (committed, loaded by the landing page) and
/// `demo/gifs/*.gif` (ignored).
pub fn render(root: &Path) -> Result<(), String> {
    let tapes = "demo/tapes";
    let outputs = ["docs/demo", "demo/gifs"];
    for tool in ["vhs", "ttyd", "ffmpeg"] {
        if Command::new(tool).arg("--version").output().is_err() {
            return Err(format!(
                "{tool} is not on PATH. Install the demo tools first: see demo/README.md."
            ));
        }
    }
    write_captures(root).map_err(|e| format!("cannot write the demo captures: {e}"))?;

    let status = Command::new("cargo")
        .args([
            "build",
            "--quiet",
            "-p",
            "baccheck-cli",
            "--bin",
            "baccheck",
        ])
        .current_dir(root)
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err("cargo build failed; no recording was rendered".to_string());
    }
    // The tapes run `baccheck`, and `xtask show-report` for the typed report (this very binary).
    let bin = root.join("demo/bin/baccheck");
    std::fs::create_dir_all(root.join("demo/bin"))
        .and_then(|()| std::fs::copy(root.join("target/debug/baccheck"), &bin))
        .and_then(|_| std::fs::copy(std::env::current_exe()?, root.join("demo/bin/xtask")))
        .map_err(|e| format!("cannot stage the demo binaries: {e}"))?;

    let config = root.join("demo/.config");
    // Acknowledge the one-time first-run notice in the demo's own config directory: it must not
    // appear in a recording, and the recording must not touch the real user config.
    Command::new(&bin)
        .arg(root.join("demo/captures/hero.pcap"))
        .env("XDG_CONFIG_HOME", &config)
        .output()
        .map_err(|e| format!("cannot acknowledge the first-run notice: {e}"))?;

    for dir in outputs {
        std::fs::create_dir_all(root.join(dir)).map_err(|e| format!("cannot create {dir}: {e}"))?;
    }

    for demo in all() {
        let tape = root.join(tapes).join(demo.tape_name());
        eprintln!("rendering {tapes}/{}", demo.tape_name());
        let status = Command::new("vhs")
            .arg(&tape)
            .current_dir(root)
            .env("XDG_CONFIG_HOME", &config)
            .status()
            .map_err(|e| format!("cannot run vhs: {e}"))?;
        if !status.success() {
            return Err(format!("vhs failed on {tapes}/{}", demo.tape_name()));
        }
    }
    Ok(())
}
