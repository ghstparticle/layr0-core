//! Scorer CLI + ISOLATION HARNESS — ORCHESTRATOR-OWNED. Agents do not edit this.
//!
//! `guarded_run` is the robustness oracle: it wraps every `run()` call with
//! catch_unwind + a per-case timeout + a process address-space rlimit, and is the
//! SOLE producer of Outcome::Panic/Timeout/Oom. `passed()` (lib.rs) is the loss
//! function. Both are off-limits to implementing agents.
//!
//! Usage:
//!   layr0-stress score --seed <u64> --n <N>                 # dev: aggregate + capped fail list
//!   layr0-stress score --holdout-seed-file <PATH> --n <N>   # holdout: AGGREGATE ONLY
//!   layr0-stress count --seed <u64> --n <N>                 # category histogram (probe.sh)

use std::process::exit;
use std::sync::mpsc;
use std::time::Duration;

use layr0_stress::{gen, passed, run, Case, Family, Outcome};

const FAIL_CAP: usize = 25;
const PER_CASE_TIMEOUT_MS: u64 = 1500;
/// Address-space cap for the OOM backstop. A genuine alloc-bomb trips this and
/// aborts the process loudly (v1 limitation: thread-model OOM is coarse — it
/// surfaces the case in flight via the progress marker rather than a per-case
/// Outcome::Oom; the Oom variant is reserved for a future subprocess runner).
const RLIMIT_AS_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

fn set_rlimit_as() {
    let rl = libc::rlimit {
        rlim_cur: RLIMIT_AS_BYTES,
        rlim_max: RLIMIT_AS_BYTES,
    };
    // SAFETY: writing a well-formed rlimit; failure is non-fatal (backstop only).
    unsafe {
        libc::setrlimit(libc::RLIMIT_AS, &rl);
    }
}

fn panic_msg(e: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = e.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = e.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic (non-string payload)".to_string()
    }
}

/// The robustness oracle. Runs `run(case)` on a worker thread under catch_unwind;
/// a panic => Outcome::Panic, no result within the budget => Outcome::Timeout.
fn guarded_run(case: &Case) -> Outcome {
    let c = case.clone();
    let (tx, rx) = mpsc::channel::<Outcome>();
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&c)));
        let _ = tx.send(r.unwrap_or_else(|e| Outcome::Panic(panic_msg(e))));
    });
    rx.recv_timeout(Duration::from_millis(PER_CASE_TIMEOUT_MS))
        .unwrap_or(Outcome::Timeout) // worker leaks on hang; acceptable for a bounded run
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn main() {
    // Suppress the default panic hook: an unhardened layr0 may panic on many R
    // cases and we don't want 500 backtraces on stderr — catch_unwind records them.
    std::panic::set_hook(Box::new(|_| {}));
    set_rlimit_as();

    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let n: usize = arg("--n").and_then(|s| s.parse().ok()).unwrap_or(500);

    let (seed, holdout) = if let Some(p) = arg("--holdout-seed-file") {
        let s = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| {
                eprintln!("cannot read holdout seed {p}: {e}");
                exit(2)
            })
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|e| {
                eprintln!("holdout seed not a u64: {e}");
                exit(2)
            });
        (s, true)
    } else {
        (arg("--seed").and_then(|s| s.parse().ok()).unwrap_or(1), false)
    };

    let cases = gen(seed, n);

    if mode == "count" {
        use std::collections::BTreeMap;
        let mut h: BTreeMap<&str, usize> = BTreeMap::new();
        for c in &cases {
            *h.entry(c.category).or_default() += 1;
        }
        for (k, v) in h {
            println!("{v:5}  {k}");
        }
        println!("total {}", cases.len());
        return;
    }
    if mode != "score" {
        eprintln!("usage: layr0-stress score|count --seed N --n N | score --holdout-seed-file P --n N");
        exit(2);
    }

    let (mut rp, mut rt, mut sp, mut st) = (0u32, 0u32, 0u32, 0u32);
    let mut fails: Vec<(String, &str, String)> = Vec::new();
    for c in &cases {
        let o = guarded_run(c);
        let ok = passed(c, &o);
        match c.family {
            Family::Robustness => {
                rt += 1;
                if ok {
                    rp += 1
                }
            }
            Family::Security => {
                st += 1;
                if ok {
                    sp += 1
                }
            }
        }
        if !ok && !holdout && fails.len() < FAIL_CAP {
            fails.push((c.id.clone(), c.category, format!("{o:?}")));
        }
    }

    let total = (rt + st).max(1);
    let score = (rp + sp) as f64 / total as f64;
    println!("R {rp}/{rt}  S {sp}/{st}  score {score:.4}");

    if !holdout {
        if fails.is_empty() {
            println!("dev: all pass");
        } else {
            println!("dev fails (capped at {FAIL_CAP}):");
            for (id, cat, o) in &fails {
                println!("  {id}  [{cat}]  {o}");
            }
        }
    }
    if rp != rt || sp != st {
        exit(1);
    }
}
