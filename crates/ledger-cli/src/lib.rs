//! What `ledger-capture` takes for a person: the checks every capture passes before it
//! starts, a browser session on hosts they approve (`web`), and another client's
//! traffic through mitmproxy on such hosts (`proxy`). A library so that a test of the
//! server can capture a page on loopback the way the person's tool does; the server
//! itself never links it.

mod browser;
pub mod proxy;
pub mod web;

use anyhow::{bail, ensure};

const NOBODY: &str = "a live capture is taken by a person at a terminal, and this is not one";

/// The question a capture asks when the command line does not approve it: the person
/// types `expected` to go ahead. `answer` is `None` when nobody is at a terminal to be
/// asked; `nothing` says what was then not done.
///
/// # Errors
/// Nobody is there to answer, or the answer is not `expected`.
pub fn gate(
    answer: Option<impl FnOnce(&str) -> std::io::Result<String>>,
    question: &str,
    expected: &str,
    named: &str,
    nothing: &str,
) -> anyhow::Result<()> {
    let Some(answer) = answer else {
        bail!("{NOBODY}; {nothing}");
    };
    ensure!(
        answer(question)?.trim() == expected,
        "that is not {named}; {nothing}"
    );
    Ok(())
}

/// For a capture the command line approves, as the hosts `--host` names: nothing is
/// asked, and the person is told `notice` before anything starts. `tell` is `None`
/// when nobody is at a terminal; `nothing` says what was then not done.
///
/// # Errors
/// Nobody is at a terminal, or telling them fails.
pub fn notify(
    tell: Option<impl FnOnce(&str) -> std::io::Result<()>>,
    notice: &str,
    nothing: &str,
) -> anyhow::Result<()> {
    let Some(tell) = tell else {
        bail!("{NOBODY}; {nothing}");
    };
    Ok(tell(notice)?)
}
