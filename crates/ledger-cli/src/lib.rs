//! What `ledger-capture` takes for a person: the question every capture asks, a
//! browser session on hosts they approve (`web`), and another client's traffic through
//! mitmproxy on such hosts (`proxy`). A library so that a test of the server can
//! capture a page on loopback the way the person's tool does; the server itself never
//! links it.

mod browser;
pub mod proxy;
pub mod web;

use anyhow::{bail, ensure};

/// The one question every capture asks: the person types `expected` to go ahead.
/// `answer` is `None` when nobody is at a terminal to be asked; `nothing` says what
/// was then not done.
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
        bail!("a live capture is taken by a person at a terminal, and this is not one; {nothing}");
    };
    ensure!(
        answer(question)?.trim() == expected,
        "that is not {named}; {nothing}"
    );
    Ok(())
}
