//! The destination, never the absence of a metadata device, proves locality.
//! Bind the phase to the entire device record (including ancestry) and, during
//! hydration, to the exact metadata device and source we started with.
use crate::thin::{Dev, Thin};
use ring::digest::{SHA256, digest};
use std::io::Write;

#[derive(Debug, PartialEq)]
pub(super) enum State {
    Fresh,
    Preparing(Dev),
    Copying(Dev, Dev),
    Finishing(Dev, Dev),
    Local(Dev),
}

impl State {
    pub(super) fn destination(&self) -> Option<&Dev> {
        match self {
            Self::Fresh => None,
            Self::Preparing(d) | Self::Copying(d, _) | Self::Finishing(d, _) | Self::Local(d) => {
                Some(d)
            }
        }
    }
}

fn fingerprint(d: &Dev) -> String {
    crate::hex(digest(&SHA256, d.record().as_bytes()).as_ref())
}

fn hash(name: &str, phase: &str, d: &Dev, meta: &str) -> String {
    let input = format!("{name}\0{phase}\0{}\0{meta}", d.record());
    crate::hex(digest(&SHA256, input.as_bytes()).as_ref())
}

fn seal(name: &str, phase: &str, d: &Dev, meta: &str) -> String {
    let hash = hash(name, phase, d, meta);
    Dev {
        info: format!("{phase}:{meta}:{hash} {}", d.info),
        ..d.clone()
    }
    .record()
}

pub(super) fn load(thin: &Thin, name: &str) -> Result<State, String> {
    let dst = thin.checked(name)?;
    let meta = thin.checked(&format!("{name}.clone"))?;
    decode(thin, name, dst, meta)
}

fn decode(
    thin: &Thin,
    name: &str,
    dst: Option<Dev>,
    mut meta: Option<Dev>,
) -> Result<State, String> {
    let invalid = || format!("{name}: missing or inconsistent volume state");
    let staged = dst.is_none();
    let mut d = match dst {
        Some(d) => d,
        None if meta.is_none() => return Ok(State::Fresh),
        None => thin.checked(&format!("{name}.new"))?.ok_or_else(invalid)?,
    };
    // checked() already verified a canonical record. Compare its seal directly
    // rather than serializing the sealed record again on every reconcile.
    let sealed = std::mem::take(&mut d.info);
    let (tag, info) = sealed.split_once(' ').ok_or_else(invalid)?;
    let (phase, rest) = tag.split_once(':').ok_or_else(invalid)?;
    let (expected, actual) = rest.split_once(':').ok_or_else(invalid)?;
    d.info = info.to_owned();
    // Thin assigns the metadata id only after preparation.
    if phase == "preparing" {
        meta.as_mut().ok_or_else(invalid)?.id = 0;
    }
    if actual != hash(name, phase, &d, expected)
        || meta.as_ref().is_some_and(|c| fingerprint(c) != expected)
    {
        return Err(invalid());
    }
    match (staged, phase, meta) {
        (true, "preparing" | "copying", Some(_)) => Ok(State::Preparing(d)),
        (false, "local" | "complete", None) => Ok(State::Local(d)),
        (false, "copying", Some(c)) => Ok(State::Copying(d, c)),
        (false, "flushed" | "complete", Some(c)) => Ok(State::Finishing(d, c)),
        _ => Err(invalid()),
    }
}

/// Only fully published local devices may be snapshot origins.
pub(crate) fn capture(thin: &Thin, name: &str) -> Result<Option<Dev>, String> {
    match load(thin, name)? {
        State::Local(d) => Ok(Some(d)),
        _ => Ok(None),
    }
}

fn replace(thin: &Thin, name: &str, record: &str) -> Result<(), String> {
    let err = |e| format!("{name}: {e}");
    let mut tmp = tempfile::NamedTempFile::new_in(&thin.dir).map_err(err)?;
    tmp.write_all(record.as_bytes()).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    tmp.persist(thin.dir.join(name)).map_err(|e| err(e.error))?;
    thin.sync_dir().map_err(err)
}

/// Publication consumes .new by rename. Only its sealed presence proves a
/// stranded .clone was never exposed, even if the host lost its mappings.
pub(super) fn prepare(thin: &Thin, name: &str, c: &Dev) -> Result<(), String> {
    let new = format!("{name}.new");
    let d = thin
        .checked(&new)?
        .ok_or_else(|| format!("missing {new}"))?;
    replace(thin, &new, &seal(name, "preparing", &d, &fingerprint(c)))
}

pub(crate) fn local_record(name: &str, d: &Dev) -> String {
    seal(name, "local", d, "")
}

/// A local disk needs no metadata ID. Seal its initial reservation for the
/// final name, but keep it under .new until create_thin/create_snap succeeds.
/// A stranded .new alone is always Fresh, even if its seal is valid.
pub(crate) fn create_local(
    thin: &Thin,
    name: &str,
    d: &Dev,
    origin: Option<&str>,
    raw: Option<&str>,
) -> Result<(), String> {
    let new = format!("{name}.new");
    thin.create_with(&new, d, origin, raw, |d| local_record(name, d))?;
    if thin.checked(&format!("{name}.clone"))?.is_some() {
        return Err(format!("{name}: inconsistent clone metadata"));
    }
    thin.rename(&new, name)
}

pub(super) fn publish_clone(thin: &Thin, name: &str) -> Result<(), String> {
    let new = format!("{name}.new");
    // Bind publication to the very same metadata record we validate.
    let Some(meta) = thin.checked(&format!("{name}.clone"))? else {
        return Err(format!("{name}: inconsistent clone metadata"));
    };
    let identity = fingerprint(&meta);
    let State::Preparing(d) = decode(thin, name, thin.checked(name)?, Some(meta))? else {
        return Err(format!("{name}: clone not prepared"));
    };
    replace(thin, &new, &seal(name, "copying", &d, &identity))?;
    thin.rename(&new, name)
}

pub(super) fn flushed(thin: &Thin, name: &str, d: &Dev, c: &Dev) -> Result<(), String> {
    if load(thin, name)? != State::Copying(d.clone(), c.clone()) {
        return Err(format!("{name}: clone changed during hydration"));
    }
    replace(thin, name, &seal(name, "flushed", d, &fingerprint(c)))
}

pub(super) fn complete(thin: &Thin, name: &str, d: &Dev, c: &Dev) -> Result<(), String> {
    if load(thin, name)? != State::Finishing(d.clone(), c.clone()) {
        return Err(format!("{name}: clone changed during promotion"));
    }
    replace(thin, name, &seal(name, "complete", d, &fingerprint(c)))
}

#[cfg(test)]
#[path = "../../tests/unit/volume_state.rs"]
mod tests;
