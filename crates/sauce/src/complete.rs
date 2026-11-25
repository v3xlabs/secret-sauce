use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsStr,
    fs,
    time::{Duration, Instant},
};

use clap_complete::engine::CompletionCandidate;
use sauce::format;

use crate::{
    files::{declared_files, sauce_files},
    manifest::source_root,
    manifest_cache,
};

const BASH_COMPLETION_TYPE: &str = "_CLAP_COMPLETE_COMP_TYPE";

/// Other programs set `COMPLETE`, which would make a normal run print a script.
pub const VARIABLE: &str = "SAUCE_COMPLETE";

/// Shells expect a completion within about 20 ms, and startup takes the rest.
const SEARCH_BUDGET: Duration = Duration::from_millis(8);

pub fn names(current: &OsStr) -> Vec<CompletionCandidate> {
    candidates(current, false, false)
}

pub fn patterns(current: &OsStr) -> Vec<CompletionCandidate> {
    candidates(current, true, false)
}

pub fn leftovers(current: &OsStr) -> Vec<CompletionCandidate> {
    candidates(current, true, true)
}

fn candidates(current: &OsStr, patterns: bool, leftovers: bool) -> Vec<CompletionCandidate> {
    let Some(current) = current.to_str() else {
        return Vec::new();
    };
    let (quote, current) = match current.chars().next() {
        Some(quote @ ('\'' | '"')) => (Some(quote), &current[1..]),
        _ => (None, current),
    };
    let patterns = patterns && quote.is_none();
    // `clap_complete` removes the variable of the shell before it asks for candidates.
    let bash = env::var_os(BASH_COMPLETION_TYPE).is_some();
    // bash inserts a candidate as it is; zsh and fish escape it themselves.
    let star = if bash { "\\*" } else { "*" };
    let opened = |text: &str| match quote {
        Some(quote) if bash => format!("{quote}{text}"),
        _ => text.to_owned(),
    };
    let Ok(flake) = fs::canonicalize(".") else {
        return Vec::new();
    };
    let root = source_root(&flake);
    let saved = manifest_cache::saved(&flake);
    let secrets = saved
        .as_ref()
        .map_or_else(BTreeMap::new, manifest_cache::Saved::secrets);
    let started = Instant::now();
    let until = started + SEARCH_BUDGET;
    let mut files = sauce_files(root, Some(started + SEARCH_BUDGET * 3 / 4), &mut Vec::new());
    if leftovers {
        let declared = declared_files(&secrets, root);
        files.retain(|path| !declared.contains(path));
    }
    let mut on_disk = Vec::new();
    for path in files {
        if Instant::now() >= until {
            break;
        }
        if let Ok(Ok((name, _))) = format::load(&path).map(|text| format::look(&text)) {
            on_disk.push(name);
        }
    }
    let mut known: BTreeSet<String> = on_disk
        .into_iter()
        .filter(|name| !leftovers || !secrets.contains_key(name))
        .map(|name| name.to_string())
        .collect();
    if !leftovers {
        known.extend(secrets.keys().map(ToString::to_string));
    }

    let mut found = BTreeSet::new();
    for name in known {
        let Some(rest) = name.strip_prefix(current) else {
            continue;
        };
        // Readline closes a quote after a completed word.
        let in_quote = bash && quote.is_some();
        match rest.find('/').filter(|_| !in_quote) {
            Some(slash) => {
                let folder = format!("{current}{}", &rest[..=slash]);
                if patterns {
                    found.insert(format!("{folder}{star}"));
                }
                found.insert(opened(&folder));
            }
            None => {
                found.insert(opened(&name));
            }
        }
    }
    if patterns && current.ends_with('/') && !found.is_empty() {
        found.insert(format!("{current}{star}"));
    }
    found.into_iter().map(CompletionCandidate::new).collect()
}
