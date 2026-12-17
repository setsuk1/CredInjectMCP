//! `credinject expand`: replaces `{{credential.<ref>.<field>[:<encoding>]}}`
//! placeholders in the string values of one JSON document. An MCP server that
//! integrates CredInject pipes its tool arguments through this command, so the
//! agent writes placeholders and the values never pass through the model.
//! Expanded values exist only in memory; errors never contain a value.
use crate::{
    daemon::DaemonState,
    deployment::{
        CREDENTIAL_ENCODINGS, MAX_TEMPLATE_BYTES, encode_credential_value,
        next_credential_placeholder, split_credential_spec,
    },
};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::Arc,
};

/// Reads at most 1 MiB of stdin; anything larger is rejected.
pub(crate) fn read_expand_input(reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_TEMPLATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("could not read expand input")?;
    if bytes.len() > MAX_TEMPLATE_BYTES {
        bail!("expand input exceeds 1 MiB");
    }
    Ok(bytes)
}

/// Expands every placeholder in the JSON document `input` for `identity`.
/// Output is compact JSON. Input without placeholders is returned unchanged
/// (compact form). Any failure fails closed: the caller prints nothing.
pub(crate) async fn expand_document(
    state: Arc<DaemonState>,
    identity: &str,
    input: &[u8],
) -> Result<String> {
    let mut document: Value =
        serde_json::from_slice(input).context("expand input is not valid JSON")?;

    // Pass 1: collect the fields requested per credential reference.
    let mut requests: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for_each_string(&mut document, &mut |text: &mut String| {
        rewrite_placeholders(text, |reference, field, _encoding| {
            requests
                .entry(reference.to_owned())
                .or_default()
                .insert(field.to_owned());
            Ok(String::new())
        })
        .map(|_| ())
    })?;

    // Pass 2: substitute the resolved values, encoded per placeholder.
    if !requests.is_empty() {
        let values = state.expand_batch(identity, &requests).await?;
        for_each_string(&mut document, &mut |text: &mut String| {
            let expanded = rewrite_placeholders(text, |reference, field, encoding| {
                let secret = values
                    .get(reference)
                    .and_then(|fields| fields.get(field))
                    .context("credential field not resolved")?;
                encode_credential_value(secret, encoding)
            })?;
            *text = expanded;
            Ok(())
        })?;
    }

    let output = serde_json::to_string(&document)?;
    if output.len() > MAX_TEMPLATE_BYTES * 4 {
        bail!("expanded output exceeds 4 MiB");
    }
    Ok(output)
}

/// Rewrites one string. `replace` receives (reference, field, encoding) for each
/// placeholder and returns its replacement text. Placeholders are parsed with the
/// deployment template syntax; a malformed one is an error.
fn rewrite_placeholders(
    text: &str,
    mut replace: impl FnMut(&str, &str, &str) -> Result<String>,
) -> Result<String> {
    let mut output = String::with_capacity(text.len());
    let mut remaining = text;
    while let Some((before, spec, after)) = next_credential_placeholder(remaining)? {
        output.push_str(before);
        let (lookup, encoding) = split_credential_spec(spec);
        let (reference, field) = lookup
            .split_once('.')
            .context("Credential placeholder must be {{credential.<ref>.<field>}}")?;
        if reference.is_empty() || field.is_empty() {
            bail!("Credential placeholder must name a reference and a field");
        }
        if !CREDENTIAL_ENCODINGS.contains(&encoding) {
            bail!("unsupported Credential placeholder encoding");
        }
        output.push_str(&replace(reference, field, encoding)?);
        remaining = after;
    }
    output.push_str(remaining);
    if output.len() > MAX_TEMPLATE_BYTES * 4 {
        bail!("expanded output exceeds 4 MiB");
    }
    Ok(output)
}

/// Visits every string value in objects and arrays. Object keys are not visited.
fn for_each_string(
    value: &mut Value,
    visit: &mut dyn FnMut(&mut String) -> Result<()>,
) -> Result<()> {
    match value {
        Value::String(text) => visit(text),
        Value::Array(items) => items
            .iter_mut()
            .try_for_each(|item| for_each_string(item, visit)),
        Value::Object(map) => map
            .values_mut()
            .try_for_each(|item| for_each_string(item, visit)),
        _ => Ok(()),
    }
}

