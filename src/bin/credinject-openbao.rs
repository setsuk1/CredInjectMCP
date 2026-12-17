
#[path = "../openbao_adapter.rs"]
mod openbao;

use openbao::{Adapter, AdapterError, PROTOCOL};
use serde_json::{Value, json};
use std::{env, path::PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn config_path() -> Result<PathBuf, AdapterError> {
    let mut args = env::args_os().skip(1);
    let mut path = None;
    while let Some(arg) = args.next() {
        if arg != "--config" || path.is_some() {
            return Err(AdapterError::invalid_config());
        }
        path = args.next().map(PathBuf::from);
        if path.is_none() {
            return Err(AdapterError::invalid_config());
        }
    }
    path.ok_or_else(AdapterError::invalid_config)
}

fn error_reply(id: Value, error: AdapterError) -> Value {
    json!({
        "jsonrpc":"2.0",
        "id":id,
        "error":{
            "code":-32000,
            "message":error.message(),
            "data":{"code":error.code()}
        }
    })
}

async fn run() -> Result<(), AdapterError> {
    let mut adapter = config_path().and_then(Adapter::load);
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    let mut line = String::new();
    let mut initialized = false;

    loop {
        line.clear();
        if input
            .read_line(&mut line)
            .await
            .map_err(|_| AdapterError::unavailable())?
            == 0
        {
            break;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => {
                let reply = error_reply(Value::Null, AdapterError::invalid_data());
                write_reply(&mut output, &reply).await?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

        let reply = if method == "backend.initialize" {
            match &mut adapter {
                Ok(adapter) => {
                    match if params.get("protocol").and_then(Value::as_str) == Some(PROTOCOL) {
                        adapter.initialize().await
                    } else {
                        Err(AdapterError::invalid_data())
                    } {
                        Ok(()) => {
                            initialized = true;
                            json!({
                                "jsonrpc":"2.0","id":id,
                                "result":{
                                    "protocol":PROTOCOL,
                                    "backend_id":adapter.backend_id(),
                                    "capabilities":{
                                        "list":true,"describe":true,"resolve":true,
                                        "write":true,"revision":true,"watch":false
                                    }
                                }
                            })
                        }
                        Err(error) => error_reply(id, error),
                    }
                }
                Err(error) => error_reply(id, *error),
            }
        } else if !initialized {
            error_reply(id, AdapterError::invalid_data())
        } else {
            match &mut adapter {
                Ok(adapter) => match adapter.handle(method, params).await {
                    Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
                    Err(error) => error_reply(id, error),
                },
                Err(error) => error_reply(id, *error),
            }
        };
        write_reply(&mut output, &reply).await?;
    }
    Ok(())
}

async fn write_reply(output: &mut tokio::io::Stdout, reply: &Value) -> Result<(), AdapterError> {
    let bytes = serde_json::to_vec(reply).map_err(|_| AdapterError::invalid_data())?;
    output
        .write_all(&bytes)
        .await
        .map_err(|_| AdapterError::unavailable())?;
    output
        .write_all(b"\n")
        .await
        .map_err(|_| AdapterError::unavailable())?;
    output
        .flush()
        .await
        .map_err(|_| AdapterError::unavailable())?;
    Ok(())
}

#[tokio::main]
async fn main() {
    if run().await.is_err() {
        // The parent process discards stderr. Keep this binary silent even on
        // configuration and transport failures; all diagnostics use fixed RPC
        // codes and messages.
        std::process::exit(1);
    }
}
