//! Local LLM commentary: every few seconds the last N dashboard logs are sent to an Ollama
//! server (default model `qwen3:8b`) which explains in plain words what is going on. The answer
//! is shown in its own panel of the dashboard, below the Jev log. Nothing leaves the machine
//! unless `--llm-url` points elsewhere.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use serde::Deserialize;
use serde_json::json;

use crate::dashboard::Dashboard;

/// CPU inference of an 8B model can be slow.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

pub struct LlmConfig {
    /// Base URL of the Ollama server, e.g. `http://127.0.0.1:11434`.
    pub url: String,
    pub model: String,
    /// How many of the last logs are sent.
    pub logs: usize,
    /// Minimum time between two analyses.
    pub interval: Duration,
    pub ports: Vec<u16>,
}

#[derive(Deserialize)]
struct ChatResponse {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    content: String,
}

fn system_prompt(ports: &[u16]) -> String {
    let ports = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "You are the analyst of eBPF Port Sentinel, a tool that watches the TCP ports [{ports}] of \
a RabbitMQ broker and records the first bytes of every new connection. Usual ports: 5672 AMQP \
0-9-1/1.0, 1883 MQTT, 5552 RabbitMQ stream, 15672 HTTP management. Each log line is: time, \
status, connection (client -> server), details. MATCH = the protocol is the one expected on the \
port; MISMATCH = another protocol, or unknown bytes, on a port that expects a specific one; \
UNSURE = the validator was not sure; UNCHECKED = no expectation for that port; ERROR = a problem \
of the tool itself.\n\
Explain what is happening: which protocols show up, whether the traffic is normal, and anything \
suspicious. Always name the senders by their IP address (the client side of `client -> server`), \
e.g. \"10.0.0.5 sent HTTP to the AMQP port 5672\". Group connections by sender IP, say how many \
connections each made and to which ports, and put the IPs with MISMATCH/UNSURE first. Every \
MISMATCH or UNSURE row is suspicious: say so for its sender, and only say the traffic is clean \
when there is none. Never \
invent an address that is not in the logs. Be concise: at most 8 short lines, plain text, no \
markdown, no preamble."
    )
}

/// Drop a `<think>...</think>` block (reasoning models) and surrounding blanks.
fn clean(content: &str) -> String {
    let mut s = content;
    if let Some(end) = s.rfind("</think>") {
        s = &s[end + "</think>".len()..];
    }
    s.trim().to_owned()
}

async fn explain(http: &reqwest::Client, cfg: &LlmConfig, logs: &[String]) -> anyhow::Result<String> {
    // Rough budget: ~80 tokens per log row plus the instructions and the answer.
    let num_ctx = (logs.len() * 80 + 1536).clamp(4096, 32768);
    let payload = json!({
        "model": cfg.model,
        "stream": false,
        "think": false,
        "options": { "temperature": 0.2, "num_ctx": num_ctx },
        "messages": [
            { "role": "system", "content": system_prompt(&cfg.ports) },
            { "role": "user", "content": format!(
                "Last {} log lines, oldest first:\n{}", logs.len(), logs.join("\n")) },
        ],
    });
    log::debug!("ollama request: {payload}");
    let url = format!("{}/api/chat", cfg.url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .json(&payload)
        .send()
        .await
        .with_context(|| format!("cannot reach Ollama at {url} (is Ollama running? in Docker, build the image with WITH_OLLAMA=true and run `make up`)"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("Ollama returned {status}: {}", body.trim());
    }
    let resp: ChatResponse = resp.json().await.context("decoding the Ollama response")?;
    let text = clean(&resp.message.content);
    anyhow::ensure!(!text.is_empty(), "the model returned an empty answer");
    Ok(text)
}

/// Analyse the recent logs whenever there is something new, one request at a time, until the
/// task is aborted.
pub async fn run(cfg: LlmConfig, dash: Arc<Dashboard>) {
    let http = match reqwest::Client::builder().timeout(REQUEST_TIMEOUT).build() {
        Ok(h) => h,
        Err(e) => return dash.llm_failed(format!("cannot build the HTTP client: {e}")),
    };
    let mut tick = tokio::time::interval(cfg.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_seq = 0;
    loop {
        tick.tick().await;
        let (seq, logs) = dash.recent_logs(cfg.logs);
        if seq == last_seq || logs.is_empty() {
            continue;
        }
        // Even after a failure wait for new logs before asking again.
        last_seq = seq;
        dash.llm_thinking(logs.len());
        match explain(&http, &cfg, &logs).await {
            Ok(text) => dash.llm_result(logs.len(), text),
            Err(e) => dash.llm_failed(format!("{e:#}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_drops_the_thinking_block() {
        assert_eq!(clean("<think>\nhmm\n</think>\n\nAll fine.\n"), "All fine.");
        assert_eq!(clean("  plain "), "plain");
    }

    #[test]
    fn prompt_asks_for_sender_addresses() {
        assert!(system_prompt(&[5672]).contains("IP address"));
    }

    #[test]
    fn prompt_lists_the_ports() {
        assert!(system_prompt(&[5672, 1883]).contains("[5672, 1883]"));
    }
}
