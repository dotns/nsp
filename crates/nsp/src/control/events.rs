//! Bounded event notifications; configuration responses remain authoritative.

use super::*;
use tokio::sync::watch;

const FRAME_LIMIT: usize = 4096;
pub(super) const FETCH_SPACING: Duration = Duration::from_millis(250);

#[derive(Clone, Default)]
pub(super) struct Wake {
    pub generation: u64,
    pub announcements: u64,
    pending: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Wake {
    fn announce(&mut self, cursor: String) {
        self.announcements = self.announcements.wrapping_add(1);
        let mut pending = self.pending.lock().expect("event pending lock");
        if !pending.contains(&cursor) {
            // Two distinct opaque values suffice to witness a change relative to
            // any authoritative cursor, including a response still in flight.
            if pending.len() == 2 {
                pending.remove(0);
            }
            pending.push(cursor);
        }
    }

    pub(super) fn differs_from(&self, cursor: Option<&str>) -> bool {
        self.pending
            .lock()
            .expect("event pending lock")
            .iter()
            .any(|pending| Some(pending.as_str()) != cursor)
    }

    pub(super) fn clear_pending(&self) {
        self.pending.lock().expect("event pending lock").clear();
    }
}

#[derive(Default)]
struct Parser {
    frame: Vec<u8>,
    line_start: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Announcement {
    cursor: String,
}

impl Parser {
    fn byte(&mut self, byte: u8) -> Result<Option<String>> {
        if self.frame.len() == FRAME_LIMIT {
            return Err(anyhow!("event frame exceeds size limit"));
        }
        self.frame.push(byte);
        if byte != b'\n' {
            return Ok(None);
        }
        let line = &self.frame[self.line_start..self.frame.len() - 1];
        if !line.is_empty() && line != b"\r" {
            self.line_start = self.frame.len();
            return Ok(None);
        }
        let result = self.complete();
        self.frame.clear();
        self.line_start = 0;
        result
    }

    fn complete(&self) -> Result<Option<String>> {
        let frame = std::str::from_utf8(&self.frame).context("invalid event encoding")?;
        let mut event = "";
        let mut data = String::new();
        for line in frame.lines() {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match name {
                "event" => event = value,
                "data" => {
                    data.push_str(value);
                    data.push('\n');
                }
                _ => {}
            }
        }
        if event != "config_changed" {
            return Ok(None);
        }
        let value: Announcement = serde_json::from_str(&data).context("invalid event data")?;
        Ok(Some(value.cursor))
    }
}

impl Client {
    pub(super) async fn read_events(&self, wakes: &watch::Sender<Wake>) -> Result<()> {
        let mut response = self
            .events_http
            .get(format!(
                "{}/api/v1/nodes/{}/events",
                self.base_url, self.node_id
            ))
            .header(ACCEPT, "text/event-stream")
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(anyhow!("event stream authentication failure"));
        }
        if !response.status().is_success() {
            return Err(anyhow!("event stream rejected"));
        }
        if response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_none_or(|value| value.split(';').next().map(str::trim) != Some("text/event-stream"))
        {
            return Err(anyhow!("invalid event stream content type"));
        }
        wakes.send_modify(|wake| wake.generation = wake.generation.wrapping_add(1));
        let mut parser = Parser::default();
        while let Some(chunk) = response.chunk().await? {
            for byte in chunk {
                if let Some(cursor) = parser.byte(byte)? {
                    wakes.send_modify(|wake| wake.announce(cursor));
                }
            }
        }
        Err(anyhow!("event stream closed"))
    }

    pub(super) async fn events(&self, wakes: watch::Sender<Wake>) {
        let mut attempt = 0u32;
        loop {
            let connected_at = tokio::time::Instant::now();
            if let Err(error) = self.read_events(&wakes).await {
                tracing::warn!(%error, "managed event connection failed");
            }
            if connected_at.elapsed() >= Duration::from_secs(30) {
                attempt = 0;
            }
            let ceiling = (1000u64 << attempt.min(5)).min(30_000);
            let random = u64::from_le_bytes(
                uuid::Uuid::now_v7().as_bytes()[8..]
                    .try_into()
                    .expect("eight bytes"),
            );
            let delay = Duration::from_millis(ceiling / 2 + random % (ceiling / 2 + 1));
            tokio::time::sleep(delay).await;
            attempt = attempt.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Result<Vec<String>> {
        let mut parser = Parser::default();
        let mut cursors = Vec::new();
        for byte in bytes {
            if let Some(cursor) = parser.byte(*byte)? {
                cursors.push(cursor);
            }
        }
        Ok(cursors)
    }

    #[test]
    fn node_sse_delivery_parser_fragmentation_multiline_and_unknown_events() {
        assert_eq!(parse(b": ignored\r\nevent: unknown\r\ndata: invalid\r\n\r\nevent: config_changed\ndata: {\ndata: \"cursor\":\"opaque|\\ncaf\xc3\xa9\"}\n\n").unwrap(), ["opaque|\ncafé"]);
        // Feed one byte at a time, including the middle of a UTF-8 codepoint.
        let frame = "event: config_changed\r\ndata: {\"cursor\":\"café\"}\r\n\r\n";
        assert_eq!(parse(frame.as_bytes()).unwrap(), ["café"]);
    }

    #[test]
    fn node_sse_delivery_parser_rejects_closed_shape_and_size_before_dispatch() {
        for data in [
            "{}",
            "{\"cursor\":null}",
            "{\"cursor\":3}",
            "{\"cursor\":\"x\",\"extra\":true}",
            "{\"cursor\":\"a\",\"cursor\":\"b\"}",
        ] {
            assert!(parse(format!("event: config_changed\ndata: {data}\n\n").as_bytes()).is_err());
        }
        let prefix = "event: config_changed\ndata: {\"cursor\":\"";
        let suffix = "\"}\n\n";
        let frame = format!(
            "{prefix}{}{suffix}",
            "x".repeat(FRAME_LIMIT - prefix.len() - suffix.len())
        );
        assert_eq!(frame.len(), FRAME_LIMIT); // Independently known byte count calibrates the bound.
        assert_eq!(parse(frame.as_bytes()).unwrap().len(), 1);
        assert!(parse(frame.replacen("xxx", "xxxx", 1).as_bytes()).is_err());
        let mut parser = Parser::default();
        for byte in b"event: config_changed\ndata: {\"cursor\":\"valid\"}" {
            assert!(parser.byte(*byte).unwrap().is_none());
        }
        for _ in parser.frame.len()..FRAME_LIMIT {
            assert!(parser.byte(b' ').unwrap().is_none());
        }
        assert!(parser.byte(b'\n').is_err());
    }
}
