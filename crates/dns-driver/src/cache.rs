//! Answer cache of one upstream group.
//!
//! NOERROR and NXDOMAIN answers are kept for the lowest TTL of their
//! records, at most [`MAX_TTL`] seconds as newv's coredns (`cache 120`),
//! and served with the asker's ID and question and the TTL left.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{DNSClass, Record, RecordType};

#[cfg(test)]
mod tests;

/// Longest time an answer is served from the cache, in seconds.
pub const MAX_TTL: u32 = 120;
/// Entries kept per group.
pub const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: String,
    kind: RecordType,
    class: DNSClass,
}

#[derive(Debug)]
struct Entry {
    answer: Message,
    stored: Instant,
    ttl: u32,
}

#[derive(Debug)]
pub struct AnswerCache {
    entries: Mutex<HashMap<Key, Entry>>,
    max_entries: usize,
}

impl Default for AnswerCache {
    fn default() -> Self {
        Self::new(MAX_ENTRIES)
    }
}

impl AnswerCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries,
        }
    }

    /// The cached answer to `query`, ready to send, if one is fresh.
    pub fn lookup(&self, query: &Message) -> Option<Vec<u8>> {
        self.lookup_at(query, Instant::now())
    }

    /// Keep `response` to `query` when it can be cached.
    pub fn store(&self, query: &Message, response: &[u8]) {
        self.store_at(query, response, Instant::now());
    }

    fn lookup_at(&self, query: &Message, now: Instant) -> Option<Vec<u8>> {
        let key = key(query)?;
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.get(&key)?;
        let held = u32::try_from(now.saturating_duration_since(entry.stored).as_secs())
            .unwrap_or(u32::MAX);
        if held >= entry.ttl {
            entries.remove(&key);
            return None;
        }
        let mut answer = entry.answer.clone();
        drop(entries);
        answer.metadata.id = query.metadata.id;
        answer.queries.clone_from(&query.queries);
        for record in records_mut(&mut answer) {
            record.ttl = record.ttl.saturating_sub(held);
        }
        answer.to_vec().ok()
    }

    fn store_at(&self, query: &Message, response: &[u8], now: Instant) {
        let Some(key) = key(query) else {
            return;
        };
        let Ok(mut answer) = Message::from_vec(response) else {
            return;
        };
        let cacheable = matches!(
            answer.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) && !answer.metadata.truncation;
        if !cacheable {
            return;
        }
        let Some(ttl) = records(&answer).map(|record| record.ttl).min() else {
            return;
        };
        let ttl = ttl.min(MAX_TTL);
        if ttl == 0 {
            return;
        }
        for record in records_mut(&mut answer) {
            record.ttl = record.ttl.min(MAX_TTL);
        }
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= self.max_entries && !entries.contains_key(&key) {
            entries.retain(|_, entry| {
                now.saturating_duration_since(entry.stored).as_secs() < u64::from(entry.ttl)
            });
            if entries.len() >= self.max_entries {
                return;
            }
        }
        entries.insert(
            key,
            Entry {
                answer,
                stored: now,
                ttl,
            },
        );
    }
}

/// Cache key of a single-question query; `None` for anything else.
fn key(query: &Message) -> Option<Key> {
    let [question] = query.queries.as_slice() else {
        return None;
    };
    Some(Key {
        name: question.name().to_ascii().to_ascii_lowercase(),
        kind: question.query_type(),
        class: question.query_class(),
    })
}

fn records(answer: &Message) -> impl Iterator<Item = &Record> {
    answer
        .answers
        .iter()
        .chain(answer.authorities.iter())
        .chain(answer.additionals.iter())
        .filter(|record| record.record_type() != RecordType::OPT)
}

fn records_mut(answer: &mut Message) -> impl Iterator<Item = &mut Record> {
    answer
        .answers
        .iter_mut()
        .chain(answer.authorities.iter_mut())
        .chain(answer.additionals.iter_mut())
        .filter(|record| record.record_type() != RecordType::OPT)
}
