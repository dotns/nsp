use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::*;

fn query(id: u16, name: &str) -> Message {
    let mut q = Message::new(id, MessageType::Query, OpCode::Query);
    q.metadata.recursion_desired = true;
    q.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    q
}

fn answer(q: &Message, code: ResponseCode, records: &[(u32, bool)]) -> Vec<u8> {
    let mut m = q.clone();
    m.metadata.message_type = MessageType::Response;
    m.metadata.response_code = code;
    let name = q.queries[0].name().clone();
    for (ttl, authority) in records {
        if *authority {
            let soa = SOA::new(
                Name::from_ascii("ns.example.").unwrap(),
                Name::from_ascii("admin.example.").unwrap(),
                1,
                3600,
                600,
                86400,
                60,
            );
            m.add_authority(Record::from_rdata(name.clone(), *ttl, RData::SOA(soa)));
        } else {
            m.add_answer(Record::from_rdata(
                name.clone(),
                *ttl,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            ));
        }
    }
    m.to_vec().unwrap()
}

fn ttls(bytes: &[u8]) -> Vec<u32> {
    let m = Message::from_vec(bytes).unwrap();
    m.answers
        .iter()
        .chain(m.authorities.iter())
        .map(|r| r.ttl)
        .collect()
}

#[test]
fn answers_are_served_to_later_askers_with_their_id_and_question() {
    let cache = AnswerCache::default();
    let start = Instant::now();
    let first = query(1, "Example.com.");
    cache.store_at(
        &first,
        &answer(&first, ResponseCode::NoError, &[(300, false)]),
        start,
    );

    let second = query(2, "EXAMPLE.com.");
    let hit = cache
        .lookup_at(&second, start + Duration::from_secs(30))
        .expect("cached");

    let m = Message::from_vec(&hit).unwrap();
    assert_eq!(m.metadata.id, 2);
    assert_eq!(m.queries[0].name().to_ascii(), "EXAMPLE.com.");
    // Capped at 120 s, then lowered by the 30 s held.
    assert_eq!(ttls(&hit), vec![90]);
}

#[test]
fn answers_expire_after_their_lowest_ttl() {
    let cache = AnswerCache::default();
    let start = Instant::now();
    let q = query(1, "example.com.");
    cache.store_at(
        &q,
        &answer(&q, ResponseCode::NoError, &[(40, false), (10, false)]),
        start,
    );

    assert!(cache
        .lookup_at(&q, start + Duration::from_secs(9))
        .is_some());
    assert!(cache
        .lookup_at(&q, start + Duration::from_secs(10))
        .is_none());
}

#[test]
fn nxdomain_is_cached_for_its_soa() {
    let cache = AnswerCache::default();
    let start = Instant::now();
    let q = query(1, "missing.example.");
    cache.store_at(
        &q,
        &answer(&q, ResponseCode::NXDomain, &[(60, true)]),
        start,
    );

    let hit = cache.lookup_at(&q, start).expect("negative answer cached");
    assert_eq!(
        Message::from_vec(&hit).unwrap().metadata.response_code,
        ResponseCode::NXDomain
    );
}

#[test]
fn failures_zero_ttls_and_empty_answers_are_not_cached() {
    let cache = AnswerCache::default();
    let now = Instant::now();
    for (code, records) in [
        (ResponseCode::ServFail, vec![(60, false)]),
        (ResponseCode::NoError, vec![(0, false)]),
        (ResponseCode::NoError, vec![]),
    ] {
        let q = query(1, "example.com.");
        cache.store_at(&q, &answer(&q, code, &records), now);
        assert!(cache.lookup_at(&q, now).is_none(), "{code:?} {records:?}");
    }
}

#[test]
fn a_full_cache_makes_room_only_from_expired_entries() {
    let cache = AnswerCache::new(2);
    let start = Instant::now();
    let names = ["a.example.", "b.example.", "c.example."];
    for (i, name) in names.iter().enumerate() {
        let q = query(1, name);
        let ttl = if i == 0 { 5 } else { 100 };
        cache.store_at(
            &q,
            &answer(&q, ResponseCode::NoError, &[(ttl, false)]),
            start,
        );
    }
    // Full with a and b: c was not stored.
    assert!(cache.lookup_at(&query(1, "c.example."), start).is_none());

    // Once a has expired, c takes its place.
    let later = start + Duration::from_secs(10);
    let c = query(1, "c.example.");
    cache.store_at(
        &c,
        &answer(&c, ResponseCode::NoError, &[(100, false)]),
        later,
    );
    assert!(cache.lookup_at(&c, later).is_some());
    assert!(cache.lookup_at(&query(1, "b.example."), later).is_some());
}
