//! A caller cancelled while it opens a transaction must not leave the
//! pooled connection inside it: the connection would hold the write lock
//! and fail every later `BEGIN IMMEDIATE` with "non-zero transaction depth".

use std::future::{poll_fn, Future};
use std::task::Poll;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_begin_leaves_no_transaction_open() {
    let dir = tempfile::tempdir().unwrap();
    let pool = nsp_db::open(&dir.path().join("t.db")).await.unwrap();

    // Cancel the begin after a growing number of polls, so that some
    // cancellations land after the BEGIN has run.
    for polls in 0..300 {
        let mut begin = Box::pin(pool.begin_with("BEGIN IMMEDIATE"));
        for _ in 0..polls {
            let ready = poll_fn(|cx| Poll::Ready(begin.as_mut().poll(cx).is_ready())).await;
            if ready {
                break;
            }
            tokio::task::yield_now().await;
        }
        drop(begin);

        let tx = tokio::time::timeout(Duration::from_secs(10), pool.begin_with("BEGIN IMMEDIATE"))
            .await
            .unwrap_or_else(|_| panic!("after {polls} polls: begin timed out"))
            .unwrap_or_else(|err| panic!("after {polls} polls: {err}"));
        tx.rollback().await.unwrap();
    }
}
