//! Ordered parallel jobs.

use std::sync::Mutex;
use std::thread;

fn jobs_count(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<i64>().ok()).map(|n| n.max(1) as usize)
        .unwrap_or_else(|| thread::available_parallelism().map_or(1, usize::from))
}

/// Run independent conversions, merging results in submission order. The
/// calling thread drains the same queue, including when worker creation fails.
pub(crate) fn ordered<T: Send, R: Send>(
    jobs: Vec<T>, threshold: usize, convert: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    let workers = jobs_count(std::env::var("TPDECOMP_JOBS").ok().as_deref()).min(jobs.len());
    if jobs.len() < threshold || workers <= 1 {
        return jobs.into_iter().map(convert).collect();
    }
    let queue = Mutex::new(jobs.into_iter().enumerate());
    let drain = || {
        let mut results = Vec::new();
        loop {
            let job = queue.lock().unwrap().next();
            let Some((index, job)) = job else { break };
            results.push((index, convert(job)));
        }
        results
    };
    let mut results = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 1..workers {
            let Ok(worker) = thread::Builder::new().spawn_scoped(scope, || {
                #[cfg(test)]
                let result = crate::live_capture::capture_worker(drain);
                #[cfg(not(test))]
                let result = drain();
                result
            }) else { break };
            handles.push(worker);
        }
        let mut results = drain();
        for worker in handles {
            let result = worker.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            #[cfg(test)]
            let result = crate::live_capture::merge_worker(result);
            results.extend(result);
        }
        results
    });
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
#[test]
fn worker_override_and_ordered_results() {
    assert_eq!(jobs_count(Some(" 3 ")), 3);
    assert_eq!(jobs_count(Some("-2")), 1);
    assert_eq!(jobs_count(Some("0")), 1);
    assert_eq!(jobs_count(Some("many")), jobs_count(None));
    let jobs = vec![3, 5, 1, 4, 2, 0];
    let result = ordered(jobs, 2, |n| (n != 1).then_some(n * n));
    assert_eq!(result, [Some(9), Some(25), None, Some(16), Some(4), Some(0)]);
}
