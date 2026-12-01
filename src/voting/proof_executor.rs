use futures_util::future::LocalBoxFuture;
use zcash_voting::{VotingError, proof_executor::ProofExecutor};

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) struct RayonProofExecutor;
impl ProofExecutor for RayonProofExecutor {
    fn prove<T: Send + 'static, R: Send + 'static>(
        &self,
        input: T,
        prove: impl FnOnce(T) -> Result<R, VotingError> + Send + 'static,
    ) -> LocalBoxFuture<'static, Result<R, VotingError>> {
        #[cfg(target_arch = "wasm32")]
        let (sender, receiver) = futures_channel::oneshot::channel();
        #[cfg(not(target_arch = "wasm32"))]
        let (sender, receiver) = tokio::sync::oneshot::channel();
        rayon::spawn(move || {
            // A panic on a worker thread goes to rayon's handler for that thread, which aborts the process by
            // default — the caller's `catch_unwind` never sees it. Containing it here lets the outcome travel
            // back, and the caller re-raises it so one place decides what a panic means.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(input)));
            let _ = sender.send(outcome);
        });
        Box::pin(async move {
            match receiver.await {
                Ok(Ok(result)) => result,
                // Re-raised on the caller's thread; do not be tempted to turn this into `ProofFailed`, which
                // would let a session that panicked midway continue as if nothing happened.
                Ok(Err(panic)) => std::panic::resume_unwind(panic),
                Err(_) => Err(VotingError::ProofFailed {
                    message: "proof execution interrupted".into(),
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn prepare_round_executors_use_owned_inputs_and_initialized_pool() {
        let input = vec![1u64, 2, 3];
        let sequential = zcash_voting::proof_executor::SequentialProofExecutor
            .prove(input.clone(), |values| Ok(values.into_iter().sum::<u64>()))
            .await
            .unwrap();
        let main = std::thread::current().id();
        let parallel = RayonProofExecutor
            .prove(input, move |values| {
                assert!(rayon::current_thread_index().is_some());
                assert_ne!(main, std::thread::current().id());
                Ok(values.into_iter().sum::<u64>())
            })
            .await
            .unwrap();
        assert_eq!(sequential, parallel);
        assert!(
            RayonProofExecutor
                .prove((), |_| Err::<(), _>(VotingError::ProofFailed { message: "fixture".into() }))
                .await
                .is_err()
        );
    }

    #[test]
    fn a_panicking_proof_reaches_the_caller() {
        // The caller is what turns this into `SESSION_POISONED`; the executor only has to make sure the panic
        // crosses the thread boundary instead of aborting the process inside rayon.
        let caught = std::panic::catch_unwind(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime");
            runtime.block_on(RayonProofExecutor.prove((), |_| -> Result<(), VotingError> { panic!("deliberate") }))
        });
        assert!(caught.is_err(), "a panic inside the prove closure must surface to the caller");
    }
}
