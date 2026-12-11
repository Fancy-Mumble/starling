//! Restarting one service of a running process.
//!
//! Under `--all-in-one` every service shares the process, so a service that has
//! wedged used to cost a restart of all of them, and every connected client
//! with it. The composition root holds the receiving end of a [`ServiceControl`]
//! and is the one place that can stop a service and start a fresh one in its
//! place; the operator API holds the sending end.
//!
//! A deployment that runs each service as its own process has nothing to hand
//! out: restarting a service there is restarting its process, which is the
//! orchestrator's job, not this one's.

use tokio::sync::{mpsc, oneshot};

/// Why a restart did not happen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestartError {
    /// This process runs no service by that name.
    #[error("no service named {0:?} runs in this process")]
    Unknown(String),
    /// The service exists but restarting it would take the caller down with it.
    #[error("{0:?} cannot be restarted on its own; restart the process")]
    NotRestartable(String),
    /// A restart of the same service is already under way.
    #[error("{0:?} is already restarting")]
    Busy(String),
    /// The old instance stopped but the new one could not be started.
    #[error("{0}")]
    Failed(String),
    /// Nothing in this process can restart a service.
    #[error("this process cannot restart a service on its own; it is not running --all-in-one")]
    Unavailable,
}

/// One request, as the composition root receives it.
#[derive(Debug)]
pub struct Restart {
    /// The service to restart.
    pub name: String,
    /// Answered once the replacement has been started, or on refusal.
    pub reply: oneshot::Sender<Result<(), RestartError>>,
}

/// The sending end, held by whatever may ask for a restart.
#[derive(Debug, Clone)]
pub struct ServiceControl {
    requests: mpsc::Sender<Restart>,
}

impl ServiceControl {
    /// A control and the receiver the composition root serves.
    #[must_use]
    pub fn channel() -> (Self, mpsc::Receiver<Restart>) {
        let (requests, receiver) = mpsc::channel(8);
        (Self { requests }, receiver)
    }

    /// Stop `name` and start a fresh instance in its place.
    ///
    /// Returns once the replacement has been started, not once it is warm:
    /// readiness says that, and a caller that wants it asks `/readyz`.
    ///
    /// # Errors
    ///
    /// [`RestartError`] naming why it did not happen.
    pub async fn restart(&self, name: &str) -> Result<(), RestartError> {
        let (reply, answer) = oneshot::channel();
        self.requests
            .send(Restart {
                name: name.to_owned(),
                reply,
            })
            .await
            .map_err(|_| RestartError::Unavailable)?;
        answer.await.map_err(|_| RestartError::Unavailable)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_reaches_the_receiver_and_its_answer_comes_back() {
        let (control, mut receiver) = ServiceControl::channel();
        let served = tokio::spawn(async move {
            let request = receiver.recv().await.expect("a request");
            assert_eq!(request.name, "text");
            let _ = request.reply.send(Err(RestartError::Busy(request.name)));
        });
        assert_eq!(
            control.restart("text").await,
            Err(RestartError::Busy("text".to_owned()))
        );
        served.await.expect("served");
    }

    #[tokio::test]
    async fn nobody_serving_the_receiver_is_unavailable_not_a_hang() {
        let (control, receiver) = ServiceControl::channel();
        drop(receiver);
        assert_eq!(
            control.restart("text").await,
            Err(RestartError::Unavailable)
        );
    }
}
